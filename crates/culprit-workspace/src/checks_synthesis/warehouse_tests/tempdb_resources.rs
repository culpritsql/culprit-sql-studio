//! Canonical warehouse originals exercise Track 6.2 tempdb and temporary-resource mechanisms:
//! internal sort/hash/spool vs user temp objects, later WAITFOR after earlier batch allocation,
//! bad estimates vs legitimate volume, concurrent modest reservations + workload-group governance,
//! PVS/ADR retention vs tempdb data/log capacity vs XTP metadata memory vs shared PFS/GAM/SGAM,
//! missing task generations, request reuse, and recovery before enrichment.

use culprit_model::Counter;
use culprit_mssql::request_work::{memory::ExecutionGrantState, task_space::TaskRequestState};

use super::*;
use crate::capture_fixtures::{
    cleanup::{CleanupCase, cleanup_evidence},
    own_reports,
    page_waits::shared_page_wait_evidence_cases,
    request_memory::{
        maintenance_memory_evidence_cases, request_memory_evidence_cases, reservation_demand_evidence_cases,
    },
    storage::{StorageCase, storage_evidence},
    tempdb_metadata_memory::{TempdbMetadataMemoryCase, tempdb_metadata_memory_evidence},
    temporary_resources::{temporary_resource_basis, temporary_resource_result},
};
use culprit_core::evidence::EvidenceCapture;
use culprit_core::evidence::NativeProjection;
use culprit_core::source_id;
use culprit_model::coverage::{SourceOutcome, SourceState};
use culprit_model::plan::digest;
use culprit_model::{
    coverage::StateSourceCoverage,
    derived_diagnosis::DerivedAttributionStatus,
    plan::{DefinitionPayload, PayloadUnavailable},
    t,
    time::SourceContinuity,
};
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_mssql_portable::reports::task_space::TaskAllocationActivity;
use culprit_protocol::EvidenceGapReason;
use culprit_protocol::{DiagnosticEvidenceRef, SourcePartition, SourceReadHeader};

fn reference(capture: &EvidenceCapture, position: usize) -> DiagnosticEvidenceRef {
    capture.verified_original().unwrap().reference(position).unwrap()
}

async fn seal(
    source: CollectionDescription,
    rows: Vec<TelemetryRecord>,
    sequence: u64,
    family: EvidenceFamily,
    from: &str,
    until: &str,
) -> (Warehouse, EvidenceCapture) {
    let warehouse =
        Warehouse::open(ReadOnlyFixture::capture_at(source, rows, sequence, from, until).await, false).await;
    let capture = match family {
        EvidenceFamily::OperationalSamples => hydrate(&warehouse, family).await,
        _ => warehouse.read(&[family]).await,
    };
    assert!(capture.is_read_complete(), "{:?}", capture.gaps());
    (warehouse, capture)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TaskFollowupCase {
    InternalSortHashSpool,
    UserTempObjectsLaterWaitfor,
    MixedAllocations,
    RequestReused,
    MissingTaskGeneration,
    EndedRequest,
    UnavailableSource,
}

async fn synthesize_tempdb_followup(case: TaskFollowupCase, seq: u64) -> DerivedDiagnosis {
    let (basis_source, basis_records) = temporary_resource_basis();
    let (_, basis) = seal(
        basis_source,
        basis_records,
        seq,
        EvidenceFamily::OperationalSamples,
        "2020-01-01T12:00:00Z",
        "2020-01-01T12:00:01Z",
    )
    .await;
    let basis_orig = basis.verified_original().unwrap();
    let basis_refs = (0..basis_orig.records().len()).map(|i| basis_orig.reference(i).unwrap()).collect::<Vec<_>>();
    let basis_rows = basis_orig
        .records()
        .iter()
        .zip(&basis_refs)
        .map(|(row, r)| DiagnosticOriginalRow { reference: r, record: &row.row().record })
        .collect::<Vec<_>>();
    let observed = observe_diagnostic_original(
        basis_orig.source(),
        basis_orig.original(),
        &basis_rows,
        None,
        &[],
        "2020-01-01T12:00:02Z",
    )
    .unwrap();
    let episode =
        observed.checkpoint.episodes.into_iter().next().unwrap().finish_original_observation_planning().unwrap();
    let focus = episode
        .source_read_focus(SourceReadQuestion::Mssql(MssqlQuestion::TemporarySpaceContributors))
        .unwrap()
        .unwrap();
    let execution =
        SourceReadExecutionScope::from_context(focus.question, &basis_orig.source().snapshot_read_context().unwrap())
            .unwrap();

    let base_state =
        if case == TaskFollowupCase::UnavailableSource { SourceState::Unavailable } else { SourceState::Collected };
    let (mut result_source, mut result_records) = temporary_resource_result(&focus, &execution, base_state);
    if case != TaskFollowupCase::UnavailableSource {
        result_records.truncate(1);
        let TelemetryRecord::Operational(row) = &mut result_records[0] else { panic!() };
        let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
            culprit_core::facts::MssqlFact::TaskSpace(task),
        )) = &mut row.body
        else {
            panic!()
        };
        match case {
            TaskFollowupCase::InternalSortHashSpool => {
                task.user_allocated_pages = Some(Counter::new(0));
                task.user_deallocated_pages = Some(Counter::new(0));
                task.internal_allocated_pages = Some(Counter::new(4096));
                task.internal_deallocated_pages = Some(Counter::new(0));
                task.request.as_mut().unwrap().statement = DefinitionPayload::sql_with_grammar(
                    "SELECT customer_id, SUM(total) FROM dbo.orders GROUP BY customer_id ORDER BY SUM(total) DESC",
                    crate::fixture_admission::fixture_engine(culprit_portable_roster::engine_ids::MSSQL).grammar(),
                );
            }
            TaskFollowupCase::UserTempObjectsLaterWaitfor => {
                task.user_allocated_pages = Some(Counter::new(2048));
                task.user_deallocated_pages = Some(Counter::new(0));
                task.internal_allocated_pages = Some(Counter::new(0));
                task.internal_deallocated_pages = Some(Counter::new(0));
                // Current SQL is a later WAITFOR DELAY statement in the batch after earlier #temp allocation.
                task.request.as_mut().unwrap().statement = DefinitionPayload::sql_with_grammar(
                    "WAITFOR DELAY '00:00:10'",
                    crate::fixture_admission::fixture_engine(culprit_portable_roster::engine_ids::MSSQL).grammar(),
                );
            }
            TaskFollowupCase::MixedAllocations => {
                task.user_allocated_pages = Some(Counter::new(1024));
                task.user_deallocated_pages = Some(Counter::new(0));
                task.internal_allocated_pages = Some(Counter::new(2048));
                task.internal_deallocated_pages = Some(Counter::new(0));
            }
            TaskFollowupCase::RequestReused => {
                task.user_allocated_pages = Some(Counter::new(0));
                task.user_deallocated_pages = Some(Counter::new(0));
                task.internal_allocated_pages = Some(Counter::new(4096));
                task.internal_deallocated_pages = Some(Counter::new(0));
                task.after_check.as_mut().unwrap().state = TaskRequestState::Changed;
                task.request.as_mut().unwrap().statement =
                    DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing };
                task.statement_identity = None;
                task.plan_identity = None;
            }
            TaskFollowupCase::MissingTaskGeneration => {
                task.user_allocated_pages = Some(Counter::new(1024));
                task.user_deallocated_pages = Some(Counter::new(0));
                task.internal_allocated_pages = Some(Counter::new(0));
                task.internal_deallocated_pages = Some(Counter::new(0));
                task.request = None;
                task.before_check = None;
                task.after_check = None;
                task.statement_identity = None;
                task.plan_identity = None;
            }
            TaskFollowupCase::EndedRequest => {
                task.user_allocated_pages = Some(Counter::new(512));
                task.user_deallocated_pages = Some(Counter::new(0));
                task.internal_allocated_pages = Some(Counter::new(0));
                task.internal_deallocated_pages = Some(Counter::new(0));
                task.after_check.as_mut().unwrap().state = TaskRequestState::Missing;
                task.request.as_mut().unwrap().statement =
                    DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing };
                task.statement_identity = None;
                task.plan_identity = None;
            }
            TaskFollowupCase::UnavailableSource => unreachable!(),
        }
        row.key = task.key().unwrap();
        let SourceObservation::Snapshot {
            snapshot,
            header: Some(SnapshotCaptureHeader::SourceRead(SourceReadHeader { .. })),
            scope: Some(_),
        } = &mut result_source.observation
        else {
            panic!()
        };
        snapshot.records = 1;
        snapshot.sources = vec![StateSourceCoverage::observed(
            culprit_mssql::read_sources::activity::TASK_SPACE.id.into(),
            1,
            matches!(
                case,
                TaskFollowupCase::InternalSortHashSpool
                    | TaskFollowupCase::UserTempObjectsLaterWaitfor
                    | TaskFollowupCase::MixedAllocations
            ),
        )];
    }

    let (_, result_cap) = seal(
        result_source,
        result_records,
        seq + 1,
        EvidenceFamily::OperationalSamples,
        "2020-01-01T12:00:10Z",
        "2020-01-01T12:00:11Z",
    )
    .await;
    let res_orig = result_cap.verified_original().unwrap();
    let res_refs = (0..res_orig.records().len()).map(|i| res_orig.reference(i).unwrap()).collect::<Vec<_>>();
    let selected = res_refs.iter().zip(res_orig.records()).map(|(r, row)| (r, row.row())).collect::<Vec<_>>();
    let answer = focus
        .answer_from_originals(
            basis_orig.source(),
            basis_orig.records()[0].row(),
            res_orig.source(),
            res_orig.original(),
            &selected,
        )
        .unwrap();
    assert!(matches!(answer, SourceReadAnswer::Mssql(MssqlAnswer::TemporaryResources(_))));
    let answered = episode
        .enroll_source_read(focus.clone())
        .unwrap()
        .transition_source_read(&focus, SourceReadStageState::Collecting)
        .unwrap()
        .transition_source_read(&focus, SourceReadStageState::Answered { answer: Box::new(answer) })
        .unwrap();
    let revision = DiagnosticRevision::between(None, answered, "2020-01-01T12:00:12Z").unwrap().unwrap();
    let mut checkpoint = DiagnosticCheckpointPart {
        id: String::new(),
        controller_version: DIAGNOSTIC_CONTROLLER_VERSION,
        target: basis.source().target.clone(),
        input: basis_orig.original().clone(),
        part: 0,
        parts: 1,
        watch: None,
        ended: vec![],
        recorded: vec![],
        episodes: if revision.episode.retained_in_checkpoint() { vec![revision.episode.clone()] } else { vec![] },
    };
    checkpoint.id = checkpoint.expected_id().unwrap();
    let diag_source = CollectionDescription {
        target: basis.source().target.clone(),
        partition: SourcePartition::Target,
        source: DIAGNOSTICS_SOURCE.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::Diagnostics(DiagnosticCaptureDescription {
            refusals: Default::default(),
            controller_version: DIAGNOSTIC_CONTROLLER_VERSION,
            parent: basis_orig.original().clone(),
            step_id: digest(format!("tempdb-followup-step-{seq}").as_bytes()),
            analyzed_at: revision.analyzed_at.clone(),
            records: 1,
            checkpoint_records: 1,
            scope_bindings: [(revision.episode.scope.key().unwrap(), revision.episode.scope.clone())].into(),
        }),
    };
    let diag_rows = vec![
        TelemetryRecord::Operational(culprit_core::Observation::sample(
            DIAGNOSTICS_SOURCE,
            revision.id.clone(),
            culprit_core::ObservationBody::DiagnosticRevision(Box::new(revision)),
        )),
        TelemetryRecord::DiagnosticCheckpoint(checkpoint),
    ];
    drop(basis_orig);
    drop(res_orig);
    let (_, diag_cap) = seal(
        diag_source,
        diag_rows,
        seq + 2,
        EvidenceFamily::OperationalSamples,
        "2020-01-01T12:00:12Z",
        "2020-01-01T12:00:13Z",
    )
    .await;
    policy(false).synthesize_captures(&diag_cap, &[&basis, &result_cap], RECORDED_AT, &display()).unwrap()
}

#[tokio::test]
async fn internal_sort_hash_user_temp_later_waitfor_and_unchecked_task_generations_stay_distinct_in_gold() {
    let internal = synthesize_tempdb_followup(TaskFollowupCase::InternalSortHashSpool, 8_910_000).await;
    internal.validate().unwrap();
    let [inc] = internal.incidents.as_slice() else { panic!() };
    assert_eq!(inc.case.status, DerivedAttributionStatus::CandidatesOnly);
    assert!(inc.only(Role::Contributor).is_supported());
    assert!(inc.claimed().contains(&t!("view.task_space.activity.internal")));
    assert!(inc.developer_action.contains(&t!("view.task_space.investigate.internal")));

    // Later WAITFOR DELAY after earlier #temp allocation keeps current SQL as a candidate only, with explicit batch caveat.
    let waitfor = synthesize_tempdb_followup(TaskFollowupCase::UserTempObjectsLaterWaitfor, 8_910_010).await;
    waitfor.validate().unwrap();
    let [wf_inc] = waitfor.incidents.as_slice() else { panic!() };
    assert_eq!(wf_inc.case.status, DerivedAttributionStatus::CandidatesOnly);
    let wf_cand = wf_inc.only(Role::Contributor);
    assert!(!wf_cand.is_responsible(), "current WAITFOR SQL must never be blamed as the allocator");
    let Some(DefinitionPayload::Available { text, .. }) = wf_cand.sql() else { panic!() };
    assert!(text.contains("WAITFOR"));
    assert!(wf_inc.claimed().contains(&t!("view.task_space.activity.user")));
    assert!(wf_inc.claimed().contains(&t!("view.task_space.context.checked")));
    assert!(wf_inc.entry.reasons.iter().any(|text| text.as_str() == t!("view.task_space.limit.context")));

    let mixed = synthesize_tempdb_followup(TaskFollowupCase::MixedAllocations, 8_910_020).await;
    let [mx_inc] = mixed.incidents.as_slice() else { panic!() };
    assert!(mx_inc.claimed().contains(&t!("view.task_space.activity.mixed")));
    assert!(mx_inc.developer_action.contains(&t!("view.task_space.investigate.mixed")));

    // Request reuse, missing task generation, ended request and unavailable TaskSpace withhold candidates while preserving mechanisms/limits.
    for (idx, (case, expected_claim, expected_limits)) in [
        (
            TaskFollowupCase::RequestReused,
            Some(t!("view.task_space.context.changed")),
            vec![t!("view.task_space.limit.source_partial")],
        ),
        (
            TaskFollowupCase::MissingTaskGeneration,
            Some(t!("view.task_space.context.unverified")),
            vec![t!("view.task_space.limit.source_partial")],
        ),
        (
            TaskFollowupCase::EndedRequest,
            Some(t!("view.task_space.context.missing")),
            vec![t!("view.task_space.limit.source_partial")],
        ),
        (
            TaskFollowupCase::UnavailableSource,
            None,
            vec![t!("view.task_space.summary.empty"), t!("view.task_space.limit.source_unavailable")],
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let out = synthesize_tempdb_followup(case, 8_910_100 + idx as u64 * 10).await;
        out.validate().unwrap();
        let [incident] = out.incidents.as_slice() else { panic!() };
        assert!(incident.others().is_empty(), "{case:?}");
        assert_eq!(incident.case.status, DerivedAttributionStatus::Unestablished, "{case:?}");
        assert!(expected_claim.is_none_or(|text| incident.claimed().contains(&text)), "{case:?}");
        let said = |limit: &String| incident.entry.reasons.iter().any(|text| text.as_str() == limit);
        assert!(expected_limits.iter().all(said), "{case:?}");
    }
}

#[tokio::test]
async fn concurrent_modest_reservations_workload_group_tempdb_governance_and_maintenance_grants_discriminate_cleanly() {
    let demand_cases = reservation_demand_evidence_cases();
    // Case 0: one oversized reservation (12,288 KiB of 16,384 KiB).
    // Case 1: several concurrent modest reservations (2,048 + 4,096 + 4,096 KiB).
    for (idx, (source, rows)) in demand_cases.into_iter().take(2).enumerate() {
        let (_, cap) = seal(
            source,
            rows,
            8_910_200 + idx as u64 * 10,
            EvidenceFamily::OperationalSamples,
            "2020-01-01T12:00:00Z",
            "2020-01-01T12:00:01Z",
        )
        .await;
        let orig = cap.verified_original().unwrap();
        let waiter_pos = orig
            .records()
            .iter()
            .position(|r| {
                matches!(
                    &r.row().record,
                    TelemetryRecord::Operational(culprit_core::Observation { body: culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(culprit_core::facts::MssqlFact::ExecutionGrant(g))), .. }) if g.state == ExecutionGrantState::Waiting
                )
            })
            .unwrap();
        let roster = culprit_portable_roster::builtin_roster();
        let explanation = explanations::mssql::request_memory(
            &orig,
            waiter_pos,
            roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap(),
            &roster,
        )
        .unwrap();
        if idx == 0 {
            explanation.only(Role::Contributor);
            assert!(
                explanation
                    .action
                    .as_ref()
                    .map(|message| message.render())
                    .as_deref()
                    .unwrap()
                    .contains(&t!("view.request_memory.demand.larger_investigation"))
            );
        } else {
            let consumers = explanation.with(Role::Contributor);
            assert_eq!(consumers.len(), 3, "all three concurrent modest consumers are named");
            assert!(
                explanation
                    .action
                    .as_ref()
                    .map(|message| message.render())
                    .as_deref()
                    .unwrap()
                    .contains(&t!("view.request_memory.demand.several_investigation"))
            );
        }
    }

    // Workload-group tempdb space governance retains group limits, peak and violation counts without blaming current request as allocator.
    let (gov_source, gov_rows) = request_memory_evidence_cases()
        .into_iter()
        .find(|(_, rows)| {
            rows.iter().any(|r| {
                matches!(
                    r,
                    TelemetryRecord::Operational(culprit_core::Observation { body: culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(culprit_core::facts::MssqlFact::ExecutionGrant(g))), .. }) if g.workload_group_tempdb.is_some()
                )
            })
        })
        .unwrap();
    let (_, gov_cap) = seal(
        gov_source,
        gov_rows,
        8_910_250,
        EvidenceFamily::OperationalSamples,
        "2020-01-01T12:00:00Z",
        "2020-01-01T12:00:01Z",
    )
    .await;
    let gov_orig = gov_cap.verified_original().unwrap();
    let gov_waiter = gov_orig
        .records()
        .iter()
        .position(|r| {
            matches!(
                &r.row().record,
                TelemetryRecord::Operational(culprit_core::Observation { body: culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(culprit_core::facts::MssqlFact::ExecutionGrant(g))), .. }) if g.state == ExecutionGrantState::Waiting
            )
        })
        .unwrap();
    let roster = culprit_portable_roster::builtin_roster();
    let owner = roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
    let gov_exp = explanations::mssql::request_memory(&gov_orig, gov_waiter, owner, &roster).unwrap();
    assert!(gov_exp.claimed().contains(&t!("view.request_memory.tempdb.violations", count = "3")));
    assert!(
        gov_exp
            .action
            .as_ref()
            .map(|message| message.render())
            .as_deref()
            .unwrap()
            .contains(&t!("view.request_memory.tempdb.investigation"))
    );
    assert!(gov_exp.limitations.contains(&culprit_model::message!("view.request_memory.tempdb.limit")));

    // Maintenance index rebuild reservation vs application waiter stays distinct.
    let (maint_source, maint_rows) = maintenance_memory_evidence_cases().remove(0);
    let (_, maint_cap) = seal(
        maint_source,
        maint_rows,
        8_910_260,
        EvidenceFamily::OperationalSamples,
        "2020-01-01T12:00:00Z",
        "2020-01-01T12:00:01Z",
    )
    .await;
    let maint_orig = maint_cap.verified_original().unwrap();
    let maint_waiter = maint_orig
        .records()
        .iter()
        .position(|r| {
            matches!(
                &r.row().record,
                TelemetryRecord::Operational(culprit_core::Observation { body: culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(culprit_core::facts::MssqlFact::ExecutionGrant(g))), .. }) if g.state == ExecutionGrantState::Waiting
            )
        })
        .unwrap();
    let maint_exp = explanations::mssql::request_memory(&maint_orig, maint_waiter, owner, &roster).unwrap();
    let maintenance = maint_exp.only(Role::Contributor);
    let Some(DefinitionPayload::Available { text, .. }) = maintenance.sql() else { panic!("{maintenance:?}") };
    assert!(text.contains("ALTER INDEX"));
}

#[tokio::test]
async fn tempdb_data_vs_log_xtp_metadata_memory_adr_pvs_and_shared_allocation_maps_keep_independent_scopes() {
    // Shared tempdb data vs transaction log: log-full/reuse wait never recommends log backups on tempdb.
    let (log_source, log_rows) = storage_evidence(StorageCase::SharedTempdbLog);
    let (_, log_cap) = seal(
        log_source,
        log_rows,
        8_910_300,
        EvidenceFamily::OperationalSamples,
        "2020-01-01T12:00:00Z",
        "2020-01-01T12:00:01Z",
    )
    .await;
    let storage = own_reports::storage::replayed(&log_cap).report;
    let temp_log =
        own_reports::storage::only(&storage).entries.iter().find(|e| e.source == source_id::LOG_CAPACITY).unwrap();
    assert!(temp_log.explanation.contains(&t!("view.storage.temp_log.active")));
    assert!(!temp_log.explanation.to_ascii_lowercase().contains("backup log"));

    // Tempdb XTP metadata memory: VARHEAP reservation vs disabled feature state.
    for (idx, case) in [TempdbMetadataMemoryCase::Reserved, TempdbMetadataMemoryCase::Disabled].into_iter().enumerate()
    {
        let (xtp_source, xtp_rows) = tempdb_metadata_memory_evidence(case);
        let (_, xtp_cap) = seal(
            xtp_source,
            xtp_rows,
            8_910_320 + idx as u64 * 10,
            EvidenceFamily::OperationalSamples,
            "2020-01-01T12:00:00Z",
            "2020-01-01T12:00:01Z",
        )
        .await;
        let xtp = crate::collected_resources::labelled_section_in(
            &xtp_cap,
            &culprit_portable_roster::builtin_roster(),
            culprit_mssql_portable::capture::LabelledSection::TempdbMetadataMemory,
        )
        .unwrap();
        if case == TempdbMetadataMemoryCase::Reserved {
            assert_eq!(xtp.report.value("metadata_enabled").unwrap().shown(), "1");
            assert_eq!(xtp.report.body.entries.len(), 1);
            assert_eq!(
                xtp.report.body.entries[0].explanation.text(),
                t!("view.tempdb_metadata_memory.usage.reservation")
            );
        } else {
            assert_eq!(xtp.report.value("metadata_enabled").unwrap().shown(), "0");
            assert!(xtp.report.body.entries.is_empty());
        }
    }

    // ADR/PVS persistent version store skip reason stays a mechanism observation without inventing rebuild ownership.
    let (pvs_source, pvs_rows) = cleanup_evidence(CleanupCase::PersistentVersions);
    let (_, pvs_cap) = seal(
        pvs_source,
        pvs_rows,
        8_910_350,
        EvidenceFamily::OperationalSamples,
        "2020-01-01T12:00:00Z",
        "2020-01-01T12:00:01Z",
    )
    .await;
    let pvs = crate::collected_resources::cleanup(&pvs_cap).unwrap();
    let pvs_entry = pvs
        .report
        .entries
        .iter()
        .find(|e| e.reference.source == culprit_mssql::read_sources::resources::PERSISTENT_VERSION_STORE.id)
        .unwrap();
    assert!(pvs_entry.explanation.contains(&t!("view.cleanup.pvs.off_row")));
    assert!(pvs.report.limitations.iter().any(|text| text.as_str() == t!("view.cleanup.limit.ownership")));

    // Shared tempdb PFS/GAM/SGAM page waits keep the waiting request in its application database without last-leaf advice.
    let (shared_source, shared_rows) = shared_page_wait_evidence_cases().remove(0);
    let (_, shared_cap) = seal(
        shared_source,
        shared_rows,
        8_910_370,
        EvidenceFamily::OperationalSamples,
        "2020-01-01T12:00:00Z",
        "2020-01-01T12:00:01Z",
    )
    .await;
    let shared_orig = shared_cap.verified_original().unwrap();
    let page_exp =
        explanations::original_observation_in(&shared_orig, 0, crate::fixture_admission::fixture_roster()).unwrap();
    assert!(page_exp.blames_no_statement() && page_exp.others().is_empty());
    let page_view =
        crate::collected_resources::page_waits_in(&shared_cap, None, &culprit_portable_roster::builtin_roster())
            .unwrap();
    assert!(!page_view.report.entries.is_empty());
    for entry in &page_view.report.entries {
        assert!(!entry.investigation.contains("OPTIMIZE_FOR_SEQUENTIAL_KEY"));
    }
    let TelemetryRecord::Operational(culprit_core::Observation {
        body:
            culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                culprit_core::facts::MssqlFact::PageWait(pw),
            )),
        ..
    }) = &shared_orig.records()[0].row().record
    else {
        panic!()
    };
    assert_eq!(pw.request.database.as_deref(), Some("db"));
    assert_eq!(pw.target.as_ref().unwrap().header.database_id, 2);

    // Bad estimate spill vs legitimate high-volume spill without misestimate.
    let spill_xml = |est: u64| {
        format!(
            r#"<ShowPlanXML Version="1.539" Build="16.0.1000.6" xmlns="http://schemas.microsoft.com/sqlserver/2004/07/showplan"><BatchSequence><Batch><Statements><StmtSimple StatementId="1" StatementText="SELECT customer, payload FROM dbo.orders ORDER BY payload" StatementType="SELECT" QueryHash="0x1111222233334444" StatementSubTreeCost="20"><QueryPlan>
<RelOp NodeId="0" PhysicalOp="Sort" LogicalOp="Sort" Parallel="false" EstimateRows="{est}" EstimatedTotalSubtreeCost="20">
  <OutputList><ColumnReference Database="[app]" Schema="[dbo]" Table="[orders]" Column="payload"/></OutputList>
  <Warnings><SpillToTempDb SpillLevel="2" SpilledThreadCount="1"/></Warnings>
  <RunTimeInformation><RunTimeCountersPerThread Thread="0" ActualRows="50000" ActualExecutions="1"/></RunTimeInformation>
  <Sort Distinct="false">
    <OrderBy><OrderByColumn Ascending="true"><ColumnReference Database="[app]" Schema="[dbo]" Table="[orders]" Column="payload"/></OrderByColumn></OrderBy>
    <RelOp NodeId="1" PhysicalOp="Clustered Index Scan" LogicalOp="Clustered Index Scan" Parallel="false" EstimateRows="{est}" EstimatedRowsRead="{est}" EstimatedTotalSubtreeCost="5">
      <OutputList><ColumnReference Database="[app]" Schema="[dbo]" Table="[orders]" Column="payload"/></OutputList>
      <RunTimeInformation><RunTimeCountersPerThread Thread="0" ActualRows="50000" ActualRowsRead="50000" ActualExecutions="1"/></RunTimeInformation>
      <IndexScan Ordered="false"><Object Database="[app]" Schema="[dbo]" Table="[orders]" Index="[pk_orders]" IndexKind="Clustered"/></IndexScan>
    </RelOp>
  </Sort>
</RelOp></QueryPlan></StmtSimple></Statements></Batch></BatchSequence></ShowPlanXML>"#
        )
    };
    let mut bad_est = culprit_core::analysis::mssql_plan_capture::parse_statement(&spill_xml(1), None).unwrap();
    let mut legit_vol = culprit_core::analysis::mssql_plan_capture::parse_statement(&spill_xml(50_000), None).unwrap();
    for plan in [&mut bad_est, &mut legit_vol] {
        let input =
            culprit_core::analysis::plan_presentation::PlanInput::from_view(crate::fixture_admission::admit_plan(plan));
        let insights = culprit_core::analysis::plan_presentation::insights_in(input).unwrap();
        plan.edit_portable(|plan| {
            plan.insights = Some(insights);
            Ok(())
        })
        .unwrap();
    }
    let bad_rules: std::collections::BTreeSet<_> =
        bad_est.insights.as_ref().unwrap().items.iter().map(|i| i.rule.as_str()).collect();
    let legit_rules: std::collections::BTreeSet<_> =
        legit_vol.insights.as_ref().unwrap().items.iter().map(|i| i.rule.as_str()).collect();
    assert!(bad_rules.contains("spill") && bad_rules.contains("misestimate"));
    assert!(legit_rules.contains("spill") && !legit_rules.contains("misestimate"));
    let _ = SourceOutcome {
        source: culprit_model::SourceId::parse(culprit_mssql::read_sources::activity::TASK_SPACE.id)
            .expect("a valid source identifier"),
        state: SourceState::Collected,
        reason: None,
    };
    let _ = TaskAllocationActivity::InternalObjects;
    let _ = EvidenceGapReason::MissingRows;
    let _ = reference(&shared_cap, 0);
    let _: &NativeProjection<'_> = &shared_orig;
}

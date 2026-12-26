use super::fixture::Fixture;
use crate::capture_fixtures::investigations::memory::focused_request_memory_evidence_with_peers;
use crate::capture_fixtures::observations::request_memory_evidence;
use crate::capture_fixtures::request_memory::maintenance_memory_evidence_cases;
use crate::capture_fixtures::request_memory::request_memory_evidence_cases;
use crate::capture_fixtures::request_memory::reservation_demand_evidence_cases;
use culprit_core::{
    EngineReport, EngineReportKind, SnapshotDraft as Snapshot, collected_resource_analysis::CollectedResourceAnalysis,
    evidence::EvidenceCapture, telemetry::*,
};
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_evidence::analytical::evidence::EvidenceGapReason;
use culprit_evidence::analytical::test_support::retained::OriginalRefusal;
use culprit_model::coverage::{SourceOutcome, SourceState};
use culprit_model::{
    error_detail::DeliveryProblem,
    identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind},
    plan::{DefinitionPayload, PayloadUnavailable},
    reports::memory_participants::MemoryParticipantsReport,
};
use culprit_mssql::own_reports::{MssqlReport, MssqlReportKind};
use culprit_mssql::request_work::memory::ExecutionGrantState;
use culprit_mssql_portable::reports::admission::GrantStatementRelationship;
use culprit_portable_roster::engine_ids;
use culprit_protocol::{CollectionTarget, SourcePartition, TelemetryStream};
use culprit_workspace::collected_resources;

fn grants(report: &EngineReport) -> Option<&MemoryParticipantsReport> {
    if let EngineReport::Mssql(MssqlReport::RequestMemory(report)) = report { Some(report) } else { None }
}

fn scanned(sections: &culprit_core::ReportSections) -> MemoryParticipantsReport {
    sections.engine_reports().find_map(grants).expect("a report about query memory").clone()
}

pub(crate) fn request_memory_in(
    capture: &EvidenceCapture,
    roster: &culprit_model::Roster,
) -> culprit_model::Result<CollectedResourceAnalysis<MemoryParticipantsReport>> {
    let kind = EngineReportKind::Mssql(MssqlReportKind::RequestMemory);
    let read = collected_resources::engine_report_in(capture, roster, kind)?;
    let report = grants(&read.report).expect("another report").clone();
    Ok(CollectedResourceAnalysis { context: read.context, report })
}

pub(super) fn request_memory(capture: &EvidenceCapture) -> CollectedResourceAnalysis<MemoryParticipantsReport> {
    request_memory_in(capture, &culprit_portable_roster::builtin_roster()).unwrap()
}

fn observations(rows: &[TelemetryRecord]) -> Vec<&ExecutionGrantObservation> {
    rows.iter()
        .map(|row| {
            let TelemetryRecord::Operational(culprit_core::Observation {
                body:
                    culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                        culprit_core::facts::MssqlFact::ExecutionGrant(grant),
                    )),
                ..
            }) = row
            else {
                panic!("grant fixture")
            };
            grant.as_ref()
        })
        .collect()
}

#[tokio::test]
async fn authenticated_workload_group_tempdb_replays_shared_history_without_a_query_failure_or_effective_cap() {
    let (source, rows) = request_memory_evidence_cases()
        .into_iter()
        .find(|(_, rows)| observations(rows).iter().any(|row| row.workload_group_tempdb.is_some()))
        .expect("native-shaped group tempdb corpus");
    let expected = {
        let snapshot = scan(&source, &rows);
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        scanned(&culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap().sections)
    };
    let fixture = Fixture::new(source.clone(), rows.clone()).await;
    let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
    let result = request_memory(&capture);
    assert_eq!(result.context.source, source);
    assert_eq!(result.report, expected);
    assert_eq!(result.report.entries.len(), 2);
    for entry in &result.report.entries {
        assert!(entry.explanation.contains(&culprit_model::t!("view.request_memory.tempdb.current", value = "0")));
        assert!(
            entry
                .explanation
                .contains(&culprit_model::t!("view.request_memory.tempdb.peak", value = "9007199254740993"))
        );
        assert!(entry.explanation.contains(&culprit_model::t!("view.request_memory.tempdb.violations", count = "3")));
        assert!(!entry.explanation.contains(&culprit_model::t!("view.request_memory.tempdb.violations", count = "6")));
        assert!(entry.qualified_request.is_some());
    }
    assert!(
        result
            .report
            .limitations
            .iter()
            .any(|text| text.as_str() == culprit_model::t!("view.request_memory.tempdb.limit"))
    );
    for record in &rows {
        let exported = ExportedRecord::new(&source, capture.capture(), record.clone()).unwrap();
        assert!(result.context.records.iter().any(|row| row.row == exported));
    }
    let content = serde_json::to_string(&result.report).unwrap();
    for private in ["SELECT payload", "9264", "fix_sql", "causal_share", "severity"] {
        assert!(!content.contains(private));
    }
}

fn native(source: &mut CollectionDescription) -> &mut StateSnapshotDescription {
    let SourceObservation::Snapshot { snapshot: native, header: None, scope: None } = &mut source.observation else {
        panic!("point fixture")
    };
    native
}

fn scan(source: &CollectionDescription, rows: &[TelemetryRecord]) -> Snapshot {
    let mut scan: Snapshot = serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap();
    let database = source.target.database().unwrap();
    scan.server.database = database.database.clone();
    scan.identity = Some(database.clone());
    let native = source.observation.snapshot().expect("native request-memory fixture");
    let coverage = &native.sources[0];
    scan.sources.retain(|source| source.source.as_str() != coverage.source);
    scan.sources.push(SourceOutcome {
        source: culprit_model::SourceId::parse(&coverage.source).expect("a valid source identifier"),
        state: coverage.state,
        reason: None,
    });
    let read = RequestMemorySnapshot {
        context: source.snapshot_read_context().unwrap(),
        source: coverage.source.clone(),
        observed_at: native.observed_from.clone(),
        observations: observations(rows).into_iter().cloned().collect(),
    };
    culprit_mssql::facts::scan::set_request_memory(&mut scan, Some(read)).unwrap();
    scan
}

#[tokio::test]
async fn authenticated_request_memory_reuses_scan_explanations_and_keeps_native_ownership_exact() {
    for (source, rows) in
        request_memory_evidence_cases().into_iter().chain([focused_request_memory_evidence_with_peers(3)])
    {
        let expected = {
            let snapshot = scan(&source, &rows);
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            scanned(&culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap().sections)
        };
        let fixture = Fixture::new(source.clone(), rows.clone()).await;
        let recovery_before = fixture.recovery_object_reads();
        let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
        assert!(capture.is_read_complete(), "{:?}", capture.gaps());
        let result = request_memory(&capture);
        assert_eq!(result.report, expected);
        assert_eq!(result.context.source, source);
        assert_eq!(result.context.records.len(), rows.len());
        assert_eq!(result.context.recovery_manifest_sha256, fixture.range.manifest_digest());
        for row in &rows {
            let expected = ExportedRecord::new(&source, capture.capture(), row.clone()).unwrap();
            assert!(result.context.records.iter().any(|actual| actual.row == expected));
        }
        let keys = observations(&rows).iter().map(|row| row.key().unwrap()).collect::<std::collections::BTreeSet<_>>();
        assert!(result.report.entries.iter().all(|entry| keys.contains(&entry.observation_key)));
        assert!(!serde_json::to_string(&result.report).unwrap().contains("SELECT payload"));
        assert_eq!(fixture.recovery_object_reads(), recovery_before);
        if let SourceObservation::Snapshot {
            header: None,
            scope:
                Some(culprit_core::facts::EngineFact::Mssql(culprit_core::facts::MssqlFact::FocusedRequestMemoryScope {
                    result: focused,
                })),
            ..
        } = &source.observation
        {
            let raw = observations(&rows);
            assert_eq!(focused.peers, 3);
            assert!(focused.matches_observations(raw.iter().copied()));
            assert_eq!(result.report.admission_resources.len(), 1);
            let resource = &result.report.admission_resources[0];
            assert_eq!(Some(&resource.resource), focused.resource.as_ref());
            assert_eq!(resource.participants.len(), 4);
            for grant in raw {
                assert!(
                    resource.participants.iter().any(|participant| participant.observation_identity == grant.identity)
                );
                if focused.is_peer(grant) {
                    assert_eq!(grant.statement_relationship, GrantStatementRelationship::Unresolved);
                    assert!(matches!(
                        grant.request.as_ref().unwrap().statement,
                        DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected }
                    ));
                }
            }
        }
    }
}

#[tokio::test]
async fn authenticated_admission_condition_keeps_original_shared_counters_and_acquisition_context() {
    let (source, rows) = request_memory_evidence_cases()
        .into_iter()
        .find(|(_, rows)| observations(rows).iter().any(|row| row.resource_observation.is_some()))
        .expect("native shared-resource corpus");
    let context = source.snapshot_read_context().unwrap();
    assert!(context.has_qualified_local_owner());
    assert!(matches!(&context.partition, SourcePartition::InstanceLocal { member: Some(member), .. }
        if member.kind == SharedResourceKind::Instance));
    let database = source.target.database().unwrap();
    assert!(observations(&rows).iter().all(|row| row.is_admission_participant(&database.database)));
    let original_waiter =
        observations(&rows).into_iter().find(|row| row.state == ExecutionGrantState::Waiting).unwrap();
    let fixture = Fixture::new(source.clone(), rows.clone()).await;
    let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
    assert!(capture.is_read_complete());
    let result = request_memory(&capture);
    let entry =
        result.report.entries.iter().find(|entry| entry.observation_identity == original_waiter.identity).unwrap();
    assert!(entry.explanation.contains(&culprit_model::t!(
        "view.request_memory.resource.below_required",
        available = "-64",
        required = "64",
        requested = "1024"
    )));
    assert!(entry.explanation.contains(&culprit_model::t!("view.request_memory.resource.limit")));
    assert!(entry.mechanism.is_none());
    let original = result
        .context
        .records
        .iter()
        .find_map(|row| match &row.row.record {
            TelemetryRecord::Operational(culprit_core::Observation {
                body:
                    culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                        culprit_core::facts::MssqlFact::ExecutionGrant(grant),
                    )),
                ..
            }) if grant.identity == original_waiter.identity => Some(grant.as_ref()),
            _ => None,
        })
        .unwrap();
    assert_eq!(original, original_waiter);
    assert_eq!(result.report, {
        let snapshot = scan(&source, &rows);
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        scanned(&culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap().sections)
    });
    assert!(
        result
            .report
            .limitations
            .iter()
            .any(|text| text.as_str() == culprit_model::t!("view.request_memory.limit.population"))
    );
}

#[tokio::test]
async fn a_missing_focused_subject_or_peer_remains_partial_without_completing_the_sealed_roster() {
    for missing_subject in [true, false] {
        let (source, mut rows) = focused_request_memory_evidence_with_peers(3);
        if !missing_subject {
            rows.swap(0, 1);
        }
        let fixture = Fixture::new(source.clone(), rows).await;
        let recovery_before = fixture.recovery_object_reads();
        fixture.remove_first_row(TelemetryStream::OperationalSamples);
        let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
        assert!(!capture.is_read_complete());
        let result = request_memory(&capture);
        assert_eq!(result.context.source, source);
        assert_eq!(result.report.source_state, Some(SourceState::Partial));
        assert_eq!(
            result.report.source_reason.as_deref(),
            Some(culprit_model::t!("engine.collected_resources.incomplete_read").as_str())
        );
        assert_eq!(result.context.records.len(), 3);
        assert_eq!(result.report.entries.len(), 3);
        assert_eq!(result.context.read_gaps.len(), 1);
        assert_eq!(result.context.read_gaps[0].reason, EvidenceGapReason::MissingRows);
        let SourceObservation::Snapshot {
            snapshot,
            header: None,
            scope:
                Some(culprit_core::facts::EngineFact::Mssql(culprit_core::facts::MssqlFact::FocusedRequestMemoryScope {
                    result: focused,
                })),
        } = &result.context.source.observation
        else {
            panic!()
        };
        assert_eq!(snapshot.records, 4);
        assert_eq!(snapshot.sources[0].state, SourceState::Collected);
        assert_eq!(focused.peers, 3);
        let native = result
            .context
            .records
            .iter()
            .map(|row| match &row.row.record {
                TelemetryRecord::Operational(culprit_core::Observation {
                    body:
                        culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                            culprit_core::facts::MssqlFact::ExecutionGrant(grant),
                        )),
                    ..
                }) => grant.as_ref(),
                _ => panic!(),
            })
            .collect::<Vec<_>>();
        assert_eq!(native.iter().any(|grant| focused.is_subject(grant)), !missing_subject);
        assert!(native.iter().all(|grant| focused.accepts_observation(grant)));
        assert!(!focused.matches_observations(native));
        assert_eq!(result.report.admission_resources.len(), 1);
        assert_eq!(
            result.report.admission_resources[0].participants.len(),
            3,
            "the view references only the readable subset"
        );
        assert!(
            result
                .report
                .limitations
                .iter()
                .any(|text| text.as_str() == culprit_model::t!("view.request_memory.limit.population"))
        );
        assert_eq!(capture.metrics().recovery_objects, 0);
        assert_eq!(fixture.recovery_object_reads(), recovery_before);
    }
}

#[tokio::test]
async fn missing_rows_and_publication_preserve_partial_readback_separately_from_native_coverage() {
    let (source, rows) = request_memory_evidence_cases().remove(0);
    let fixture = Fixture::new(source, rows).await;
    fixture.remove_first_row(TelemetryStream::OperationalSamples);
    let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
    let result = request_memory(&capture);
    assert_eq!(result.report.source_state, Some(SourceState::Partial));
    assert!(result.report.source_reason.is_some());
    assert_eq!(result.report.entries.len(), 1);
    let SourceObservation::Snapshot { snapshot: native, header: None, scope: None } =
        &result.context.source.observation
    else {
        panic!()
    };
    assert_eq!(native.sources[0].state, SourceState::Collected);
    assert!(result.context.read_gaps.iter().any(|gap| gap.reason == EvidenceGapReason::MissingRows));
    fixture.unpublish();
    let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
    let result = request_memory(&capture);
    assert!(result.report.entries.is_empty());
    assert_eq!(result.report.source_state, Some(SourceState::Partial));
    assert_eq!(result.context.read_gaps[0].reason, EvidenceGapReason::NotPublished);
}

#[tokio::test]
async fn restricted_and_recovery_only_statements_do_not_invent_an_allocator_or_bypass_payload_proofs() {
    let mssql_payload_roster = culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL]).unwrap();
    let mssql_payload_owner = mssql_payload_roster.require(&engine_ids::MSSQL).unwrap();
    let columns = (0..400).map(|column| format!("field_{column}")).collect::<Vec<_>>().join(", ");
    for statement in [
        DefinitionPayload::Unavailable { reason: PayloadUnavailable::Restricted },
        DefinitionPayload::sql_with_grammar(
            &format!("SELECT {columns} FROM dbo.orders WHERE customer_id=9264"),
            mssql_payload_owner.grammar(),
        ),
    ] {
        for native_statement_observed in [false, true] {
            let recovery_only = matches!(&statement, DefinitionPayload::Available { text, .. } if text.len() > 1024);
            let (source, mut rows) = request_memory_evidence(statement.clone(), true);
            assert!(source.snapshot_read_context().unwrap().has_qualified_local_owner());
            let TelemetryRecord::Operational(culprit_core::Observation {
                body:
                    culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                        culprit_core::facts::MssqlFact::ExecutionGrant(grant),
                    )),
                ..
            }) = &mut rows[0]
            else {
                panic!("native grant fixture")
            };
            let request = grant.request.as_mut().unwrap();
            request.statement_identity =
                native_statement_observed.then(|| NativeIdentity::new("native-current-statement"));
            let original_request = request.key.clone();
            assert!(grant.is_valid());
            let fixture = Fixture::new(source, rows).await;
            let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
            let result = request_memory(&capture);
            assert_eq!(result.context.source.observation.snapshot().unwrap().records, 1);
            if recovery_only {
                assert!(result.report.entries.is_empty());
                assert_eq!(result.report.source_state, Some(SourceState::Partial));
                assert!(result.context.read_gaps.iter().any(|gap| gap.reason == EvidenceGapReason::DetailInRecovery));
            } else {
                assert!(capture.is_read_complete());
                assert_eq!(result.report.entries.len(), 1);
                let entry = &result.report.entries[0];
                assert_eq!(entry.qualified_request.as_ref(), native_statement_observed.then_some(&original_request));
                let message = if native_statement_observed {
                    "view.request_memory.request.statement_unavailable"
                } else {
                    "view.request_memory.request.unqualified"
                };
                assert!(entry.explanation.contains(&culprit_model::i18n::t(message, &[])));
                let TelemetryRecord::Operational(culprit_core::Observation {
                    body:
                        culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                            culprit_core::facts::MssqlFact::ExecutionGrant(retained),
                        )),
                    ..
                }) = &capture.records()[0].row().record
                else {
                    panic!("retained grant")
                };
                assert!(matches!(
                    retained.request.as_ref().unwrap().statement,
                    DefinitionPayload::Unavailable { reason: PayloadUnavailable::Restricted }
                ));
                assert_eq!(retained.request.as_ref().unwrap().statement_identity.is_some(), native_statement_observed);
            }
        }
    }
}

#[tokio::test]
async fn wrong_scope_database_dataset_and_observation_bounds_cannot_acquire_request_memory_semantics() {
    for shape in
        ["shared-target", "dataset", "database", "scope", "outside-observation", "wrong-family", "mixed-points"]
    {
        let (mut source, mut rows) = if shape == "mixed-points" {
            request_memory_evidence_cases().remove(0)
        } else {
            request_memory_evidence(DefinitionPayload::Unavailable { reason: PayloadUnavailable::Restricted }, true)
        };
        let TelemetryRecord::Operational(culprit_core::Observation {
            body:
                culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                    culprit_core::facts::MssqlFact::ExecutionGrant(grant),
                )),
            ..
        }) = &mut rows[0]
        else {
            panic!()
        };
        match shape {
            "shared-target" => {
                source.target = CollectionTarget::Shared(SharedResourceIdentity {
                    engine: engine_ids::MSSQL,
                    kind: SharedResourceKind::Instance,
                    namespace: NativeIdentity::new("native-server"),
                    native: NativeIdentity::new("native-instance"),
                })
            }
            "dataset" => native(&mut source).dataset = SnapshotDataset::Operational,
            "database" => grant.request.as_mut().unwrap().database = Some("another-db".into()),
            "scope" => grant.scope = Some(culprit_model::MeasurementScope::Server),
            "outside-observation" => grant.observed_at = "2020-01-01T12:00:02Z".into(),
            "wrong-family" => {}
            "mixed-points" => grant.observed_at = "2020-01-01T12:00:00.500Z".into(),
            _ => unreachable!(),
        }
        let capture = match shape {
            "wrong-family" => Fixture::new(source, rows).await.read_families(&[EvidenceFamily::ResourceSamples]).await,
            "mixed-points" => {
                Fixture::new(source, rows).await.read_families(&[EvidenceFamily::OperationalSamples]).await
            }
            "dataset" => {
                Fixture::read_after_refusal(
                    source,
                    rows,
                    EvidenceFamily::OperationalSamples,
                    OriginalRefusal::UnscopedSample,
                )
                .await
            }
            _ => {
                Fixture::read_after_refusal(
                    source,
                    rows,
                    EvidenceFamily::OperationalSamples,
                    OriginalRefusal::MssqlDataset,
                )
                .await
            }
        };
        let error = request_memory_in(&capture, &culprit_portable_roster::builtin_roster()).unwrap_err();
        let problem = if matches!(shape, "shared-target" | "dataset" | "wrong-family") {
            DeliveryProblem::UnsupportedSchema
        } else {
            DeliveryProblem::Integrity
        };
        assert_eq!(error.detail, Some(culprit_model::error::ErrorDetail::Delivery(problem)), "{shape}");
    }
}

#[tokio::test]
async fn native_local_request_times_remain_independent_from_authenticated_utc_observation_bounds() {
    let (source, mut rows) =
        request_memory_evidence(DefinitionPayload::Unavailable { reason: PayloadUnavailable::Restricted }, true);
    let TelemetryRecord::Operational(row) = &mut rows[0] else { panic!() };
    let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
        culprit_core::facts::MssqlFact::ExecutionGrant(grant),
    )) = &mut row.body
    else {
        panic!()
    };
    grant.requested_without_offset = "2099-01-01T10:00:00.003".into();
    grant.granted_without_offset = Some("2099-01-01T10:00:00.006".into());
    grant.identity.qualifiers.insert("requested_without_offset".into(), grant.requested_without_offset.clone());
    row.key = grant.key().unwrap();
    let fixture = Fixture::new(source, rows.clone()).await;
    let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
    let result = request_memory(&capture);
    assert_eq!(result.report.entries.len(), 1);
    assert!(
        result
            .report
            .limitations
            .iter()
            .any(|text| text.as_str() == culprit_model::t!("view.request_memory.limit.clock"))
    );
    assert_eq!(
        result.context.records[0].row,
        ExportedRecord::new(capture.source(), capture.capture(), rows[0].clone()).unwrap()
    );
}

#[tokio::test]
async fn authenticated_reservation_sizes_replay_the_original_waiter_without_global_distribution_or_tempdb_usage_claims()
{
    for (index, (source, rows)) in reservation_demand_evidence_cases().into_iter().enumerate() {
        let expected = {
            let snapshot = scan(&source, &rows);
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            scanned(&culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap().sections)
        };
        let fixture = Fixture::new(source.clone(), rows.clone()).await;
        let recovery_before = fixture.recovery_object_reads();
        let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
        assert!(capture.is_read_complete());
        let result = request_memory(&capture);
        assert_eq!(result.report, expected);
        assert_eq!(result.context.source, source);
        assert_eq!(result.context.records.len(), rows.len());
        let waiter = observations(&rows).into_iter().find(|row| row.state == ExecutionGrantState::Waiting).unwrap();
        let entry = result.report.entries.iter().find(|entry| entry.observation_identity == waiter.identity).unwrap();
        let investigation = if index == 0 {
            culprit_model::t!("view.request_memory.demand.larger_investigation")
        } else {
            culprit_model::t!("view.request_memory.demand.several_investigation")
        };
        assert!(entry.investigation.starts_with(&investigation));
        assert_eq!(entry.qualified_request.as_ref(), waiter.request.as_ref().map(|request| &request.key));
        assert_eq!(entry.verify, culprit_model::t!("view.request_memory.resource.verify"));
        assert!(
            result
                .report
                .limitations
                .iter()
                .any(|text| text.as_str() == culprit_model::t!("view.request_memory.demand.limit"))
        );
        assert!(
            result
                .report
                .limitations
                .iter()
                .any(|text| text.as_str() == culprit_model::t!("view.request_memory.limit.population"))
        );
        assert_eq!(entry.mechanism, None);
        if index == 2 {
            assert_eq!(result.report.source_state, Some(SourceState::Partial));
            assert!(
                result
                    .report
                    .limitations
                    .iter()
                    .any(|text| text.as_str() == culprit_model::t!("view.memory_participants.limit.source_partial"))
            );
        }
        for row in &rows {
            let original = ExportedRecord::new(&source, capture.capture(), row.clone()).unwrap();
            assert!(result.context.records.iter().any(|record| record.row == original));
        }
        let json = serde_json::to_string(&result.report).unwrap();
        assert!(!json.contains("SELECT payload") && !json.contains("9007199254740993"));
        assert!(result.report.entries.iter().all(|entry| !entry.explanation.contains("9264")));
        assert_eq!(fixture.recovery_object_reads(), recovery_before);
    }
}

#[tokio::test]
async fn authenticated_memory_rebuild_roles_keep_the_original_request_and_reservation_separate() {
    for (index, (source, rows)) in maintenance_memory_evidence_cases().into_iter().enumerate() {
        let expected = {
            let snapshot = scan(&source, &rows);
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            scanned(&culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap().sections)
        };
        let fixture = Fixture::new(source.clone(), rows.clone()).await;
        let recovery_before = fixture.recovery_object_reads();
        let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
        let result = request_memory(&capture);
        assert_eq!(result.report, expected);
        assert_eq!(result.context.source, source);
        let native = observations(&rows);
        let waiter = native.iter().find(|row| row.state == ExecutionGrantState::Waiting).unwrap();
        let entry = result.report.entries.iter().find(|entry| entry.observation_identity == waiter.identity).unwrap();
        let expected = if index == 1 {
            culprit_model::t!("view.request_memory.maintenance.waiting")
        } else {
            culprit_model::t!("view.request_memory.maintenance.same_resource")
        };
        assert!(entry.explanation.contains(&expected));
        assert_eq!(entry.qualified_request.as_ref(), waiter.request.as_ref().map(|request| &request.key));
        assert!(entry.investigation.ends_with(&culprit_model::t!("view.request_memory.maintenance.investigate")));
        assert!(entry.verify.ends_with(&culprit_model::t!("view.request_memory.maintenance.verify")));
        assert_eq!(entry.mechanism, None);
        if index == 2 {
            assert_eq!(result.report.source_state, Some(SourceState::Partial));
            assert!(
                result
                    .report
                    .limitations
                    .iter()
                    .any(|text| text.as_str() == culprit_model::t!("view.memory_participants.limit.source_partial"))
            );
        }
        for row in &rows {
            let original = ExportedRecord::new(&source, capture.capture(), row.clone()).unwrap();
            assert!(result.context.records.iter().any(|record| record.row == original));
        }
        let json = serde_json::to_string(&result.report).unwrap();
        assert!(!json.contains("ALTER INDEX") && !json.contains("SELECT payload") && !json.contains("9264"));
        assert_eq!(fixture.recovery_object_reads(), recovery_before);
    }
}

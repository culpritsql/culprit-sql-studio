use super::fixture::Fixture;
use crate::capture_fixtures::page_waits::page_wait_evidence_cases;
use crate::capture_fixtures::page_waits::shared_page_wait_evidence_cases;
use culprit_core::{SnapshotDraft as Snapshot, telemetry::*};
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_evidence::analytical::evidence::EvidenceGapReason;
use culprit_model::coverage::{SourceOutcome, SourceState};
use culprit_model::{
    ActivityScopeBasis, CaptureIdentity,
    coverage::StateSourceCoverage,
    error_detail::{CollectionStop, DeliveryProblem},
    identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind},
    plan::{DefinitionPayload, PayloadUnavailable},
};
use culprit_mssql::request_work::page_waits::PageTargetScope;
use culprit_mssql::request_work::page_waits::{
    MSSQL_SHARED_TEMPDB_DATABASE_KIND, MSSQL_TEMPDB_PRIMARY_FILE_KIND, PageIndexOperationRelation, PageIndexOperations,
    PageWaitAddress, PageWaitRelation, PageWaitRequestState, PageWaitResolution,
};
use culprit_mssql_portable::reports::page_waits::PageTargetIdentityBasis;
use culprit_portable_roster::engine_ids;
use culprit_protocol::{ActivityWaitOwner, CollectionTarget, SourcePartition, TelemetryStream};
use culprit_workspace::collected_resources;

mod participation;

fn observations(rows: &[TelemetryRecord]) -> Vec<&PageWaitObservation> {
    rows.iter()
        .map(|row| {
            let TelemetryRecord::Operational(culprit_core::Observation {
                body:
                    culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                        culprit_core::facts::MssqlFact::PageWait(observation),
                    )),
                ..
            }) = row
            else {
                panic!("page-wait fixture")
            };
            observation.as_ref()
        })
        .collect()
}

fn scan(source: &CollectionDescription, rows: &[TelemetryRecord]) -> Snapshot {
    let mut scan: Snapshot = serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap();
    let database = source.target.database().unwrap();
    scan.server.database = database.database.clone();
    scan.identity = Some(database.clone());
    let SourceObservation::Snapshot {
        snapshot: native,
        header: None,
        scope: Some(culprit_core::facts::EngineFact::Mssql(culprit_core::facts::MssqlFact::PageWaitTargetsScope { .. })),
    } = &source.observation
    else {
        panic!()
    };
    let coverage = &native.sources[0];
    scan.sources.retain(|source| source.source.as_str() != coverage.source);
    scan.sources.push(SourceOutcome {
        source: culprit_model::SourceId::parse(&coverage.source).expect("a valid source identifier"),
        state: coverage.state,
        reason: None,
    });
    culprit_core::facts::mssql::set_page_waits(
        &mut scan,
        Some(PageWaitSnapshot {
            source: coverage.source.clone(),
            observed_from: native.observed_from.clone(),
            observed_until: native.observed_until.clone(),
            observations: observations(rows).into_iter().cloned().collect(),
        }),
    )
    .unwrap();
    scan
}

#[tokio::test]
async fn authenticated_page_targets_reuse_scan_explanations_and_reference_original_waiters_once() {
    let roster = culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL]).unwrap();
    let owner = roster.require(&engine_ids::MSSQL).unwrap();
    for (source, rows) in page_wait_evidence_cases() {
        let expected = if source.target.database().is_some() {
            culprit_core::analysis::analyze_admitted(scan(&source, &rows), &[], &roster, owner)
                .unwrap()
                .sections
                .page_waits()
                .cloned()
                .unwrap()
        } else {
            let coverage = &source.observation.snapshot().unwrap().sources[0];
            let outcome = SourceOutcome {
                source: culprit_model::SourceId::parse(&coverage.source).expect("a valid source identifier"),
                state: coverage.state,
                reason: None,
            };
            culprit_core::analysis::page_waits::explain(
                &observations(&rows),
                Some(&outcome),
                None,
                culprit_model::engine_access::EngineAccess::admitted(
                    culprit_portable_roster::builtin_roster()
                        .require(&culprit_portable_roster::engine_ids::MSSQL)
                        .unwrap(),
                ),
            )
            .unwrap()
        };
        let fixture = Fixture::new(source.clone(), rows.clone()).await;
        let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
        assert!(capture.is_read_complete(), "{:?}", capture.gaps());
        let result =
            collected_resources::page_waits_in(&capture, None, &culprit_portable_roster::builtin_roster()).unwrap();
        assert_eq!(result.report, expected);
        assert_eq!(result.context.source, source);
        assert_eq!(result.context.records.len(), rows.len());
        for row in observations(&rows) {
            let entry = result.report.entries.iter().find(|entry| entry.observation_key == row.key().unwrap()).unwrap();
            assert_eq!(entry.request_key, row.request.key);
            assert_eq!(entry.resource, row.resource);
            assert_eq!(
                entry.task,
                row.task_wait.as_ref().map(culprit_mssql_portable::reports::page_waits::PageWaitTaskReference::from)
            );
        }
        for row in &rows {
            let expected = ExportedRecord::new(&source, capture.capture(), row.clone()).unwrap();
            assert!(result.context.records.iter().any(|actual| actual.row == expected));
        }
        let report = serde_json::to_string(&result.report).unwrap();
        assert!(!report.contains("INSERT INTO") && !report.contains("SELECT payload"));
    }
}

#[tokio::test]
async fn changed_original_index_points_survive_recovery_without_becoming_a_current_page_or_leaf_remedy() {
    let cases = page_wait_evidence_cases()
        .into_iter()
        .filter(|(_, records)| {
            observations(records).iter().any(|row| {
                matches!(
                    row.index_operations.as_ref(),
                    Some(PageIndexOperations::Observed {
                        relation: PageIndexOperationRelation::ChangedTarget
                            | PageIndexOperationRelation::UnverifiedTarget,
                        ..
                    })
                )
            })
        })
        .collect::<Vec<_>>();
    assert_eq!(cases.len(), 2, "both existing original-generation refusal cases must be exercised");
    for (source, records) in cases {
        let original = (*observations(&records)[0]).clone();
        assert_eq!(original.resolution, PageWaitResolution::ChangedMetadata);
        assert!(original.target.is_none());
        let fixture = Fixture::new(source.clone(), records.clone()).await;
        let captured = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
        let before = fixture.recovery_object_reads();
        let analysis =
            collected_resources::page_waits_in(&captured, None, &culprit_portable_roster::builtin_roster()).unwrap();
        assert_eq!(fixture.recovery_object_reads(), before, "analysis must use only its authenticated original");
        assert_eq!(analysis.report.entries.len(), 1);
        let entry = &analysis.report.entries[0];
        assert_eq!(entry.investigation, culprit_model::t!("view.page_waits.investigation.unresolved"));
        assert!(entry.explanation.contains(&culprit_model::t!("view.page_waits.unresolved.changed_metadata")));
        assert_eq!(entry.request_key, original.request.key);
        assert_eq!(entry.resource, original.resource);
        let retained = &analysis.context.records[0].row;
        assert_eq!(retained, &ExportedRecord::new(&source, captured.capture(), records[0].clone()).unwrap());
        let TelemetryRecord::Operational(row) = &retained.record else { panic!() };
        let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
            culprit_core::facts::MssqlFact::PageWait(retained),
        )) = &row.body
        else {
            panic!()
        };
        assert_eq!(retained.as_ref(), &original, "later interpretation cannot repair or erase stale native fields");
    }
}

fn task_cases() -> impl Iterator<Item = (CollectionDescription, Vec<TelemetryRecord>)> {
    page_wait_evidence_cases()
        .into_iter()
        .filter(|(_, rows)| observations(rows).iter().any(|row| row.task_wait.is_some()))
}

#[tokio::test]
async fn parallel_page_workers_survive_unrelated_or_absent_coordinator_waits_without_collapsing_the_request() {
    let (source, rows) = task_cases()
        .find(|(_, rows)| {
            observations(rows)
                .iter()
                .any(|row| row.resource.kind == culprit_model::wait_resources::WaitResourceKind::PageIo)
        })
        .unwrap();
    let expected = observations(&rows);
    let first = expected[0];
    let second = expected[1];
    assert_eq!(first.request.key, second.request.key);
    assert_eq!(first.resource, second.resource);
    assert_ne!(first.key().unwrap(), second.key().unwrap());
    assert_eq!(first.request.wait.as_ref().unwrap().native_type.as_deref(), Some("CXCONSUMER"));
    assert!(expected.iter().any(|row| row.request.wait.is_none()));
    let fixture = Fixture::new(source, rows.clone()).await;
    let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
    assert!(capture.is_read_complete(), "{:?}", capture.gaps());
    let result =
        collected_resources::page_waits_in(&capture, None, &culprit_portable_roster::builtin_roster()).unwrap();
    assert_eq!(result.report.entries.len(), expected.len());
    assert_eq!(result.context.records.len(), expected.len());
    let keys = result
        .report
        .entries
        .iter()
        .map(|entry| entry.observation_key.as_str())
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(keys.len(), expected.len());
    for row in expected {
        let task = row.task_wait.as_ref().unwrap();
        let entry = result.report.entries.iter().find(|entry| entry.observation_key == row.key().unwrap()).unwrap();
        assert_eq!(entry.request_key, row.request.key);
        assert_eq!(entry.task, Some(culprit_mssql_portable::reports::page_waits::PageWaitTaskReference::from(task)));
        assert_eq!(entry.resource, task.resource);
        assert_eq!(row.observed_wait().elapsed_ms, task.wait_duration_ms);
        let title = if task.wait_type.starts_with("PAGEIOLATCH_") {
            culprit_model::t!("view.page_waits.io.title")
        } else {
            culprit_model::t!("view.page_waits.memory.title")
        };
        assert_eq!(entry.title, title);
    }
    assert_eq!(first.task_wait.as_ref().unwrap().wait_duration_ms, Some(culprit_model::Counter::new(250)));
    assert_eq!(second.task_wait.as_ref().unwrap().wait_duration_ms, Some(culprit_model::Counter::new(0)));
}

#[tokio::test]
async fn native_task_owner_sentinels_and_addresses_stay_raw_without_becoming_owner_or_query_links() {
    let (source, rows) = task_cases()
        .find(|(_, rows)| {
            observations(rows).iter().any(|row| row.task_wait.as_ref().unwrap().blocking_session_id == Some(-99))
        })
        .unwrap();
    let expected_owners = observations(&rows)
        .iter()
        .map(|row| row.task_wait.as_ref().unwrap().blocking_session_id)
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(expected_owners, [Some(-99), Some(-4), Some(-3), Some(-2), Some(0), Some(91), None].into());
    let fixture = Fixture::new(source, rows.clone()).await;
    let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
    assert!(capture.is_read_complete(), "{:?}", capture.gaps());
    let result =
        collected_resources::page_waits_in(&capture, None, &culprit_portable_roster::builtin_roster()).unwrap();
    assert_eq!(result.report.entries.len(), rows.len());
    for original in &rows {
        assert!(result.context.records.iter().any(|row| &row.row.record == original));
    }
    for entry in &result.report.entries {
        assert_eq!(entry.request_key.session.id, "72", "the waiter does not inherit a blocking session's identity");
    }
    assert!(
        result
            .report
            .limitations
            .iter()
            .any(|text| text.as_str() == culprit_model::t!("view.page_waits.limit.ownership"))
    );
    let rendered = serde_json::to_string(&result.report).unwrap();
    for private_native_field in ["blocking_session_id", "blocking_task_address", "INSERT INTO", "native-sql-"] {
        assert!(!rendered.contains(private_native_field), "{private_native_field}");
    }
}

#[tokio::test]
async fn ended_and_changed_tasks_keep_original_page_and_index_points_without_current_sql_or_plan_links() {
    let (source, rows) = task_cases()
        .find(|(_, rows)| {
            observations(rows).iter().any(|row| row.after_check.as_ref().unwrap().wait == PageWaitRelation::Different)
        })
        .unwrap();
    let fixture = Fixture::new(source, rows.clone()).await;
    let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
    assert!(capture.is_read_complete(), "{:?}", capture.gaps());
    let result =
        collected_resources::page_waits_in(&capture, None, &culprit_portable_roster::builtin_roster()).unwrap();
    assert_eq!(result.report.source_state, Some(SourceState::Partial));
    for row in observations(&rows) {
        assert!(row.statement_identity.is_none() && row.plan_identity.is_none());
        assert!(row.request.statement.is_available(), "original statement context survives independently");
        assert!(matches!(
            row.after_check.as_ref().unwrap().wait,
            PageWaitRelation::NoLongerObserved | PageWaitRelation::Different | PageWaitRelation::Unqualified
        ));
        assert_eq!(row.target.as_ref().unwrap().header.page_id, 42);
        assert!(matches!(
            row.index_operations,
            Some(PageIndexOperations::Observed { relation: PageIndexOperationRelation::CheckedTarget, .. })
        ));
        let entry = result.report.entries.iter().find(|entry| entry.observation_key == row.key().unwrap()).unwrap();
        assert!(entry.task.is_some());
        assert_eq!(entry.resource, row.resource);
        let original = rows
            .iter()
            .find(|record| matches!(record, TelemetryRecord::Operational(op) if op.key == row.key().unwrap()))
            .unwrap();
        assert!(result.context.records.iter().any(|record| &record.row.record == original));
    }
}

#[tokio::test]
async fn mismatched_task_request_clock_or_ended_statement_proof_cannot_be_exported_or_explained() {
    let roster = culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL]).unwrap();
    let owner = roster.require(&engine_ids::MSSQL).unwrap();
    let (source, rows) = task_cases().next().unwrap();
    let fixture = Fixture::new(source.clone(), rows.clone()).await;
    let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
    for field in ["session", "request", "task-address", "task-clock", "wait-kind", "ended-with-statement-link"] {
        let mut broken = rows.clone();
        let TelemetryRecord::Operational(record) = &mut broken[0] else { panic!() };
        let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
            culprit_core::facts::MssqlFact::PageWait(row),
        )) = &mut record.body
        else {
            panic!()
        };
        let task = row.task_wait.as_mut().unwrap();
        match field {
            "session" => task.session_id = 99,
            "request" => task.request_id = 99,
            "task-address" => task.task_address = "0000000000000000".into(),
            "task-clock" => task.observed_at = "2020-01-01T12:00:00.400000000Z".into(),
            "wait-kind" => task.wait_type = "PAGEIOLATCH_SH".into(),
            "ended-with-statement-link" => row.after_check.as_mut().unwrap().wait = PageWaitRelation::NoLongerObserved,
            _ => unreachable!(),
        }
        assert!(!row.is_valid(), "{field}");
        record.key = row.key().unwrap();
        assert!(ExportedRecord::new(&source, capture.capture(), broken[0].clone()).is_err(), "{field}");
        let rejected = culprit_core::analysis::analyze_admitted(scan(&source, &broken), &[], &roster, owner).unwrap();
        assert!(rejected.sections.page_waits().is_none(), "{field}");
    }
}

#[tokio::test]
async fn request_rechecks_preserve_original_waiters_and_independent_page_metadata_without_checked_statement_links() {
    let (source, rows) = page_wait_evidence_cases().remove(1);
    let fixture = Fixture::new(source, rows).await;
    let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
    let result =
        collected_resources::page_waits_in(&capture, None, &culprit_portable_roster::builtin_roster()).unwrap();
    assert_eq!(result.report.source_state, Some(SourceState::Partial));
    for request in [PageWaitRequestState::Changed, PageWaitRequestState::Missing, PageWaitRequestState::Unverified] {
        let native = result
            .context
            .records
            .iter()
            .find_map(|row| match &row.row.record {
                TelemetryRecord::Operational(culprit_core::Observation {
                    body:
                        culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                            culprit_core::facts::MssqlFact::PageWait(observation),
                        )),
                    ..
                }) if observation.after_check.as_ref().is_some_and(|check| check.request == request) => {
                    Some(observation)
                }
                _ => None,
            })
            .unwrap();
        assert!(native.request.key.request.is_some());
        assert!(native.request.statement.is_available(), "the originally observed SQL is retained as context");
        assert!(native.statement_identity.is_none() && native.plan_identity.is_none());
        assert_eq!(native.after_check.as_ref().unwrap().wait, PageWaitRelation::Unqualified);
        assert_eq!(native.target.is_some(), native.resolution == PageWaitResolution::ObservedAtBothBounds);
        if request == PageWaitRequestState::Changed {
            assert_eq!(
                native.target.as_ref().unwrap().header.page_id,
                66,
                "independent header proof survives a changed requester"
            );
        }
        assert!(result.report.entries.iter().any(|entry| entry.observation_key == native.key().unwrap()));
    }
}

#[tokio::test]
async fn ended_waits_and_missing_requests_do_not_erase_independently_checked_original_page_targets() {
    let (source, mut rows) = page_wait_evidence_cases().remove(1);
    let TelemetryRecord::Operational(culprit_core::Observation {
        body:
            culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                culprit_core::facts::MssqlFact::PageWait(row),
            )),
        ..
    }) = &mut rows[2]
    else {
        panic!()
    };
    row.after_check.as_mut().unwrap().request = PageWaitRequestState::Missing;
    let fixture = Fixture::new(source, rows).await;
    let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
    let result =
        collected_resources::page_waits_in(&capture, None, &culprit_portable_roster::builtin_roster()).unwrap();
    let native = result
        .context
        .records
        .iter()
        .filter_map(|row| match &row.row.record {
            TelemetryRecord::Operational(culprit_core::Observation {
                body:
                    culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                        culprit_core::facts::MssqlFact::PageWait(observation),
                    )),
                ..
            }) => Some(observation),
            _ => None,
        })
        .collect::<Vec<_>>();
    let ended = native
        .iter()
        .find(|row| row.after_check.as_ref().is_some_and(|check| check.wait == PageWaitRelation::NoLongerObserved))
        .unwrap();
    assert_eq!(ended.after_check.as_ref().unwrap().request, PageWaitRequestState::SameStatement);
    assert!(ended.target.is_some() && ended.statement_identity.is_some() && ended.plan_identity.is_some());
    let missing = native
        .iter()
        .find(|row| {
            row.after_check.as_ref().is_some_and(|check| check.request == PageWaitRequestState::Missing)
                && row.target.is_some()
        })
        .unwrap();
    assert_eq!(missing.target.as_ref().unwrap().header.page_id, 66);
    assert!(missing.statement_identity.is_none() && missing.plan_identity.is_none());
    assert_eq!(missing.request.wait.as_ref().unwrap().native_type.as_deref(), Some("PAGELATCH_EX"));
    for row in [ended, missing] {
        assert!(
            result
                .report
                .entries
                .iter()
                .any(|entry| entry.request_key == row.request.key && entry.resource == row.resource)
        );
    }
}

#[tokio::test]
async fn missing_page_rows_and_publication_are_store_gaps_without_rewriting_native_history() {
    let (source, rows) = page_wait_evidence_cases().remove(0);
    let fixture = Fixture::new(source, rows).await;
    fixture.remove_first_row(TelemetryStream::OperationalSamples);
    let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
    let result =
        collected_resources::page_waits_in(&capture, None, &culprit_portable_roster::builtin_roster()).unwrap();
    assert_eq!(result.report.source_state, Some(SourceState::Partial));
    assert_eq!(result.report.entries.len(), 1);
    assert!(result.report.source_reason.is_some());
    assert_eq!(result.context.source.observation.snapshot().unwrap().sources[0].state, SourceState::Partial);
    assert!(result.context.read_gaps.iter().any(|gap| gap.reason == EvidenceGapReason::MissingRows));
    fixture.unpublish();
    let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
    let result =
        collected_resources::page_waits_in(&capture, None, &culprit_portable_roster::builtin_roster()).unwrap();
    assert!(result.report.entries.is_empty());
    assert_eq!(result.report.source_state, Some(SourceState::Partial));
    assert_eq!(result.context.read_gaps[0].reason, EvidenceGapReason::NotPublished);
}

#[test]
fn page_export_rejects_wrong_subject_dataset_database_and_observation_bounds_before_archiving() {
    let capture = CaptureIdentity { observation_id: "invalid-page-scope".into(), revision: None };
    for shape in ["shared-target", "dataset", "database", "before-bounds", "after-bounds"] {
        let (mut source, mut rows) = page_wait_evidence_cases().remove(0);
        let TelemetryRecord::Operational(culprit_core::Observation {
            body:
                culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                    culprit_core::facts::MssqlFact::PageWait(row),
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
            "dataset" => {
                let SourceObservation::Snapshot {
                    snapshot: native,
                    header: None,
                    scope:
                        Some(culprit_core::facts::EngineFact::Mssql(culprit_core::facts::MssqlFact::PageWaitTargetsScope {
                            ..
                        })),
                } = &mut source.observation
                else {
                    panic!()
                };
                native.dataset = SnapshotDataset::Operational;
            }
            "database" => row.request.database = Some("another-db".into()),
            "before-bounds" => row.observed_from = "2020-01-01T11:59:59Z".into(),
            "after-bounds" => row.observed_until = "2020-01-01T12:00:02Z".into(),
            _ => unreachable!(),
        }
        let error = ExportedRecord::new(&source, &capture, rows[0].clone()).unwrap_err();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::InvalidPage, "{shape}");
    }
}

#[tokio::test]
async fn an_unrelated_archive_family_cannot_acquire_page_target_semantics() {
    let (source, rows) = page_wait_evidence_cases().remove(0);
    let fixture = Fixture::new(source, rows).await;
    let capture = fixture.read_families(&[EvidenceFamily::ResourceSamples]).await;
    assert_eq!(
        collected_resources::page_waits_in(&capture, None, &culprit_portable_roster::builtin_roster())
            .unwrap_err()
            .detail,
        Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::UnsupportedSchema))
    );
}

#[tokio::test]
async fn explicit_shared_snapshots_and_focus_retain_actual_resource_authority_and_the_original_application_waiter() {
    let mut focused = 0;
    for (source, rows) in shared_page_wait_evidence_cases() {
        let fixture = Fixture::new(source.clone(), rows.clone()).await;
        let reads_before = fixture.recovery_object_reads();
        let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
        let analyzed =
            collected_resources::page_waits_in(&capture, None, &culprit_portable_roster::builtin_roster()).unwrap();
        assert_eq!(analyzed.context.source.target, source.target);
        assert_eq!(analyzed.context.source.partition, source.partition);
        assert_eq!(analyzed.report.source_state, Some(source.observation.snapshot().unwrap().sources[0].state));
        assert_eq!(fixture.recovery_object_reads(), reads_before);
        for original in observations(&rows) {
            let restored = analyzed
                .context
                .records
                .iter()
                .find_map(|record| match &record.row.record {
                    TelemetryRecord::Operational(culprit_core::Observation {
                        body:
                            culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                                culprit_core::facts::MssqlFact::PageWait(page),
                            )),
                        ..
                    }) => Some(page.as_ref()),
                    _ => None,
                })
                .unwrap();
            assert_eq!(restored, original);
            assert_eq!(restored.request.database.as_deref(), Some("db"));
            assert!(matches!(restored.target.as_ref().unwrap().scope, PageTargetScope::SharedResource { .. }));
            assert!(
                restored
                    .request
                    .wait
                    .as_ref()
                    .unwrap()
                    .owners
                    .iter()
                    .all(|owner| matches!(owner, ActivityWaitOwner::Unknown { .. }))
            );
            assert!(culprit_core::telemetry::page_wait_fits_source(restored, &source));
            for field in ["owner", "epoch", "bounds"] {
                let mut wrong = source.clone();
                match field {
                    "owner" => {
                        let CollectionTarget::Shared(resource) = &mut wrong.target else { panic!() };
                        resource.native.id = "wrong-native-owner".into();
                    }
                    "epoch" => {
                        let SourcePartition::InstanceLocal { epoch, .. } = &mut wrong.partition else { panic!() };
                        *epoch = Some("wrong-native-epoch".into());
                    }
                    "bounds" => {
                        let frame = match &mut wrong.observation {
                            SourceObservation::Snapshot {
                                snapshot: frame,
                                header: None,
                                scope:
                                    Some(culprit_core::facts::EngineFact::Mssql(
                                        culprit_core::facts::MssqlFact::PageWaitTargetsScope { .. },
                                    )),
                            }
                            | SourceObservation::Snapshot {
                                snapshot: frame,
                                header: None,
                                scope:
                                    Some(culprit_core::facts::EngineFact::Mssql(
                                        culprit_core::facts::MssqlFact::FocusedPageWaitScope { .. },
                                    )),
                            } => frame,
                            _ => panic!(),
                        };
                        frame.observed_from = restored.observed_from.clone();
                    }
                    _ => unreachable!(),
                }
                assert!(!culprit_core::telemetry::page_wait_fits_source(restored, &wrong), "{field}");
            }
        }
        if let SourceObservation::Snapshot {
            header: None,
            scope:
                Some(culprit_core::facts::EngineFact::Mssql(culprit_core::facts::MssqlFact::FocusedPageWaitScope {
                    result,
                    ..
                })),
            ..
        } = &source.observation
        {
            focused += 1;
            assert!(result.focus.participant().target.database().is_some());
            assert!(matches!(source.target, CollectionTarget::Shared(_)));
            assert!(result.focus.matches_capture_scope(&source));
            assert!(result.accepts_observation(observations(&rows)[0]));
        }
    }
    assert_eq!(focused, 1, "the shared focused path is a real archived adapter case");
}

#[tokio::test]
async fn archived_primary_tempdb_maps_retain_the_guarded_basis_without_manufacturing_a_file_guid_or_lsn() {
    let mut pages = std::collections::BTreeSet::new();
    for (source, rows) in shared_page_wait_evidence_cases().into_iter().filter(|(_, rows)| {
        observations(rows).iter().any(|row| {
            row.target
                .as_ref()
                .is_some_and(|target| target.identity_basis == PageTargetIdentityBasis::LocalTempdbPrimaryFileEpoch)
        })
    }) {
        let fixture = Fixture::new(source.clone(), rows.clone()).await;
        let reads_before = fixture.recovery_object_reads();
        let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
        assert!(capture.is_read_complete(), "{:?}", capture.gaps());
        let analyzed =
            collected_resources::page_waits_in(&capture, None, &culprit_portable_roster::builtin_roster()).unwrap();
        assert_eq!(fixture.recovery_object_reads(), reads_before, "the inline schema needs no extra recovery object");
        assert_eq!(analyzed.context.records[0].row.record, rows[0]);
        let restored = observations(std::slice::from_ref(&analyzed.context.records[0].row.record))[0];
        let target = restored.target.as_ref().unwrap();
        assert_eq!(target.identity_basis, PageTargetIdentityBasis::LocalTempdbPrimaryFileEpoch);
        assert_eq!(target.header.database_id, 2);
        assert_eq!(target.header.file_id, 1);
        assert_eq!(target.database.id, "2");
        assert_eq!(target.database.qualifiers["kind"], MSSQL_SHARED_TEMPDB_DATABASE_KIND);
        assert_eq!(target.file.id, "1");
        assert_eq!(target.file.qualifiers["kind"], MSSQL_TEMPDB_PRIMARY_FILE_KIND);
        assert_eq!(target.file.qualifiers["file_type"], "0");
        assert_eq!(target.file.qualifiers["file_state"], "0");
        for field in ["file_guid", "create_lsn", "drop_lsn"] {
            assert!(!target.file.qualifiers.contains_key(field), "missing native {field} stays unknown");
        }
        assert!(target.header.lsn.is_none());
        assert!(target.object.is_none());
        assert_eq!(restored.request.database.as_deref(), Some("db"));
        let PageTargetScope::SharedResource { context } = &target.scope else { panic!("shared native scope") };
        assert_eq!(context.target, source.target);
        assert_eq!(context.partition, source.partition);
        assert_eq!(context.database_writable, None);
        assert!(
            analyzed
                .report
                .limitations
                .iter()
                .any(|text| text.as_str() == culprit_model::t!("view.page_waits.limit.ownership"))
        );
        assert!(
            analyzed
                .report
                .limitations
                .iter()
                .any(|text| text.as_str() == culprit_model::t!("view.page_waits.limit.bounds"))
        );
        assert_eq!(analyzed.report.entries.len(), 1);
        assert!(
            analyzed.report.entries[0]
                .explanation
                .contains(&culprit_model::t!("view.page_waits.target.primary_file_epoch")),
            "the same qualified basis reaches the compact CLI and MCP explanations"
        );
        assert!(
            serde_json::to_string(&analyzed)
                .unwrap()
                .contains("\"identity_basis\":\"local-tempdb-primary-file-epoch\""),
            "the SDK and CLI JSON keep the original typed identity basis"
        );
        pages.insert(target.header.page_id);
    }
    assert_eq!(pages, [1, 2, 3].into(), "all three native allocation-map kinds exercise the shared replay path");
}

#[tokio::test]
async fn an_empty_shared_focused_result_still_requires_the_original_native_member_and_captured_source_scope() {
    let (mut source, _) = shared_page_wait_evidence_cases()
        .into_iter()
        .find(|(source, _)| {
            matches!(
                source.observation,
                SourceObservation::Snapshot {
                    header: None,
                    scope: Some(culprit_core::facts::EngineFact::Mssql(
                        culprit_core::facts::MssqlFact::FocusedPageWaitScope { .. }
                    )),
                    ..
                }
            )
        })
        .unwrap();
    let SourceObservation::Snapshot {
        snapshot,
        header: None,
        scope:
            Some(culprit_core::facts::EngineFact::Mssql(culprit_core::facts::MssqlFact::FocusedPageWaitScope { result })),
    } = &mut source.observation
    else {
        panic!()
    };
    snapshot.records = 0;
    snapshot.sources[0] = StateSourceCoverage::observed(snapshot.sources[0].source.clone(), 0, false);
    result.request = PageWaitRequestState::Missing;
    result.wait = PageWaitRelation::Unqualified;
    let fixture = Fixture::new(source.clone(), vec![]).await;
    let captured = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
    let analyzed =
        collected_resources::page_waits_in(&captured, None, &culprit_portable_roster::builtin_roster()).unwrap();
    assert!(analyzed.report.entries.is_empty());
    assert_eq!(analyzed.report.source_state, Some(SourceState::Partial));
    for change in ["target-owner", "partition-owner"] {
        let mut wrong = source.clone();
        match change {
            "target-owner" => {
                let CollectionTarget::Shared(resource) = &mut wrong.target else { panic!() };
                resource.native.id = "another-native-instance".into();
            }
            "partition-owner" => {
                let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut wrong.partition else {
                    panic!()
                };
                member.native.id = "another-native-instance".into();
            }
            _ => unreachable!(),
        }
        assert!(wrong.observation.covers_request());
        let fixture = Fixture::new(wrong, vec![]).await;
        let captured = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
        assert!(captured.records().is_empty());
        assert_eq!(
            collected_resources::page_waits_in(&captured, None, &culprit_portable_roster::builtin_roster())
                .unwrap_err()
                .detail,
            Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::Integrity)),
            "{change}"
        );
    }
}

#[tokio::test]
async fn restricted_and_recovery_only_page_sql_follow_the_existing_payload_inventory_and_proof_rules() {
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
        let recovery_only = matches!(&statement, DefinitionPayload::Available { text, .. } if text.len() > 1024);
        let (source, mut rows) = page_wait_evidence_cases().remove(0);
        let TelemetryRecord::Operational(culprit_core::Observation {
            body:
                culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                    culprit_core::facts::MssqlFact::PageWait(row),
                )),
            ..
        }) = &mut rows[0]
        else {
            panic!()
        };
        row.request.statement = statement;
        let fixture = Fixture::new(source, rows).await;
        let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
        let result =
            collected_resources::page_waits_in(&capture, None, &culprit_portable_roster::builtin_roster()).unwrap();
        if recovery_only {
            assert_eq!(result.report.entries.len(), 1);
            assert_eq!(result.report.source_state, Some(SourceState::Partial));
            assert!(result.context.read_gaps.iter().any(|gap| gap.reason == EvidenceGapReason::DetailInRecovery));
        } else {
            assert!(capture.is_read_complete());
            assert_eq!(result.report.entries.len(), 2);
        }
    }
}

#[tokio::test]
async fn unresolved_waiters_from_another_scope_remain_unowned_original_context() {
    let (source, mut rows) = page_wait_evidence_cases().remove(1);
    let TelemetryRecord::Operational(record) = &mut rows[2] else { panic!() };
    let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
        culprit_core::facts::MssqlFact::PageWait(row),
    )) = &mut record.body
    else {
        panic!()
    };
    row.resolution = PageWaitResolution::OutsideDatabase;
    row.target = None;
    row.request.scope = ActivityScopeBasis::OtherDatabase;
    row.request.database = Some("outside-db".into());
    row.resource.native.id = "99:1:42".into();
    row.observed_address = Some(PageWaitAddress { database_id: 99, file_id: 1, page_id: 42 });
    row.request.wait.as_mut().unwrap().identified_resources = vec![row.resource.clone()];
    record.key = row.key().unwrap();
    let original = record.clone();
    let fixture = Fixture::new(source, rows).await;
    let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
    let result =
        collected_resources::page_waits_in(&capture, None, &culprit_portable_roster::builtin_roster()).unwrap();
    assert!(result.context.records.iter().any(|row| row.row.record == TelemetryRecord::Operational(original.clone())));
    assert!(result.report.entries.iter().any(|entry| entry.observation_key == original.key));
}

#[tokio::test]
async fn mismatched_page_coordinates_cannot_enter_authenticated_export_or_a_scan_explanation() {
    let roster = culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL]).unwrap();
    let owner = roster.require(&engine_ids::MSSQL).unwrap();
    let (source, rows) = page_wait_evidence_cases().remove(0);
    let fixture = Fixture::new(source.clone(), rows.clone()).await;
    let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
    for field in ["database", "file", "page", "missing-address"] {
        let mut broken = rows.clone();
        let TelemetryRecord::Operational(culprit_core::Observation {
            body:
                culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                    culprit_core::facts::MssqlFact::PageWait(row),
                )),
            ..
        }) = &mut broken[0]
        else {
            panic!()
        };
        match field {
            "database" => row.target.as_mut().unwrap().header.database_id = 99,
            "file" => row.target.as_mut().unwrap().header.file_id = 99,
            "page" => row.target.as_mut().unwrap().header.page_id = 99,
            "missing-address" => row.observed_address = None,
            _ => unreachable!(),
        }
        assert!(!row.is_valid(), "{field}");
        assert!(ExportedRecord::new(&source, capture.capture(), broken[0].clone()).is_err(), "{field}");
        let rejected = culprit_core::analysis::analyze_admitted(scan(&source, &broken), &[], &roster, owner).unwrap();
        assert!(rejected.sections.page_waits().is_none(), "{field}");
        assert!(
            rejected
                .snapshot
                .sources
                .iter()
                .any(|outcome| outcome.source.as_str() == source.observation.snapshot().unwrap().sources[0].source
                    && outcome.state == SourceState::Unavailable)
        );
    }
}

#[tokio::test]
async fn unparseable_original_page_address_survives_authenticated_readback_without_a_mapped_header() {
    let (source, mut rows) = page_wait_evidence_cases().remove(0);
    let TelemetryRecord::Operational(record) = &mut rows[0] else { panic!() };
    let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
        culprit_core::facts::MssqlFact::PageWait(row),
    )) = &mut record.body
    else {
        panic!()
    };
    row.resource.native.id = "provider-specific-undecoded-page".into();
    row.request.wait.as_mut().unwrap().identified_resources = vec![row.resource.clone()];
    row.observed_address = None;
    row.target = None;
    row.resolution = PageWaitResolution::UnrecognizedAddress;
    record.key = row.key().unwrap();
    let original = record.clone();
    let fixture = Fixture::new(source, rows).await;
    let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
    let result =
        collected_resources::page_waits_in(&capture, None, &culprit_portable_roster::builtin_roster()).unwrap();
    assert_eq!(result.report.entries.len(), 2);
    assert!(
        result.context.records.iter().any(|record| record.row.record == TelemetryRecord::Operational(original.clone()))
    );
    assert!(result.report.entries.iter().any(|entry| entry.observation_key == original.key));
}

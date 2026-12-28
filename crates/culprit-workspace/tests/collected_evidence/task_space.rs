use super::fixture::Fixture;
use crate::capture_fixtures::mssql_test_ext::{TaskSpaceObservation, TaskSpaceSnapshot};
use crate::capture_fixtures::task_space::task_space_evidence_cases;
use culprit_core::collected_resource_analysis::CollectedResourceAnalysis;
use culprit_core::{EngineReport, EngineReportKind};
use culprit_core::{SnapshotDraft as Snapshot, telemetry::*};
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_evidence::analytical::evidence::EvidenceGapReason;
use culprit_evidence::analytical::test_support::retained::OriginalRefusal;
use culprit_model::Counter;
use culprit_model::coverage::{SourceOutcome, SourceState};
use culprit_model::{
    coverage::StateSourceCoverage,
    error_detail::DeliveryProblem,
    identity::{NativeIdentity, SessionLifecycle, SharedResourceIdentity, SharedResourceKind},
};
use culprit_mssql::own_reports::{MssqlReport, MssqlReportKind};
use culprit_mssql::request_work::task_space::TaskRequestContext;
use culprit_mssql_portable::reports::task_space::TaskSpaceReport;
use culprit_protocol::{CollectionTarget, TelemetryStream};
use culprit_workspace::collected_resources;

fn task_space_in(
    capture: &culprit_core::evidence::EvidenceCapture,
) -> culprit_model::Result<CollectedResourceAnalysis<TaskSpaceReport>> {
    let kind = EngineReportKind::Mssql(MssqlReportKind::TaskSpace);
    let read = collected_resources::engine_report_in(capture, &culprit_portable_roster::builtin_roster(), kind)?;
    let EngineReport::Mssql(MssqlReport::TaskSpace(report)) = read.report else { panic!("another report") };
    Ok(CollectedResourceAnalysis { context: read.context, report: *report })
}

fn observations(rows: &[TelemetryRecord]) -> Vec<&TaskSpaceObservation> {
    rows.iter()
        .map(|row| {
            let TelemetryRecord::Operational(culprit_core::Observation {
                body:
                    culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                        crate::capture_fixtures::MssqlFact::TaskSpace(row),
                    )),
                ..
            }) = row
            else {
                panic!("native task fixture")
            };
            row.as_ref()
        })
        .collect()
}

#[tokio::test]
async fn ordinary_user_allocation_without_current_context_cannot_borrow_a_peer_statement_or_become_a_retention_cause() {
    let (source, rows) = task_space_evidence_cases().pop().unwrap();
    let original = observations(&rows).into_iter().find(|row| row.task.execution_context_id == "5").unwrap();
    assert_eq!(original.user_allocated_pages, Some(Counter::new(64)));
    assert!(original.request.is_none());
    assert!(original.statement_identity.is_none());
    let fixture = Fixture::new(source.clone(), rows.clone()).await;
    let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
    let analysis = task_space_in(&capture).unwrap();
    let ordinary = analysis.report.entries.iter().find(|entry| entry.task == original.task).unwrap();
    assert_eq!(ordinary.activity, culprit_mssql_portable::reports::task_space::TaskAllocationActivity::UserObjects);
    assert!(
        ordinary.current_request.is_none(),
        "the same raw session/request IDs on another checked task cannot supply this row's missing generation/context"
    );
    let quiet = analysis.report.entries.iter().find(|entry| entry.task.execution_context_id == "0").unwrap();
    assert_eq!(quiet.activity, culprit_mssql_portable::reports::task_space::TaskAllocationActivity::NoRecordedActivity);
    assert!(quiet.current_request.is_some(), "a real peer context stays on its own original row");
    assert_eq!(analysis.report.source_state, Some(SourceState::Partial));
    assert_eq!(analysis.context.source, source);
    assert_eq!(analysis.context.records.len(), rows.len());
    let words = serde_json::to_string(ordinary).unwrap();
    assert!(!words.contains("9264") && !words.contains("dbo.orders"));
    let (cleanup_source, cleanup_rows) = crate::capture_fixtures::cleanup::cleanup_evidence(
        crate::capture_fixtures::cleanup::CleanupCase::LocalRecoveredHorizon,
    );
    let cleanup_fixture = Fixture::new(cleanup_source.clone(), cleanup_rows.clone()).await;
    let cleanup_capture = cleanup_fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
    let cleanup = collected_resources::cleanup(&cleanup_capture).unwrap();
    assert!(cleanup.report.entries.iter().all(|entry| entry.mechanisms.is_empty()));
    assert_eq!(cleanup.context.source, cleanup_source);
    assert_eq!(cleanup.context.records.len(), cleanup_rows.len());
    assert!(
        cleanup.report.boundaries.is_empty(),
        "separate allocation and cleanup points do not create a retainer, distance or owner join"
    );
}

#[tokio::test]
async fn authenticated_task_investigation_reuses_pure_explanations_and_keeps_original_rows_once() {
    for (source, rows) in task_space_evidence_cases() {
        let coverage = &source.observation.snapshot().unwrap().sources[0];
        let expected = culprit_mssql::request_work::task_space::report::explain(
            &observations(&rows),
            Some(&SourceOutcome {
                source: culprit_model::SourceId::parse(&coverage.source).expect("a valid source identifier"),
                state: coverage.state,
                reason: None,
            }),
            culprit_model::engine_access::EngineAccess::admitted(
                culprit_portable_roster::builtin_roster().require(&culprit_portable_roster::engine_ids::MSSQL).unwrap(),
            )
            .grammar(),
        )
        .unwrap();
        let mut scan: Snapshot = serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap();
        let database = source.target.database().unwrap();
        scan.server.database = database.database.clone();
        scan.identity = Some(database.clone());
        scan.sources.retain(|source| source.source.as_str() != coverage.source);
        scan.sources.push(SourceOutcome {
            source: culprit_model::SourceId::parse(&coverage.source).expect("a valid source identifier"),
            state: coverage.state,
            reason: None,
        });
        let bounds = source.observation.snapshot().unwrap();
        culprit_mssql::facts::scan::set_task_space(
            &mut scan,
            Some(TaskSpaceSnapshot {
                source: coverage.source.clone(),
                observed_from: bounds.observed_from.clone(),
                observed_until: bounds.observed_until.clone(),
                observations: observations(&rows).into_iter().cloned().collect(),
            }),
        )
        .unwrap();
        assert_eq!(
            {
                let snapshot = scan;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
            }
            .sections
            .engine_reports()
            .map(|own| {
                let EngineReport::Mssql(MssqlReport::TaskSpace(report)) = own else { panic!("another report") };
                report.as_ref().clone()
            })
            .collect::<Vec<_>>(),
            std::slice::from_ref(&expected)
        );
        let fixture = Fixture::new(source.clone(), rows.clone()).await;
        let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
        let result = task_space_in(&capture).unwrap();
        assert_eq!(result.report, expected);
        assert_eq!(result.context.source, source);
        assert_eq!(result.context.records.len(), rows.len());
        for row in observations(&rows) {
            assert!(
                result
                    .report
                    .entries
                    .iter()
                    .any(|entry| entry.observation_key == row.key().unwrap() && entry.task == row.task)
            );
        }
        let encoded = serde_json::to_value(&result).unwrap();
        assert!(encoded["report"].get("observations").is_none(), "native records live once in authenticated context");
        assert!(!serde_json::to_string(&result.report).unwrap().contains("9264"));
    }
}

#[tokio::test]
async fn task_counter_exactness_and_unqualified_context_survive_readback_without_allocator_or_delta_inference() {
    let (source, rows) = task_space_evidence_cases().remove(1);
    let fixture = Fixture::new(source, rows).await;
    let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
    let result = task_space_in(&capture).unwrap();
    assert_eq!(result.report.source_state, Some(SourceState::Partial));
    let recorded = result
        .context
        .records
        .iter()
        .filter_map(|row| match &row.row.record {
            TelemetryRecord::Operational(culprit_core::Observation {
                body:
                    culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                        crate::capture_fixtures::MssqlFact::TaskSpace(row),
                    )),
                ..
            }) => Some(row),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert!(recorded.iter().any(|row| row.user_allocated_pages == Some(Counter::new(9_223_372_036_854_775_807))));
    assert!(
        recorded
            .iter()
            .any(|row| row.user_deallocated_pages == Some(Counter::new(0)) && row.internal_allocated_pages.is_none())
    );
    let changed = recorded.iter().find(|row| row.request_context() == TaskRequestContext::Changed).unwrap();
    assert!(!changed.request.as_ref().unwrap().statement.is_available());
    assert!(changed.statement_identity.is_none() && changed.plan_identity.is_none());
    assert!(recorded.iter().any(|row| row.request.is_none()));
}

#[tokio::test]
async fn task_read_gaps_preserve_native_coverage_and_never_produce_a_complete_empty_report() {
    let (source, rows) = task_space_evidence_cases().remove(0);
    let fixture = Fixture::new(source, rows).await;
    fixture.remove_first_row(TelemetryStream::OperationalSamples);
    let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
    let result = task_space_in(&capture).unwrap();
    assert_eq!(result.report.source_state, Some(SourceState::Partial));
    assert_eq!(result.context.source.observation.snapshot().unwrap().sources[0].state, SourceState::Collected);
    assert!(result.context.read_gaps.iter().any(|gap| gap.reason == EvidenceGapReason::MissingRows));
    fixture.unpublish();
    let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
    let result = task_space_in(&capture).unwrap();
    assert!(result.report.entries.is_empty());
    assert_eq!(result.report.source_state, Some(SourceState::Partial));
}

#[tokio::test]
async fn retrieving_every_stored_task_row_cannot_upgrade_partial_native_scope_even_when_empty() {
    let cases = task_space_evidence_cases();
    for state in [SourceState::Partial, SourceState::Empty] {
        let (mut source, rows) = cases
            .iter()
            .find(|(source, _)| source.observation.snapshot().unwrap().sources[0].state == state)
            .cloned()
            .expect("positive partial and empty native captures");
        let SourceObservation::Snapshot { snapshot: native, header: None, scope: None } = &mut source.observation
        else {
            panic!("point capture")
        };
        native.sources[0] = StateSourceCoverage::observed(native.sources[0].source.clone(), native.records, false);
        assert!(native.is_valid());
        let fixture = Fixture::new(source, rows.clone()).await;
        let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
        assert!(capture.is_read_complete(), "all stored rows and their publication proof were retrieved");
        let result = task_space_in(&capture).unwrap();
        assert_eq!(result.report.source_state, Some(SourceState::Partial));
        assert_eq!(result.report.entries.len(), rows.len());
        assert_eq!(result.context.records.len(), rows.len());
        assert!(result.context.read_gaps.is_empty());
        assert!(!result.context.source.observation.snapshot().unwrap().sources[0].complete_scope);
    }
}

#[tokio::test]
async fn task_analysis_rejects_wrong_dataset_subject_scope_and_independent_check_clocks() {
    for shape in ["dataset", "shared-target", "family", "database", "counter-clock", "check-clock"] {
        let (mut source, mut rows) = task_space_evidence_cases().remove(0);
        let TelemetryRecord::Operational(culprit_core::Observation {
            body:
                culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                    crate::capture_fixtures::MssqlFact::TaskSpace(row),
                )),
            ..
        }) = &mut rows[0]
        else {
            panic!()
        };
        match shape {
            "dataset" => {
                let SourceObservation::Snapshot { snapshot: native, header: None, scope: None } =
                    &mut source.observation
                else {
                    panic!()
                };
                native.dataset = SnapshotDataset::Operational;
            }
            "shared-target" => {
                source.target = CollectionTarget::Shared(SharedResourceIdentity {
                    engine: culprit_portable_roster::engine_ids::MSSQL,
                    kind: SharedResourceKind::Instance,
                    namespace: NativeIdentity::new("native-host"),
                    native: NativeIdentity::new("native-instance"),
                })
            }
            "family" => {}
            "database" => row.request.as_mut().unwrap().database = Some("another-db".into()),
            "counter-clock" => row.observed_at = "2020-01-01T12:00:02Z".into(),
            "check-clock" => row.after_check.as_mut().unwrap().observed_at = "2020-01-01T12:00:02Z".into(),
            _ => unreachable!(),
        }
        let capture = match shape {
            "family" => Fixture::new(source, rows).await.read_families(&[EvidenceFamily::ResourceSamples]).await,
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
        let error = task_space_in(&capture).unwrap_err();
        let problem = match shape {
            "dataset" | "shared-target" | "family" => DeliveryProblem::UnsupportedSchema,
            _ => DeliveryProblem::Integrity,
        };
        assert_eq!(error.detail, Some(culprit_model::error::ErrorDetail::Delivery(problem)), "{shape}");
    }
}

#[tokio::test]
async fn authenticated_current_request_context_keeps_original_receipts_check_clocks_and_partial_native_coverage() {
    for (source, rows) in task_space_evidence_cases().into_iter().take(2) {
        let original = rows.clone();
        let fixture = Fixture::new(source.clone(), rows).await;
        let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
        let result = task_space_in(&capture).unwrap();
        assert_eq!(result.context.source, source);
        assert_eq!(result.context.records.len(), original.len());
        for row in observations(&original) {
            let entry = result.report.entries.iter().find(|entry| entry.observation_key == row.key().unwrap()).unwrap();
            if row.request_context() == TaskRequestContext::CheckedAtBounds {
                let current = entry.current_request.as_ref().unwrap();
                assert_eq!(current.request, row.request.as_ref().unwrap().key);
                assert_eq!(current.observed_from, row.before_check.as_ref().unwrap().observed_at);
                assert_eq!(current.observed_until, row.after_check.as_ref().unwrap().observed_at);
                assert_ne!(current.observed_from, row.observed_at);
                assert!(current.statement.is_available());
            } else {
                assert!(entry.current_request.is_none());
            }
            let retained = result
                .context
                .records
                .iter()
                .find(|record| match &record.row.record {
                    TelemetryRecord::Operational(record) => record.key == entry.observation_key,
                    _ => false,
                })
                .unwrap();
            let TelemetryRecord::Operational(record) = &retained.row.record else { panic!() };
            assert_eq!(
                record.body,
                culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                    crate::capture_fixtures::MssqlFact::TaskSpace(Box::new(row.clone()))
                ))
            );
        }
        let encoded = serde_json::to_string(&result.report).unwrap();
        assert!(encoded.contains("SELECT note FROM dbo.orders"));
        assert!(!encoded.contains("9264"));
        assert!(encoded.find("native-task-plan-handle").is_none());
    }
}

#[tokio::test]
async fn authenticated_missing_native_statement_or_negative_generation_never_borrows_another_workers_sql() {
    for shape in ["missing-token", "foreign-token", "negative-generation"] {
        let (source, mut rows) = task_space_evidence_cases().remove(0);
        let TelemetryRecord::Operational(culprit_core::Observation {
            body:
                culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                    crate::capture_fixtures::MssqlFact::TaskSpace(row),
                )),
            ..
        }) = &mut rows[0]
        else {
            panic!()
        };
        match shape {
            "missing-token" => {
                row.statement_identity = None;
                row.plan_identity = None;
            }
            "foreign-token" => row.statement_identity = Some(NativeIdentity::new("other-original-statement")),
            "negative-generation" => {
                row.request.as_mut().unwrap().session_context = Some(Box::new(ActivitySessionContext {
                    lifecycle: SessionLifecycle::PoolResetPrelogin,
                    login_age_ms: None,
                    last_request_end_age_ms: None,
                    client_library: None,
                    client_process_id: None,
                    native: None,
                }))
            }
            _ => unreachable!(),
        }
        assert!(row.is_valid());
        let fixture = Fixture::new(source, rows).await;
        let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
        let result = task_space_in(&capture).unwrap();
        assert_eq!(result.report.entries.len(), 2);
        assert!(result.report.entries[0].current_request.is_none());
        assert_eq!(result.report.entries[1].current_request.is_none(), shape == "negative-generation");
        assert_eq!(result.context.records.len(), 2);
    }
}

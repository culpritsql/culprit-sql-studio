//! Existing canonical corpus/proof owners exercise job interpretation without a live provider or a second decoder.

use culprit_model::reports::jobs::NativeJobIdentity;

use culprit_postgres_knowledge::timescale::jobs::evidence::TIMESCALE_JOB_RUNS_SOURCE;

use super::case_reading::{Ran, TakingPart, judged};
use super::*;
use crate::collected_evidence::RetainedEvidenceFixture as Fixture;
use culprit_core::SnapshotDraft;
use culprit_core::evidence::EvidenceCapture;
use culprit_model::plan::digest;
use culprit_model::{
    ActivityScopeBasis, JobExecutionLabelOrigin, JobExecutionStatus,
    coverage::SourceState,
    derived_diagnosis::{
        DerivedAttributionStatus, DerivedDisplayContext, DerivedOutputCoverage, DerivedParticipantRole,
    },
    events::EventKind,
    plan::ActivityClient,
    reports::jobs::JobExecutionPlacement,
};
use culprit_protocol::{NativeRecordIdentity, TelemetryStream, derived_diagnosis::DerivedChangeEvaluation};

use crate::capture_fixtures::job_executions::JobExecutionCase as Case;
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_mssql::agent_jobs::ReportedMssqlAgentStep;
fn policy() -> ChecksSynthesizer {
    ChecksSynthesizer::new_in(
        Arc::new(culprit_core::analysis::Pipeline::builtin()),
        "job-record-rules-1",
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .unwrap()
}
fn display() -> DerivedDisplayContext {
    DerivedDisplayContext { connection_alias: "Explicit job alias".into(), environment: None, database_name: None }
}
async fn read_case(case: Case) -> EvidenceCapture {
    read_case_at(case, 800).await
}
async fn read_case_at(case: Case, sequence: u64) -> EvidenceCapture {
    let (source, records) = crate::capture_fixtures::job_executions::job_execution_evidence(case);
    let fixture = Fixture::with_collector_bounds_and_sequence(
        source,
        records,
        sequence,
        "2026-11-22T10:00:00Z",
        "2026-11-22T10:00:01Z",
    )
    .await
    .unwrap();
    fixture.read_families(&[EvidenceFamily::OperationalSamples]).await
}
#[tokio::test]
async fn canonical_job_profiles_share_one_projection_and_publish_only_actual_utc_records_with_exact_refs() {
    for &case in Case::ALL {
        let capture = read_case(case).await;
        let original = capture.verified_original().unwrap();
        let before = serde_json::to_value(capture.metrics()).unwrap();
        let raw = serde_json::to_value(capture.source()).unwrap();
        let read = crate::collected_resources::jobs::from_original(&original).unwrap();
        let projection = culprit_core::analysis::jobs::execution_projection(&read).unwrap();
        let via_sdk =
            crate::collected_resources::jobs_in(&capture, &culprit_portable_roster::builtin_roster()).unwrap();
        assert_eq!(via_sdk.report.executions, projection, "{case:?}");
        let output = policy().synthesize_captures(&capture, &[], "2026-11-22T10:01:00Z", &display()).unwrap();
        let DerivedChangeEvaluation::JobExecutions { input, assessment } = &output.description.change_evaluations[0]
        else {
            panic!("job scope");
        };
        assert_eq!(*input, 0);
        assert_eq!(assessment, &projection.assessment, "{case:?}");
        assert_eq!(output.description.output_coverage.changes, DerivedOutputCoverage::Evaluated);
        assert_eq!(output.changes.len(), projection.events.len(), "{case:?}");
        for row in &output.changes {
            assert_eq!(row.inputs.len(), 1);
            assert_eq!(row.inputs[0].capture_ref(), *original.original());
            let metadata = row.change.job_execution.as_ref().unwrap();
            assert!(row.change.job_execution_is_valid());
            assert_eq!(
                row.inputs[0].native_key,
                NativeRecordIdentity::Operational {
                    source: metadata.reference.source.clone(),
                    key: metadata.reference.observation_key.clone()
                }
            );
            assert!(row.change.table.is_none() && row.change.object.is_none());
            let mut unbound = row.clone();
            unbound.inputs.clear();
            assert!(!unbound.is_valid());
            let mut foreign = row.clone();
            foreign.inputs[0].native_key = NativeRecordIdentity::Operational {
                source: metadata.reference.source.clone(),
                key: digest(b"another native record"),
            };
            assert!(!foreign.is_valid());
        }
        assert!(
            output.incidents.is_empty() && output.findings.is_empty(),
            "job records are not fabricated query causes"
        );
        assert_eq!(serde_json::to_value(capture.metrics()).unwrap(), before);
        assert_eq!(serde_json::to_value(capture.source()).unwrap(), raw);
        assert!(!serde_json::to_string(&output).unwrap().contains("private-agent-machine"));
        output.validate().unwrap();
    }
}
#[tokio::test]
async fn scheduler_reads_bind_the_declared_stream_and_receipt_before_interpreting_jobs() {
    use crate::collected_resources::jobs::from_original;

    for case in [Case::AgentSummaryAndRetries, Case::TimescaleFailed, Case::MysqlLastStart] {
        let capture = read_case(case).await;
        let mut original = capture.verified_original().unwrap();
        from_original(&original).unwrap();
        original.streams[0].1 += 1;
        let inflated_population = from_original(&original).is_ok();
        original.streams[0].1 -= 1;
        original.receipt.source_scope_id = digest(b"different-scheduler-scope");
        assert!(original.receipt.is_valid());
        let foreign_scope = from_original(&original).is_ok();
        assert_eq!((inflated_population, foreign_scope), (false, false), "{case:?}");
    }
}

#[tokio::test]
async fn scheduler_history_restores_original_positions_and_refuses_two_jobs_at_one_ordinal() {
    use crate::collected_resources::jobs::from_original;
    use culprit_core::evidence::OriginalProjectionRecord;

    let capture = read_case(Case::TimescaleFailed).await;
    let mut original = capture.verified_original().unwrap();
    let expected = from_original(&original).unwrap();
    assert!(original.rows.len() > 1);
    original.rows.reverse();
    let restored = from_original(&original).unwrap();
    let row = &original.rows[1];
    original.rows[1] =
        OriginalProjectionRecord::new(row.row(), original.rows[0].row_ordinal(), row.native_payload_sha256().into());
    assert!(from_original(&original).is_err());
    assert_eq!(restored, expected);
}

#[tokio::test]
async fn a_job_event_requires_one_original_from_its_recorded_execution_assessment() {
    let primary = read_case_at(Case::TimescaleFailed, 800).await;
    let context = read_case_at(Case::TimescaleFailed, 801).await;
    let recorded_at = "2026-11-22T10:01:00Z";
    let output = policy().synthesize_captures(&primary, &[&context], recorded_at, &display()).unwrap();
    let other = policy().synthesize_captures(&context, &[], recorded_at, &display()).unwrap();
    output.validate().unwrap();
    let [row] = output.changes.as_slice() else { panic!("one UTC job event") };
    let receipt = &other.changes[0].inputs[0];
    assert_eq!(row.inputs[0].native_key, receipt.native_key);
    assert_ne!(row.inputs[0].capture, receipt.capture);
    assert!(output.description.contains_capture_for(receipt));

    let mut substituted = row.clone();
    substituted.inputs[0] = receipt.clone();
    let mut extra = row.clone();
    extra.inputs.push(receipt.clone());

    let accepts = |mut header: culprit_protocol::derived_diagnosis::DerivedDiagnosisDescription| {
        header.analysis_id = header.expected_analysis_id().unwrap();
        assert!(header.is_valid());
        let mut candidate = row.clone();
        candidate.analysis_id.clone_from(&header.analysis_id);
        candidate.fits_description(&header)
    };
    let mut missing = output.description.clone();
    missing.change_evaluations.clear();
    let mut unplaced = output.description.clone();
    let DerivedChangeEvaluation::JobExecutions { assessment, .. } = &mut unplaced.change_evaluations[0] else {
        panic!("job assessment")
    };
    assessment.unplaced_records += assessment.utc_placed_records;
    assessment.utc_placed_records = 0;
    let mut uncovered = output.description.clone();
    let DerivedChangeEvaluation::JobExecutions { assessment, .. } = &mut uncovered.change_evaluations[0] else {
        panic!("job assessment")
    };
    let source = &row.change.job_execution.as_ref().unwrap().reference.source;
    let coverage = assessment.sources.iter_mut().find(|entry| &entry.source == source).unwrap();
    coverage.source = "unrelated-job-history".into();
    assert_eq!(
        (
            substituted.fits_description(&output.description),
            extra.fits_description(&output.description),
            accepts(missing),
            accepts(unplaced),
            accepts(uncovered),
        ),
        (false, false, false, false, false)
    );
}

#[tokio::test]
async fn lowering_a_reply_count_cannot_hide_a_placed_job_execution() {
    let capture = read_case(Case::TimescaleFailed).await;
    let mut output = policy().synthesize_captures(&capture, &[], "2026-11-22T10:01:00Z", &display()).unwrap();
    let [DerivedChangeEvaluation::JobExecutions { assessment, .. }] = output.description.change_evaluations.as_slice()
    else {
        panic!("one job source")
    };
    assert_eq!(assessment.utc_placed_records, 1);
    assert_eq!(output.changes.len(), 1);
    output.validate().unwrap();
    output.changes.clear();
    output.description.counts.changes = 0;
    assert!(output.validate().is_err());
}

#[tokio::test]
async fn summary_retry_and_step_records_are_not_summed_as_runs_or_attached_to_current_definitions() {
    let capture = read_case(Case::AgentSummaryAndRetries).await;
    let report =
        crate::collected_resources::jobs_in(&capture, &culprit_portable_roster::builtin_roster()).unwrap().report;
    assert_eq!((report.executions.assessment.run_records, report.executions.assessment.step_records), (1, 2));
    assert!(report.executions.events.is_empty());
    assert!(report.executions.entries.iter().any(|entry|matches!(&entry.diagnostics,JobExecutionDiagnostics::Engine(culprit_core::EngineRunDiagnostics::Mssql(culprit_mssql::agent_jobs::recorded::AgentRunDiagnostics::Message(culprit_mssql::agent_jobs::recorded::AgentExecutionDiagnostics {retries_attempted,native_status:2,..}))) if retries_attempted=="2")));
    let edited = read_case(Case::AgentEditedDefinition).await;
    let report =
        crate::collected_resources::jobs_in(&edited, &culprit_portable_roster::builtin_roster()).unwrap().report;
    let entry = &report.executions.entries[0];
    assert_eq!(entry.label.as_ref().unwrap().text, "Original recorded step");
    assert_eq!(entry.label.as_ref().unwrap().origin, JobExecutionLabelOrigin::Stored);
    assert!(!serde_json::to_string(entry).unwrap().contains("Changed current"));
}
#[tokio::test]
async fn native_local_dst_zero_unknown_and_restart_do_not_acquire_utc_or_sql_session_authority() {
    for case in
        [Case::AgentDst, Case::AgentZeroDate, Case::AgentUnknownStatus, Case::AgentRestart, Case::MysqlLastStart]
    {
        let capture = read_case(case).await;
        let report =
            crate::collected_resources::jobs_in(&capture, &culprit_portable_roster::builtin_roster()).unwrap().report;
        assert!(report.executions.events.is_empty(), "{case:?}");
        assert!(report.executions.assessment.unplaced_records > 0);
        for entry in &report.executions.entries {
            assert_eq!(entry.placement, JobExecutionPlacement::NativeLocal);
            assert!(!matches!(entry.time, JobExecutionTime::Utc { .. }));
            match (&entry.time, case) {
                (
                    JobExecutionTime::Engine(culprit_core::EngineRunTime::Mssql(
                        culprit_mssql::agent_jobs::recorded::AgentRunTime::History(
                            culprit_mssql::agent_jobs::recorded::AgentHistoryTime {
                                started_without_offset,
                                duration_seconds,
                                ..
                            },
                        ),
                    )),
                    Case::AgentZeroDate,
                ) => {
                    assert!(started_without_offset.is_none());
                    assert_eq!(duration_seconds.as_deref(), Some("0"));
                }
                (_, Case::AgentUnknownStatus) => assert_eq!(entry.status, JobExecutionStatus::Unknown),
                (_, Case::MysqlLastStart) => assert_eq!(entry.status, JobExecutionStatus::Unknown),
                _ => {}
            }
        }
    }
}
#[tokio::test]
async fn duplicate_run_identity_is_withheld_before_display_cap_and_errors_only_never_supply_run_counts() {
    let capture = read_case(Case::TimescaleDuplicateRun).await;
    let original = capture.verified_original().unwrap();
    let read = crate::collected_resources::jobs::from_original(&original).unwrap();
    let roster = culprit_portable_roster::builtin_roster();
    let report = culprit_core::analysis::jobs::explain_bounded(
        &read,
        1,
        culprit_model::engine_access::EngineAccess::admitted(
            roster.require(&original.source().target.engine()).unwrap(),
        ),
        &roster,
    )
    .unwrap();
    assert_eq!(report.executions.entries.len(), 1);
    assert!(report.executions.events.is_empty());
    assert_eq!(report.executions.assessment.unplaced_records, 2);
    assert!(
        report.executions.entries.iter().all(|entry| entry.placement == JobExecutionPlacement::AmbiguousNativeIdentity)
    );
    let errors = read_case(Case::TimescaleErrorsOnly).await;
    let report =
        crate::collected_resources::jobs_in(&errors, &culprit_portable_roster::builtin_roster()).unwrap().report;
    assert_eq!(report.executions.assessment.run_records, 0);
    assert_eq!(report.executions.assessment.error_records, 1);
    assert_eq!(report.executions.entries[0].status, JobExecutionStatus::Unknown);
    assert!(report.executions.events.is_empty());
}
#[tokio::test]
async fn denied_zero_and_partial_native_scope_keep_a_job_assessment_and_original_coverage_in_gold() {
    for case in [Case::TimescaleDenied, Case::TimescalePartial] {
        let capture = read_case(case).await;
        let output = policy().synthesize_captures(&capture, &[], "2026-11-22T10:01:00Z", &display()).unwrap();
        let DerivedChangeEvaluation::JobExecutions { assessment, .. } = &output.description.change_evaluations[0]
        else {
            panic!()
        };
        if case == Case::TimescaleDenied {
            assert!(output.changes.is_empty());
            assert_eq!(assessment.record_count(), Some(0));
            assert!(assessment.sources.iter().all(|source| source.state == SourceState::Unavailable));
        } else {
            assert!(assessment.sources.iter().all(|source| source.state == SourceState::Partial));
        }
        assert!(!output.description.limitations().is_empty());
        output.validate().unwrap();
    }
}
#[cfg(feature = "collector")]
#[tokio::test(start_paused = true)]
async fn utc_and_unplaced_job_originals_seal_gold_with_zero_native_work_through_the_existing_writer() {
    use culprit_model::limits::OperationGuard;
    use culprit_native_collector::collector::{
        analytical::test_support::LocalCaptureFixture, synthesis::SynthesisRequest,
    };
    for case in [Case::TimescaleFailed, Case::AgentSummaryAndRetries] {
        let (source, rows) = crate::capture_fixtures::job_executions::job_execution_evidence(case);
        let mut fixture = Box::pin(LocalCaptureFixture::snapshot(source, rows)).await;
        let primary = fixture.original_reference();
        let guard = OperationGuard::until_dropped();
        let outbox = fixture.outbox.as_mut().unwrap();
        let reference = outbox
            .delivery()
            .synthesize(
                SynthesisRequest { primary, context: vec![], budget: Default::default() },
                guard.handle(),
                (),
                Arc::new(policy()),
            )
            .await
            .unwrap();
        let sealed = outbox.verify(&reference.capture.observation_id).await.unwrap();
        assert_eq!(sealed.source_queries, 0);
        assert_eq!(outbox.status(10, None).await.unwrap().source_debts, 0);
        let SourceObservation::DerivedDiagnosis(description) = &sealed.description.as_ref().unwrap().observation else {
            panic!()
        };
        let DerivedChangeEvaluation::JobExecutions { assessment, .. } = &description.change_evaluations[0] else {
            panic!()
        };
        assert_eq!(description.counts.changes, if case == Case::TimescaleFailed { 1 } else { 0 });
        assert_eq!(assessment.utc_placed_records, description.counts.changes);
    }
}

#[tokio::test]
async fn saved_scan_timeline_requires_the_same_original_namespace_and_preserves_scope_refusal() {
    let capture = read_case(Case::TimescaleFailed).await;
    let original = capture.verified_original().unwrap();
    let read = crate::collected_resources::jobs::from_original(&original).unwrap();
    let mut snapshot: Box<SnapshotDraft> =
        serde_json::from_str(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/postgres-demo.json")))
            .unwrap();
    let database = read.jobs_context().unwrap().target.database().unwrap().clone();
    assert_eq!(snapshot.server.engine, database.engine);
    snapshot.server.database = database.database.clone();
    snapshot.bind_identity(database);
    snapshot.taken_at = "2026-11-15T12:01:00Z".into();
    snapshot.set_jobs_fact(Some(read)).unwrap();
    let expected = culprit_core::analysis::jobs::execution_events_snapshot(&snapshot).unwrap();
    assert_eq!(expected.len(), 1);
    let id = snapshot.server.engine.clone();
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&id)).unwrap();
    let access = culprit_model::engine_access::EngineAccess::admitted(roster.require(&id).unwrap());
    let actual = culprit_core::analysis::history_diff::diff_in(None, &snapshot, vec![], access);
    assert!(actual.iter().any(|event| event == &expected[0]));
    let mut foreign = snapshot.clone();
    foreign.identity.as_mut().unwrap().database = "different-database".into();
    assert!(culprit_core::analysis::jobs::execution_events_snapshot(&foreign).unwrap().is_empty());
    assert!(
        !culprit_core::analysis::history_diff::diff_in(None, &foreign, vec![], access)
            .iter()
            .any(|event| event.kind == EventKind::JobExecution)
    );
    let mut unknown = snapshot.clone();
    unknown.identity = None;
    assert!(culprit_core::analysis::jobs::execution_events_snapshot(&unknown).unwrap().is_empty());
    let original_scope = serde_json::to_value(unknown.jobs_fact().unwrap()).unwrap();
    assert!(
        culprit_core::analysis::jobs::explain_snapshot(&unknown, access, &roster)
            .unwrap()
            .unwrap()
            .limitations
            .iter()
            .any(|line| line.source() == Some(&culprit_model::message!("view.observations.limit.namespace")))
    );
    assert_eq!(serde_json::to_value(unknown.jobs_fact().unwrap()).unwrap(), original_scope);
    let shared = read_case(Case::AgentSummaryAndRetries).await;
    let original = shared.verified_original().unwrap();
    let agent = crate::collected_resources::jobs::from_original(&original).unwrap();
    let before = snapshot.jobs_fact().unwrap().cloned();
    assert!(snapshot.set_jobs_fact(Some(agent.clone())).is_err());
    assert_eq!(snapshot.jobs_fact().unwrap(), before.as_ref());
    assert_eq!(culprit_core::analysis::jobs::execution_events_snapshot(&snapshot).unwrap(), expected);

    let mut sql: Box<SnapshotDraft> =
        serde_json::from_str(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/mssql-demo.json")))
            .unwrap();
    sql.set_jobs_fact(Some(agent)).unwrap();
    assert!(culprit_core::analysis::jobs::execution_events_snapshot(&sql).unwrap().is_empty());
}

#[tokio::test]
async fn missing_retained_history_body_does_not_become_zero_jobs_or_complete_native_history() {
    let (source, records) = crate::capture_fixtures::job_executions::job_execution_evidence(Case::TimescaleFailed);
    let index = records
        .iter()
        .position(|row| {
            matches!(
                row,
                TelemetryRecord::Operational(culprit_core::Observation {
                    body: culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Postgres(
                        culprit_postgres_knowledge::facts::PostgresFact::TimescaleJobRun(_)
                    )),
                    ..
                })
            )
        })
        .unwrap();
    let fixture = Fixture::with_collector_bounds_and_sequence(
        source.clone(),
        records,
        801,
        "2026-11-22T10:00:00Z",
        "2026-11-22T10:00:01Z",
    )
    .await
    .unwrap();
    fixture.remove_row(TelemetryStream::OperationalSamples, index);
    let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
    assert!(!capture.is_read_complete());
    assert_eq!(capture.source(), &source);
    let output = policy().synthesize_captures(&capture, &[], "2026-11-22T10:01:00Z", &display()).unwrap();
    assert!(!output.description.input_read_complete);
    assert!(output.changes.is_empty());
    let DerivedChangeEvaluation::JobExecutions { assessment, .. } = &output.description.change_evaluations[0] else {
        panic!()
    };
    assert!(!assessment.read_complete);
    assert_eq!(assessment.run_records, 0);
    let history = assessment.sources.iter().find(|source| source.source == TIMESCALE_JOB_RUNS_SOURCE).unwrap();
    assert_eq!((history.native_rows, history.observed_rows), (1, 0));
    assert!(!history.complete_scope);
    assert!(!output.description.limitations().is_empty());
    output.validate().unwrap();
}

#[tokio::test]
async fn source_qualified_agent_active_windows_publish_bounded_utc_changes_and_withhold_unconfirmed_sessions() {
    let capture = read_case(Case::AgentActiveWindow).await;
    let output = policy().synthesize_captures(&capture, &[], "2026-11-22T10:01:00Z", &display()).unwrap();
    let DerivedChangeEvaluation::JobExecutions { assessment, .. } = &output.description.change_evaluations[0] else {
        panic!("job scope");
    };
    assert_eq!(assessment.active_window_records, 1);
    assert_eq!(assessment.step_records, 1);
    assert_eq!(assessment.utc_placed_records, 1);
    assert_eq!(assessment.unplaced_records, 1);
    assert_eq!(output.changes.len(), 1);
    let change = &output.changes[0].change;
    assert_eq!(change.at, "2026-11-15T12:00:00.000000001Z");
    assert_eq!(change.until.as_deref(), Some("2026-11-15T12:00:01.000000009Z"));
    let job = change.job_execution.as_ref().unwrap();
    assert_eq!(job.status, JobExecutionStatus::InProgress);
    assert_eq!(
        job.reference.native,
        JobExecutionIdentity::Mssql(culprit_mssql::agent_jobs::recorded::AgentRunIdentity::Active(
            culprit_mssql::agent_jobs::recorded::AgentActiveIdentity {
                job_id: "aaaaaaaa-1111-2222-3333-bbbbbbbbbbbb".into(),
                agent_session_id: "2147483647".into(),
                started_without_offset: "2026-11-15T13:59:00.000".into(),
            }
        ))
    );
    assert!(!serde_json::to_string(&output).unwrap().contains("2026-11-15T13:59:00.000Z"));
    for unconfirmed in [Case::AgentRestart, Case::AgentActiveUnconfirmedService, Case::AgentActiveChangedLayout] {
        let capture = read_case(unconfirmed).await;
        let report =
            crate::collected_resources::jobs_in(&capture, &culprit_portable_roster::builtin_roster()).unwrap().report;
        let active = report
            .executions
            .entries
            .iter()
            .find(|entry| {
                matches!(
                    entry.reference.native,
                    JobExecutionIdentity::Mssql(culprit_mssql::agent_jobs::recorded::AgentRunIdentity::Active(_))
                )
            })
            .unwrap();
        assert_eq!(active.placement, JobExecutionPlacement::NativeLocal, "{unconfirmed:?}");
        assert!(
            matches!(
                &active.time,
                JobExecutionTime::Engine(culprit_core::EngineRunTime::Mssql(
                    culprit_mssql::agent_jobs::recorded::AgentRunTime::Active(
                        culprit_mssql::agent_jobs::recorded::AgentActiveTime {
                            observed_from: None,
                            observed_until: None,
                            ..
                        }
                    )
                ))
            ),
            "{unconfirmed:?}"
        );
        let output = policy().synthesize_captures(&capture, &[], "2026-11-22T10:01:00Z", &display()).unwrap();
        assert!(output.changes.is_empty(), "{unconfirmed:?}");
    }
}

#[tokio::test]
async fn sql_agent_tsql_step_caller_correlates_blocking_query_without_blaming_unrelated_concurrent_job_or_agent_session_id()
 {
    let (source, mut records) =
        crate::capture_fixtures::blocking::blocking_evidence(crate::capture_fixtures::blocking::BlockingCase::Matched);
    for record in &mut records {
        if let TelemetryRecord::Activity(point) = record
            && point.key.session.id == "43"
        {
            point.scope = ActivityScopeBasis::OtherDatabase;
            point.database = Some("msdb".into());
            point.client = Some(ActivityClient {
                application: Some("SQLAgent - TSQL JobStep (Job 0x13121110212031304041505152535455, Step 2)".into()),
                user: Some("sa".into()),
                host: Some("agent-worker".into()),
            });
        }
    }
    let blocking_fixture = Fixture::new(source, records).await;
    let blocking_capture = blocking_fixture.read_families(&[EvidenceFamily::ActivityObservations]).await;
    let original = blocking_capture.verified_original().unwrap();
    let explanation = explanations::blocking_in(&original, crate::fixture_admission::fixture_roster()).unwrap();
    assert_eq!(judged(&explanation).verdict.status, DerivedAttributionStatus::ActorOnly);
    let head = explanation.only(DerivedParticipantRole::HeadBlocker);
    assert_eq!(head.session_id().as_deref(), Some("43"));
    assert_eq!(
        culprit_core::telemetry::SessionNativeContext::reported_agent_step(
            &culprit_portable_roster::engine_ids::MSSQL,
            head.client.as_ref().unwrap(),
        ),
        Some(ReportedMssqlAgentStep { job_id: "10111213-2021-3031-4041-505152535455".into(), step_id: "2".into() })
    );

    // An unrelated concurrent active Agent job (`aaaaaaaa-1111-2222-3333-bbbbbbbbbbbb` != `10111213-...`) stays a
    // source-qualified timeline window in Changes and never becomes a culprit query.
    let concurrent_job = read_case(Case::AgentActiveWindow).await;
    let job_output = policy().synthesize_captures(&concurrent_job, &[], "2026-11-22T10:01:00Z", &display()).unwrap();
    assert!(job_output.incidents.is_empty());
    assert_eq!(job_output.changes.len(), 1);
    assert_eq!(
        job_output.changes[0].change.job_execution.as_ref().unwrap().reference.native.subject().unwrap().id,
        "aaaaaaaa-1111-2222-3333-bbbbbbbbbbbb"
    );
}

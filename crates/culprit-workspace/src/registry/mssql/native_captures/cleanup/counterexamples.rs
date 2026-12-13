//! Independent controls: a snapshot's presence is not proof of retained bytes, and completed session
//! allocation counters do not become current-task or version-retention evidence.

use super::*;
use culprit_core::telemetry::NativeDataset;
use culprit_model::{cleanup_report::CleanupMechanism, coverage::SourceState};
use culprit_model::{cleanup_report::CleanupReport, coverage::SourceOutcome, error::Result};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_mssql_portable::reports::task_space::TaskSpaceReport;
use culprit_protocol::CollectionStatus;

async fn read_only_snapshot(fixture: &mut Fixture, cancellation: &CollectionCancellation) -> Result<serde_json::Value> {
    check_cancellation(cancellation)?;
    fixture.native.setup().await?;
    check_cancellation(cancellation)?;
    // The completed seed is the only write to the owned application table. This control starts no
    // generator and makes no claim that independent metadata/internal version activity must be zero.
    // Match the existing native read-only transaction control: finish deferred compilation/statistics
    // work before beginning the transaction whose zero log count is under observation.
    fixture.native.begin_readonly_snapshot().await?;
    let actor = fixture.native.protector().await?;
    let mut captures = OwnedCaptures::new(fixture.native.provider())?;
    let original = capture(&mut captures, cancellation).await?;
    fixture.retain_stage("snapshot-without-generator", &original);
    let native = horizon(&original).oldest_confirmed.as_ref().expect("original read-only snapshot");
    assert!(actor.matches(native));
    assert_eq!(native.snapshot_isolation, Some(true));
    assert_eq!(native.log_record_count.as_deref(), Some("0"));
    let original_report = report(&original)?;
    assert_candidate_only(&original_report);
    let observed_versions = version_kibibytes(&original);
    fixture.native.finish_protection().await?;
    let after = capture(&mut captures, cancellation).await?;
    fixture.retain_stage("read-only-snapshot-ended", &after);
    assert!(horizon(&after).oldest_confirmed.is_none());
    assert!(horizon(&after).oldest_unattributed_versioning.is_none());
    assert_same_source(&original, &after)?;
    let after_report = report(&after)?;
    assert!(after_report.entries.iter().all(|entry| entry.mechanisms.is_empty()));
    captures.verify_retained(&original).await?;
    captures.verify_retained(&after).await?;
    Ok(json!({
        "reports":[original_report,after_report],
        "post_setup_generator_updates":0,
        "observed_version_kibibytes":observed_versions,
        "observed_version_gauge_was_zero":observed_versions==0,
        "version_gauge_zero_required":false,
        "snapshot_establishes_retention_or_pressure":false,
        "source_dispatches":22,
        "source_session_setup_dispatches":1,
        "native_session_work_is_partial_self_observation":true,
        "cost_qualified":false,
    }))
}

async fn ordinary_temp_allocation(
    fixture: &mut Fixture,
    cancellation: &CollectionCancellation,
) -> Result<serde_json::Value> {
    check_cancellation(cancellation)?;
    fixture.native.setup().await?;
    check_cancellation(cancellation)?;
    // The allocation request is fully drained. The original session keeps this local object alive
    // while the canonical readers observe their own different, later populations.
    let completed_session = fixture.native.allocate_ordinary_temp().await?;
    let mut captures = OwnedCaptures::new(fixture.native.provider())?;
    let cleanup = capture(&mut captures, cancellation).await?;
    fixture.retain_stage("ordinary-temp-without-retention", &cleanup);
    assert!(horizon(&cleanup).oldest_confirmed.is_none());
    assert!(horizon(&cleanup).oldest_unattributed_versioning.is_none());
    let cleanup_report = report(&cleanup)?;
    assert!(cleanup_report.entries.iter().all(|entry| entry.mechanisms.is_empty()));
    let task_capture = captures
        .capture(
            CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::TaskSpace))),
            cancellation,
        )
        .await?;
    fixture.retain_stage("later-task-population", &task_capture);
    assert_eq!(task_capture.manifest.status, CollectionStatus::Complete);
    // Idle, completed work cannot acquire a live request generation or a current statement. Orphan
    // native task rows may remain; their counters are retained without borrowing the session oracle.
    let tasks = task_capture
        .records
        .iter()
        .map(|record| {
            let TelemetryRecord::Operational(row) = &record.record else { panic!("native task row") };
            let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                culprit_core::facts::MssqlFact::TaskSpace(task),
            )) = &row.body
            else {
                panic!("native task population")
            };
            assert!(task.request.is_none());
            task.as_ref()
        })
        .collect::<Vec<_>>();
    assert_eq!(
        task_capture.manifest.source_queries, 10,
        "without current requests there are no participant/detail reads"
    );
    let task_report = task_report(&task_capture, &tasks)?;
    assert!(task_report.entries.iter().all(|entry| entry.current_request.is_none()));
    assert_same_source(&cleanup, &task_capture)?;
    let observed_versions = version_kibibytes(&cleanup);
    fixture.native.drop_ordinary_temp().await?;
    captures.verify_retained(&cleanup).await?;
    captures.verify_retained(&task_capture).await?;
    Ok(json!({
        "completed_session_counter_oracle":completed_session,
        "cleanup_report":cleanup_report,
        "task_report":task_report,
        "observed_version_kibibytes":observed_versions,
        "version_gauge_zero_required":false,
        "session_counters_lent_to_tasks":false,
        "allocation_establishes_retention_pressure_or_cause":false,
        "source_dispatches":21,
        "source_session_setup_dispatches":1,
        "native_session_work_is_partial_self_observation":true,
        "cost_qualified":false,
    }))
}

fn assert_candidate_only(report: &CleanupReport) {
    let [entry] = report.entries.as_slice() else { panic!("one native snapshot candidate") };
    assert_eq!(entry.mechanisms, vec![CleanupMechanism::ConfirmedDatabaseTransaction]);
    assert!(entry.explanation.contains(&culprit_model::t!("view.cleanup.transaction.context.snapshot_zero_log")));
    assert!(entry.investigation.contains(&culprit_model::t!("view.cleanup.transaction.investigate_snapshot")));
}

fn task_report(captured: &Captured, tasks: &[&TaskSpaceObservation]) -> Result<TaskSpaceReport> {
    let native = captured.source()?.observation.snapshot().ok_or_else(invalid_data)?;
    let [coverage] = native.sources.as_slice() else { return Err(invalid_data()) };
    assert!(matches!(coverage.state, SourceState::Empty | SourceState::Partial | SourceState::Collected));
    let source = SourceOutcome {
        source: culprit_model::SourceId::parse(&coverage.source).expect("a valid source identifier"),
        state: coverage.state,
        reason: None,
    };
    culprit_mssql::request_work::task_space::report::explain(
        tasks,
        Some(&source),
        culprit_model::engine_access::EngineAccess::admitted(
            culprit_portable_roster::builtin_roster().require(&culprit_portable_roster::engine_ids::MSSQL)?,
        )
        .grammar(),
    )
}

#[tokio::test]
#[ignore = "requires guarded nonce-owned SQL Server and private receipt directory"]
async fn owned_read_only_snapshot_remains_a_candidate_without_a_version_generation_workload() {
    run_owned_case(
        "cleanup-read-only-snapshot-control",
        ExpectedWork { fixture_queries: 9, session_setups: 4, source_queries: 22, captures: 2 },
        read_only_snapshot,
    )
    .await;
}

#[tokio::test]
#[ignore = "requires guarded nonce-owned SQL Server and private receipt directory"]
async fn owned_ordinary_temp_allocation_is_not_a_version_retainer_or_a_current_task_owner() {
    run_owned_case(
        "cleanup-ordinary-temp-control",
        ExpectedWork { fixture_queries: 8, session_setups: 4, source_queries: 21, captures: 2 },
        ordinary_temp_allocation,
    )
    .await;
}

//! Recorder-to-Core summary and `SourceProfileAdmission` tests moved from `culprit-core`.
use super::ProviderReadObservation;
use crate::SourceProfileAdmission;
use crate::capture_fixtures::{
    baseline_profile::baseline_profile_expectation, mysql_metadata_context::metadata_lock_original,
};
use culprit_core::{
    ProviderAcquisitionReport, SourceOverheadEvidence,
    analysis::{provider_acquisition, source_overhead},
    telemetry::{CollectionRequest, CollectionSelection, NativeDataset, ReadWorkMetrics, SnapshotDataset},
};
use culprit_model::{
    CaptureIdentity, DatabaseIdentity, NativeIdentity, SharedResourceIdentity, SharedResourceKind,
    error_detail::CollectionStop, plan::digest, t,
};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_protocol::{
    CollectionBudget, CollectionStatus, CollectionSubject, CollectionTarget, MAX_READ_CONNECTION_ATTEMPTS,
    MAX_READ_CONNECTION_PHASES, MAX_READ_TEMPLATES, NativeReadContext, ReadConnectionOutcome, ReadConnectionStage,
    ReadConnectionUse, ReadStopCount, SourceAdmissionRoute, SourcePartition, SourceShutdown, SourceWorkState,
    StatementTiming,
    provider_observation::{ProviderReadDisposition, ProviderReadKind},
};
use culprit_read::{ReadConnectionRecorder, ReadMetricsRecorder, ReadProgress, ReadTaskOutcome};
use std::time::Duration;

fn recorded(outcomes: &[ReadTaskOutcome]) -> ReadWorkMetrics {
    let recorder = ReadMetricsRecorder::with_grammar(
        culprit_portable_roster::builtin_roster()
            .require(&culprit_portable_roster::engine_ids::MSSQL)
            .unwrap()
            .grammar(),
    );
    for outcome in outcomes {
        let id = recorder.begin("SELECT N'private-stop-cause-canary'");
        recorder.finish(id.as_deref(), Duration::from_millis(1), &ReadProgress::default(), outcome);
    }
    recorder.snapshot().unwrap().into()
}

#[test]
fn original_stop_requests_aggregate_separately_from_final_settlement_and_native_timeout_errors() {
    let metrics = recorded(&[
        ReadTaskOutcome { unconfirmed: true, ..ReadTaskOutcome::stopped(CollectionStop::ByteLimit) },
        ReadTaskOutcome::stopped(CollectionStop::ByteLimit),
        ReadTaskOutcome::stopped(CollectionStop::RowLimit),
        ReadTaskOutcome::stopped(CollectionStop::TimedOut),
        ReadTaskOutcome::stopped(CollectionStop::Cancelled),
        ReadTaskOutcome { failed: true, unconfirmed: true, ..Default::default() },
        ReadTaskOutcome { failed: true, timed_out: true, ..Default::default() },
        ReadTaskOutcome::default(),
    ]);
    assert!(metrics.is_valid());
    let metric = &metrics.templates[0];
    assert_eq!((metric.completed_tasks, metric.failures), (8, 7));
    assert_eq!((metric.timeouts, metric.cancellations, metric.unconfirmed_cancellations), (2, 1, 2));
    assert_eq!(
        metric.stop_causes,
        [
            ReadStopCount { reason: CollectionStop::ByteLimit, tasks: 2 },
            ReadStopCount { reason: CollectionStop::RowLimit, tasks: 1 },
            ReadStopCount { reason: CollectionStop::TimedOut, tasks: 1 },
            ReadStopCount { reason: CollectionStop::Cancelled, tasks: 1 },
        ]
    );
    assert!(metrics.has_unconfirmed_work());
}

#[test]
fn normal_completion_and_unknown_original_causes_never_invent_stop_requests() {
    for outcome in [
        ReadTaskOutcome::default(),
        ReadTaskOutcome { failed: true, ..Default::default() },
        ReadTaskOutcome { failed: true, timed_out: true, ..Default::default() },
        ReadTaskOutcome { unconfirmed: true, ..ReadTaskOutcome::stopped(CollectionStop::CancellationUnconfirmed) },
    ] {
        let metrics = recorded(&[outcome]);
        assert!(metrics.is_valid());
        assert!(metrics.templates[0].stop_causes.is_empty());
    }
}

#[test]
fn the_slowest_statement_keeps_its_first_and_last_row_and_the_round_trip_that_was_known_before_it() {
    let recorder = ReadMetricsRecorder::with_grammar(
        culprit_portable_roster::builtin_roster()
            .require(&culprit_portable_roster::engine_ids::MSSQL)
            .unwrap()
            .grammar(),
    );
    let run = |elapsed, finished: bool, outcome| {
        let progress = ReadProgress::default();
        if finished {
            progress.row_arrived();
            progress.drained.store(true, std::sync::atomic::Ordering::Relaxed);
        }
        let id = recorder.begin("SELECT 1");
        recorder.finish(id.as_deref(), Duration::from_millis(elapsed), &progress, &outcome);
        let metrics = recorder.snapshot().unwrap();
        assert!(metrics.is_valid());
        metrics.templates[0].slowest.unwrap()
    };
    let slow = run(20_000, true, ReadTaskOutcome::default());
    assert_eq!((slow.last_row_ms, slow.round_trip_ms), (Some(20_000.0), None));
    assert!(slow.first_row_ms.is_some_and(|first| first < 20_000.0), "{slow:?}");
    assert_eq!(run(5, true, ReadTaskOutcome::default()), slow, "a quicker statement replaces nothing");
    assert_eq!(run(1, false, ReadTaskOutcome::stopped(CollectionStop::TimedOut)), slow);
    let stopped = run(30_000, false, ReadTaskOutcome::stopped(CollectionStop::TimedOut));
    // The statement that was stopped after 1 ms says nothing about a round trip.
    assert_eq!(stopped, StatementTiming { first_row_ms: None, last_row_ms: None, round_trip_ms: Some(5.0) });
}

#[test]
fn accounting_keeps_a_fixed_template_budget_and_never_persists_private_literals() {
    let metrics = ReadMetricsRecorder::with_grammar(
        culprit_portable_roster::builtin_roster()
            .require(&culprit_portable_roster::engine_ids::MSSQL)
            .unwrap()
            .grammar(),
    );
    let progress = ReadProgress::default();
    for number in 0..100 {
        let id = metrics.begin(&format!("SELECT N'private-metric-canary-{number}'"));
        metrics.finish(id.as_deref(), Duration::from_millis(2), &progress, &ReadTaskOutcome::default());
    }
    let snapshot = ReadWorkMetrics::from(metrics.snapshot().unwrap());
    assert!(snapshot.is_valid());
    assert_eq!(snapshot.active_tasks, 0);
    assert_eq!(snapshot.templates.len(), MAX_READ_TEMPLATES);
    assert!(snapshot.untracked_tasks > 0);
    assert!(!serde_json::to_string(&snapshot).unwrap().contains("private-metric-canary"));
}

#[test]
fn a_connection_that_nobody_waits_for_is_unconfirmed_only_from_its_first_statement_on() {
    use ReadConnectionStage::{HandshakeAndLogin, SessionSetup, Transport};
    let left = ReadConnectionOutcome::Stopped { reason: culprit_model::error_detail::CollectionStop::Cancelled };
    for (reached, unconfirmed) in
        [(None, 0), (Some(Transport), 0), (Some(HandshakeAndLogin), 0), (Some(SessionSetup), 2)]
    {
        let recorder = ReadConnectionRecorder::default();
        let attempt = recorder.begin();
        let acquisition = attempt.phase(ReadConnectionStage::Acquire, None);
        let phase = reached.map(|stage| attempt.phase(stage, None));
        assert!(recorder.snapshot().unwrap().has_unconfirmed_work());
        drop(phase);
        drop(acquisition);
        let work = recorder.snapshot().unwrap();
        assert!(work.is_valid());
        assert_eq!((work.unconfirmed_phases, work.active_phases), (unconfirmed, 0), "{reached:?}");
        let expected = if unconfirmed > 0 { &ReadConnectionOutcome::Unconfirmed } else { &left };
        assert!(work.attempts[0].phases.iter().all(|phase| phase.outcome == *expected), "{work:?}");
        assert_eq!(recorder.snapshot().unwrap(), work);
    }
}

#[test]
fn a_statement_that_was_answered_leaves_nothing_behind_when_its_connection_is_given_up() {
    let recorder = ReadConnectionRecorder::default();
    let attempt = recorder.begin();
    let acquisition = attempt.phase(ReadConnectionStage::Acquire, None);
    attempt.phase(ReadConnectionStage::SessionSetup, None).finish(ReadConnectionOutcome::Completed);
    drop(acquisition);
    assert!(!recorder.snapshot().unwrap().has_unconfirmed_work());
}

#[test]
fn bounded_retention_preserves_omission_counts_and_unconfirmed_unretained_work() {
    let recorder = ReadConnectionRecorder::default();
    for _ in 0..MAX_READ_CONNECTION_ATTEMPTS + 2 {
        let attempt = recorder.begin();
        attempt.phase(ReadConnectionStage::Acquire, None).finish(ReadConnectionOutcome::Failed {
            code: culprit_model::error::ErrorCode::ConnectionFailed,
            native_code: None,
        });
    }
    let attempt = recorder.begin();
    drop(attempt.phase(ReadConnectionStage::Acquire, None));
    let work = recorder.snapshot().unwrap();
    assert!(work.is_valid());
    assert_eq!(work.attempted, 7);
    assert_eq!(work.omitted_attempts, 3);
    assert_eq!(work.attempts.len(), 4);
    assert_eq!(work.omitted_phases, 3);
    assert_eq!(work.unconfirmed_phases, 1);
    assert!(!work.has_complete_observation_roster());
    let recorder = ReadConnectionRecorder::default();
    let attempt = recorder.begin();
    attempt.phase(ReadConnectionStage::Acquire, None).finish(ReadConnectionOutcome::Failed {
        code: culprit_model::error::ErrorCode::ConnectionFailed,
        native_code: None,
    });
    for _ in 0..MAX_READ_CONNECTION_PHASES + 1 {
        attempt.phase(ReadConnectionStage::RouteSelection, None).finish(ReadConnectionOutcome::Completed);
    }
    let work = recorder.snapshot().unwrap();
    assert!(work.is_valid());
    assert_eq!(work.attempts[0].phases.len(), 12);
    assert_eq!(work.omitted_phases, 2);
    assert_eq!(work.attempts[0].omitted_phases, 2);
}

#[test]
fn ledger_progression_completes_pending_phases_and_preserves_original_completed_fields() {
    let recorder = ReadConnectionRecorder::default();
    let attempt = recorder.begin();
    let acquire = attempt.phase(ReadConnectionStage::Acquire, None);
    let pending = recorder.snapshot().unwrap();
    attempt.connection_use(ReadConnectionUse::FreshConnection);
    attempt.acquired(7);
    acquire.finish(ReadConnectionOutcome::Completed);
    let acquired = recorder.snapshot().unwrap();
    assert!(acquired.follows(&pending));
    assert!(acquired.follows(&acquired));
    let query = attempt.phase(ReadConnectionStage::FirstQuery, Some(digest(b"original")));
    let running = recorder.snapshot().unwrap();
    assert!(running.follows(&acquired));
    query.finish(ReadConnectionOutcome::Failed {
        code: culprit_model::error::ErrorCode::PermissionDenied,
        native_code: Some(229),
    });
    let completed = recorder.snapshot().unwrap();
    assert!(completed.follows(&running));
    assert!(!running.follows(&completed));
    assert!(!pending.follows(&completed));
}

#[test]
fn recorder_snapshots_feed_provider_acquisition_and_source_overhead_views_immutably() {
    let owner =
        ProviderReadObservation::begin("0123456789abcdef0123456789abcdef".into(), ProviderReadKind::Scan).unwrap();
    let operation = owner.operation().unwrap();
    operation.bind_route(SourceAdmissionRoute::SavedConnection { name: "pg-demo".into() });
    operation.bind_engine(culprit_portable_roster::engine_ids::POSTGRES);
    let context = operation.context();
    context.complete_reader_coverage();
    let reader = context.reader(culprit_portable_roster::engine_ids::POSTGRES);
    let grammar = culprit_portable_roster::builtin_roster()
        .require(&culprit_portable_roster::engine_ids::POSTGRES)
        .unwrap()
        .grammar();
    let metrics = ReadMetricsRecorder::with_grammar(grammar);
    let id = metrics.begin("SELECT 'private-source-canary'");
    metrics.finish(id.as_deref(), Duration::from_millis(2), &ReadProgress::default(), &ReadTaskOutcome::default());
    reader.checkpoint(3, metrics.snapshot().map(Into::into));
    reader.setup_included();
    reader.finish(SourceShutdown::Quiescent);
    let summary = operation
        .source_finished(&Ok::<(), culprit_model::error::Error>(()), ProviderReadDisposition::Quiescent, Ok(()))
        .unwrap();
    let ProviderAcquisitionReport::Available { total_admissions, .. } = provider_acquisition::explain(&summary) else {
        panic!("valid current observation")
    };
    assert_eq!(total_admissions.as_deref(), Some("3"));

    // Pending ReadConnectionRecorder snapshot remains immutable after dropping live guard.
    let conn_recorder = ReadConnectionRecorder::default();
    let attempt = conn_recorder.begin();
    let phases =
        [ReadConnectionStage::Acquire, ReadConnectionStage::SessionSetup].map(|stage| attempt.phase(stage, None));
    let mut work: ReadWorkMetrics = ReadMetricsRecorder::with_grammar(grammar).snapshot().unwrap().into();
    work.connection_work = conn_recorder.snapshot().map(Box::new);
    assert!(!work.proves_pre_dispatch_connection_failure(SourceWorkState::Quiescent));
    let input = SourceOverheadEvidence {
        capture: CaptureIdentity { observation_id: "0123456789abcdef0123456789abcdef".into(), revision: None },
        started_at: "2000-01-01T00:00:00Z".into(),
        finished_at: Some("2100-01-01T00:00:00Z".into()),
        status: CollectionStatus::Incomplete(CollectionStop::Cancelled),
        source: None,
        engine: None,
        source_queries: Some(0),
        read_metrics: Some(work),
    };
    let report = source_overhead::explain(&input).unwrap();
    assert!(
        report.connection_work.unwrap().limitations.contains(&t!("view.source_overhead.connection.limit.unconfirmed"))
    );
    let original = report.evidence.read_metrics.unwrap().connection_work.unwrap();
    assert_eq!(original.active_phases, 2);
    drop(phases);
    assert_eq!(original.active_phases, 2);
    // The settings of a session are a statement, so they may still run although nobody waits for them any more.
    assert!(conn_recorder.snapshot().unwrap().has_unconfirmed_work());
}

fn baseline_context() -> NativeReadContext {
    let mut database =
        DatabaseIdentity::server(culprit_portable_roster::engine_ids::MSSQL, "sample", "owned.invalid", 1433, None);
    database.incarnation = Some("native-database-incarnation".into());
    NativeReadContext {
        target: CollectionTarget::Database(database),
        partition: SourcePartition::InstanceLocal {
            member: Some(SharedResourceIdentity {
                engine: culprit_portable_roster::engine_ids::MSSQL,
                kind: SharedResourceKind::Instance,
                namespace: NativeIdentity::new("server-ns"),
                native: NativeIdentity::new("member-1"),
            }),
            epoch: Some("process-1".into()),
        },
        database_writable: Some(true),
        observed_from: "2020-01-01T12:00:00Z".into(),
        observed_until: "2020-01-01T12:00:01Z".into(),
    }
}

#[test]
fn baseline_profile_admission_matches_baseline_and_refuses_focused_or_mismatched_native_contexts() {
    let context = baseline_context();
    let baseline_req = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::QueryCompilation,
        ))),
        budget: CollectionBudget::default(),
    };
    let profile = baseline_profile_expectation(&baseline_req, &context, || true);
    let receipt = profile.qualification().unwrap().clone();
    assert!(receipt.is_valid());
    assert!(profile.matches_request(&baseline_req));

    let original = metadata_lock_original();
    let focused_req = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::SourceRead {
            focus: Box::new(original.focus),
            execution: Box::new(original.execution),
        },
        budget: receipt.tested_budget.clone(),
    };
    focused_req.validate().unwrap();
    assert!(!profile.matches_request(&focused_req));
    assert!(profile.matches_native_context(&context));

    for field in ["unknown-role", "changed-role", "epoch", "database", "member", "clock"] {
        let mut changed = context.clone();
        match field {
            "unknown-role" => changed.database_writable = None,
            "changed-role" => changed.database_writable = Some(false),
            "database" => {
                let CollectionTarget::Database(database) = &mut changed.target else { panic!() };
                database.incarnation = Some("another-original-database".into());
            }
            "epoch" => {
                let SourcePartition::InstanceLocal { epoch, .. } = &mut changed.partition else { panic!() };
                *epoch = Some("another-native-process".into());
            }
            "clock" => changed.observed_until = "1900-01-01T00:00:00Z".into(),
            _ => {
                let SourcePartition::InstanceLocal { member, .. } = &mut changed.partition else { panic!() };
                *member = None;
            }
        }
        assert!(!profile.matches_native_context(&changed), "{field}");
    }

    let mut wider = receipt.tested_budget.clone();
    wider.max_queries += 1;
    assert!(SourceProfileAdmission::new(digest(b"baseline-native-route"), receipt, wider, || true).is_err());
}

use super::*;
use crate::collector::fleet::{schedule::Job, test_support::*, work::Checkpoint};
use culprit_model::{
    CaptureIdentity,
    coverage::{SourceFailure, StateSourceCoverage},
    error_detail::CollectionStop,
    plan::digest,
};
use culprit_protocol::{CollectionStatus, FleetGap, FleetGapReason, FleetWork, SourceWorkState, TelemetryRange};
use tokio_util::sync::CancellationToken;
mod always_busy;
mod completion;
mod declared;
mod definitions;
mod expiring;
mod failing;
mod history_turns;
mod not_set_up;
mod read_order;
mod readiness;
mod remote_receipts;
mod scheduler_persistence;
mod unusable;

#[tokio::test]
async fn complete_snapshot_operations_keep_unavailable_partial_and_empty_native_coverage_distinct() {
    use culprit_model::{
        SourceState,
        coverage::{UnreadFiles, UnreadLog},
    };
    let root = tempfile::tempdir().unwrap();
    let inventory = inventory(ScheduledCollection::Snapshot { dataset: SnapshotDataset::Operational });
    let job = job(&inventory);
    let journal = FleetJournal::open(&root.path().join("state"), &inventory, "one").await.unwrap();
    let mut outbox = outbox(&root.path().join("outbox")).await;
    let backend = Backend::new();
    let log =
        |left_out| StateSourceCoverage::collected("native".into(), 0).with_unread_log(Some(UnreadLog::Files(left_out)));
    let [earlier_run, without_zone, unreadable] = [(3, 0, 0), (3, 2, 0), (0, 0, 1)].map(|(earlier, zone, format)| {
        log(UnreadFiles { earlier_run: earlier, without_zone: zone, unreadable: format, ..UnreadFiles::default() })
    });
    for (sources, expected, is_named) in [
        (
            vec![StateSourceCoverage::unavailable("native".into(), culprit_model::ErrorCode::PermissionDenied, None)],
            SourceState::Unavailable,
            true,
        ),
        (vec![StateSourceCoverage::not_applicable("native".into())], SourceState::NotApplicable, false),
        (vec![StateSourceCoverage::observed("native".into(), 0, false)], SourceState::Partial, false),
        (
            vec![
                StateSourceCoverage::observed("native".into(), 0, false)
                    .with_failure(Some(SourceFailure::missing(&["SEE THE REST"]))),
            ],
            SourceState::Partial,
            true,
        ),
        (vec![earlier_run], SourceState::Partial, false),
        (vec![without_zone], SourceState::Partial, true),
        (vec![unreadable], SourceState::Partial, true),
        (vec![StateSourceCoverage::collected("native".into(), 0)], SourceState::Empty, false),
        (vec![StateSourceCoverage::collected("native".into(), 1)], SourceState::Collected, false),
    ] {
        let unavailable = if is_named { sources.clone() } else { vec![] };
        *backend.state_sources.lock().unwrap() = Some(sources);
        let result = work::execute(
            &admitted(&backend),
            &journal,
            &mut CaptureStorage::local(&mut outbox),
            &job,
            &CancellationToken::new(),
            now(),
        )
        .await
        .unwrap();
        assert_eq!(result.event.status, CollectionStatus::Complete);
        assert_eq!(result.event.native_coverage, Some(expected));
        assert_eq!(result.event.unavailable_sources, unavailable, "the event names what couldn't be read, and why");
        assert!(result.refused.is_none());
        assert!(journal.load(&job.key).await.unwrap().pending.is_none());

        *backend.status.lock().unwrap() = CollectionStatus::Incomplete(CollectionStop::RowLimit);
        let interrupted = work::execute(
            &admitted(&backend),
            &journal,
            &mut CaptureStorage::local(&mut outbox),
            &job,
            &CancellationToken::new(),
            now(),
        )
        .await
        .unwrap();
        assert_eq!(interrupted.event.status, CollectionStatus::Incomplete(CollectionStop::RowLimit));
        assert!(interrupted.event.unavailable_sources.is_empty(), "its status says why nothing came");
        assert_eq!(
            interrupted.event.native_coverage,
            Some(match expected {
                SourceState::Collected | SourceState::Empty => SourceState::Partial,
                other => other,
            }),
            "interrupted capture must retain known source unavailability or inapplicability"
        );
        *backend.status.lock().unwrap() = CollectionStatus::Complete;
    }
}

#[tokio::test]
async fn one_connection_keeps_subject_requests_checkpoints_and_retention_gaps_separate_across_restart() {
    let root = tempfile::tempdir().unwrap();
    let inventory = database_and_pool_inventory();
    let jobs = subject_jobs(&inventory);
    assert_eq!(jobs[0].connection, jobs[1].connection);
    assert_ne!(jobs[0].key, jobs[1].key);
    let state = root.path().join("state");
    let journal = FleetJournal::open(&state, &inventory, "one").await.unwrap();
    let mut outbox = outbox(&root.path().join("outbox")).await;
    let backend = Backend::new();
    *backend.status.lock().unwrap() = CollectionStatus::Incomplete(CollectionStop::RetentionGap);
    *backend.resource_bounds.lock().unwrap() = Some(("2026-11-10T11:59:00Z".into(), "2026-11-10T12:00:00Z".into()));
    for job in &jobs {
        let result = work::execute(
            &admitted(&backend),
            &journal,
            &mut CaptureStorage::local(&mut outbox),
            job,
            &CancellationToken::new(),
            now(),
        )
        .await
        .unwrap();
        assert_eq!(result.event.target, job.target);
        assert_eq!(result.event.status, CollectionStatus::Incomplete(CollectionStop::RetentionGap));
        assert_eq!(backend.requests.lock().unwrap().last().unwrap().subject, job.subject);
    }
    drop(journal);
    let reopened = FleetJournal::open(&state, &inventory, "one").await.unwrap();
    for job in &jobs {
        let checkpoint = reopened.load(&job.key).await.unwrap();
        assert!(checkpoint.pending.is_none());
        assert!(job.subject.accepts(checkpoint.target.as_ref().unwrap()));
        assert_eq!(checkpoint.last_until.as_deref(), Some("2026-11-10T11:59:00+00:00"));
    }
    let gaps = reopened.gaps(None, 10).await.unwrap().gaps;
    assert_eq!(gaps.len(), 2);
    assert_eq!(gaps[0].connection, gaps[1].connection);
    assert_ne!(gaps[0].target, gaps[1].target);
    assert_ne!(gaps[0].id, gaps[1].id);
}

#[tokio::test]
async fn a_wrong_native_pool_result_cannot_pin_or_advance_the_expected_subject() {
    let (inventory, event) = test_support::rejected_pool_capture().await;
    assert_eq!(event.status, CollectionStatus::Incomplete(CollectionStop::InvalidPage));
    let diagnostic = event.diagnostic.as_ref().unwrap();
    let rule = diagnostic.locator_in_test().expect("a stable source refusal rule");
    assert_eq!(rule, "telemetry.request.match_target_accepted");
    let health = crate::collector::health::CollectorHealth::new(&inventory, "one").unwrap();
    health.collection(&event).unwrap();
    let metrics = String::from_utf8(health.reply().unwrap().metrics).unwrap();
    let series = format!(
        r#"culprit_collector_failure_diagnostics_total{{operation="collection",locator="{}",class=""}} 1"#,
        rule
    );
    assert!(metrics.lines().any(|line| line == series));
    assert!(!metrics.contains("unrelated-pool"));
}

#[tokio::test]
async fn a_capture_file_failure_shares_its_os_code_without_its_path_or_sentence() {
    use culprit_model::error::{FailureClass, IoFailure, StorageCode, local_operation_error_detail};

    const MARKER: &str = "private-capture-directory-canary";
    let root = tempfile::tempdir().unwrap();
    let inventory = inventory(ScheduledCollection::Snapshot { dataset: SnapshotDataset::Operational });
    let job = job(&inventory);
    let state = root.path().join("state");
    let journal = FleetJournal::open(&state, &inventory, "one").await.unwrap();
    let (request, _) =
        windows::request(&job.schedule, &job.subject, &journal.load(&job.key).await.unwrap(), now()).unwrap();
    let directory = root.path().join(MARKER);
    let capture = CaptureIdentity { observation_id: "fixture-capture".into(), revision: None };
    let mut files = crate::collector::record_verification::create(&directory, request, capture, None).unwrap();
    let manifest = directory.join("manifest.json");
    let saved_manifest = std::fs::read(&manifest).unwrap();

    let destination = directory.join(files.manifest.files[0].stream.file_name());
    std::fs::create_dir(&destination).unwrap();
    std::fs::write(destination.join("keep"), []).unwrap();
    let error = files.seal(0).unwrap_err();
    let cause = std::fs::rename(directory.join(&files.manifest.files[0].file), &destination).unwrap_err();
    let code = cause.raw_os_error().unwrap();
    let sentence = cause.to_string();
    let class = FailureClass::Io { kind: IoFailure::from(cause.kind()), code: Some(StorageCode::Os(code)) };
    assert_eq!(error.diagnostic().unwrap().class, Some(class));
    let local = local_operation_error_detail(&error).unwrap();
    assert!(local.contains(MARKER));
    assert!(local.contains(&sentence));
    let serialized_error = serde_json::to_string(&error).unwrap();

    let stopped = work::failure(&job, FleetWork::Capture, error, SourceWorkState::Quiescent).unwrap();
    assert_eq!(stopped.event.status, CollectionStatus::Incomplete(CollectionStop::StorageFailed));
    let wire = serde_json::to_value(&stopped.event).unwrap();
    assert_eq!(wire["diagnostic"]["class"], serde_json::to_value(class).unwrap());
    let health = crate::collector::health::CollectorHealth::new(&inventory, "one").unwrap();
    health.collection(&stopped.event).unwrap();
    let metrics = String::from_utf8(health.reply().unwrap().metrics).unwrap();
    assert!(metrics.contains(&format!("class=\"{}\",system_code=\"os.{code}\"}} 1\n", class.label())));

    assert_eq!(std::fs::read(manifest).unwrap(), saved_manifest);
    let saved = String::from_utf8(saved_manifest).unwrap();
    for shared in [serialized_error, wire.to_string(), metrics, saved] {
        assert!(!shared.contains(MARKER));
        assert!(!shared.contains(&sentence));
    }
}

#[tokio::test]
async fn an_unobserved_tail_retries_the_exact_window_until_native_samples_close_it() {
    let root = tempfile::tempdir().unwrap();
    let inventory = database_and_pool_inventory();
    let [_, job] = subject_jobs(&inventory);
    let journal = FleetJournal::open(&root.path().join("state"), &inventory, "one").await.unwrap();
    let mut outbox = outbox(&root.path().join("outbox")).await;
    let backend = Backend::new();
    *backend.status.lock().unwrap() = CollectionStatus::Incomplete(CollectionStop::SourceNotReady);
    *backend.resource_bounds.lock().unwrap() = Some(("2026-11-10T11:30:00Z".into(), "2026-11-10T11:58:50Z".into()));
    let cancellation = CancellationToken::new();
    let result = work::execute(
        &admitted(&backend),
        &journal,
        &mut CaptureStorage::local(&mut outbox),
        &job,
        &cancellation,
        now(),
    )
    .await
    .unwrap();
    assert_eq!(result.event.status, CollectionStatus::Incomplete(CollectionStop::SourceNotReady));
    assert!(matches!(result.outcome, scheduler::Outcome::NotReady));
    let pending = journal.load(&job.key).await.unwrap();
    assert!(pending.last_until.is_none());
    assert!(pending.pending.is_some());
    assert!(journal.gaps(None, 10).await.unwrap().gaps.is_empty());
    *backend.failure.lock().unwrap() = Some(CollectionStop::SourceNotReady);
    let retry = work::execute(
        &admitted(&backend),
        &journal,
        &mut CaptureStorage::local(&mut outbox),
        &job,
        &cancellation,
        now(),
    )
    .await
    .unwrap();
    assert_eq!(retry.event.status, CollectionStatus::Incomplete(CollectionStop::SourceNotReady));
    assert!(matches!(retry.outcome, scheduler::Outcome::NotReady));
    *backend.status.lock().unwrap() = CollectionStatus::Complete;
    *backend.resource_bounds.lock().unwrap() = Some(("2026-11-10T11:30:00Z".into(), "2026-11-10T12:00:00Z".into()));
    let later = now() + chrono::TimeDelta::minutes(5);
    let result = work::execute(
        &admitted(&backend),
        &journal,
        &mut CaptureStorage::local(&mut outbox),
        &job,
        &cancellation,
        later,
    )
    .await
    .unwrap();
    assert_eq!(result.event.status, CollectionStatus::Complete);
    {
        let requests = backend.requests.lock().unwrap();
        assert_eq!(requests[0], requests[1]);
        assert_eq!(requests[1], requests[2]);
    }
    let completed = journal.load(&job.key).await.unwrap();
    assert!(completed.pending.is_none());
    assert_eq!(completed.last_until.as_deref(), Some("2026-11-10T11:59:00+00:00"));
    assert!(journal.gaps(None, 10).await.unwrap().gaps.is_empty());
}

#[tokio::test]
async fn an_incorrect_retention_gap_cannot_skip_an_unobserved_tail() {
    let root = tempfile::tempdir().unwrap();
    let inventory = database_and_pool_inventory();
    let [_, job] = subject_jobs(&inventory);
    let journal = FleetJournal::open(&root.path().join("state"), &inventory, "one").await.unwrap();
    let mut outbox = outbox(&root.path().join("outbox")).await;
    let backend = Backend::new();
    *backend.status.lock().unwrap() = CollectionStatus::Incomplete(CollectionStop::RetentionGap);
    *backend.resource_bounds.lock().unwrap() = Some(("2026-11-10T11:30:00Z".into(), "2026-11-10T11:59:50Z".into()));
    let result = work::execute(
        &admitted(&backend),
        &journal,
        &mut CaptureStorage::local(&mut outbox),
        &job,
        &CancellationToken::new(),
        now(),
    )
    .await
    .unwrap();
    assert_eq!(result.event.status, CollectionStatus::Incomplete(CollectionStop::InvalidPage));
    let checkpoint = journal.load(&job.key).await.unwrap();
    assert!(checkpoint.pending.is_some());
    assert!(checkpoint.last_until.is_none());
    assert!(journal.gaps(None, 10).await.unwrap().gaps.is_empty());
}

#[tokio::test]
async fn local_history_stops_preserve_discovery_without_charging_the_pool() {
    let root = tempfile::tempdir().unwrap();
    let inventory = inventory(ScheduledCollection::QueryHistory { lookback_seconds: 7_200, reconcile_seconds: 7_200 });
    let job = job(&inventory);
    let backend = Backend::new();
    let journal = FleetJournal::open(&root.path().join("state"), &inventory, "one").await.unwrap();
    let mut outbox = outbox(&root.path().join("outbox")).await;
    let mut storage = CaptureStorage::local(&mut outbox);
    let cancelled = CancellationToken::new();
    cancelled.cancel();
    let expired = tokio::time::Instant::now() - scheduler::ADMISSION_START_WINDOW;
    for (owner, token, reason, started_late) in [
        (admitted(&backend), cancelled, CollectionStop::Cancelled, false),
        (
            admission::AdmittedBackend::new(&backend, expired),
            CancellationToken::new(),
            CollectionStop::AdmissionExpired,
            true,
        ),
    ] {
        let result = work::execute(&owner, &journal, &mut storage, &job, &token, now()).await.unwrap();
        assert_eq!(result.event.work, FleetWork::DiscoverIntervals);
        assert_eq!(result.event.status, CollectionStatus::Incomplete(reason));
        match result.outcome {
            scheduler::Outcome::NotStarted => assert!(!started_late),
            scheduler::Outcome::AdmissionExpired => assert!(started_late),
            _ => panic!("{reason:?} is no fault of the pool"),
        }
        assert_eq!(*backend.discoveries.lock().unwrap(), 0);
    }
    let retry = work::execute(&admitted(&backend), &journal, &mut storage, &job, &CancellationToken::new(), now())
        .await
        .unwrap();
    assert_eq!(retry.event.work, FleetWork::DiscoverIntervals);
    assert_eq!(retry.event.status, CollectionStatus::Complete);
    assert_eq!(*backend.discoveries.lock().unwrap(), 1);
}

#[tokio::test]
async fn history_discovery_failed_captures_and_remaining_intervals_survive_restart_without_rediscovery() {
    let root = tempfile::tempdir().unwrap();
    let inventory = inventory(ScheduledCollection::QueryHistory { lookback_seconds: 7_200, reconcile_seconds: 7_200 });
    let job = job(&inventory);
    let backend = Backend::new();
    let cancellation = CancellationToken::new();
    let state = root.path().join("state");
    let journal = FleetJournal::open(&state, &inventory, "one").await.unwrap();
    let mut outbox = outbox(&root.path().join("outbox")).await;
    let first = work::execute(
        &admitted(&backend),
        &journal,
        &mut CaptureStorage::local(&mut outbox),
        &job,
        &cancellation,
        now(),
    )
    .await
    .unwrap();
    assert_eq!(first.event.work, FleetWork::DiscoverIntervals);
    assert_eq!(*backend.discoveries.lock().unwrap(), 1);
    *backend.failure.lock().unwrap() = Some(CollectionStop::TimedOut);
    let failed = work::execute(
        &admitted(&backend),
        &journal,
        &mut CaptureStorage::local(&mut outbox),
        &job,
        &cancellation,
        now(),
    )
    .await
    .unwrap();
    assert_eq!(failed.event.status, CollectionStatus::Incomplete(CollectionStop::TimedOut));
    work::execute(&admitted(&backend), &journal, &mut CaptureStorage::local(&mut outbox), &job, &cancellation, now())
        .await
        .unwrap();
    drop(journal);
    let reopened = FleetJournal::open(&state, &inventory, "one").await.unwrap();
    work::execute(&admitted(&backend), &reopened, &mut CaptureStorage::local(&mut outbox), &job, &cancellation, now())
        .await
        .unwrap();
    let requests = backend.requests.lock().unwrap().clone();
    assert_eq!(requests.len(), 3);
    assert_eq!(requests[0], requests[1]);
    assert_ne!(requests[1], requests[2]);
    assert_eq!(*backend.discoveries.lock().unwrap(), 1);
    assert!(reopened.load(&job.key).await.unwrap().history.is_none());
}

#[tokio::test]
async fn assignment_changes_and_overlapping_local_owners_are_refused_without_changing_saved_work() {
    let root = tempfile::tempdir().unwrap();
    let state = root.path().join("state");
    let mut inventory = inventory(ScheduledCollection::Snapshot { dataset: SnapshotDataset::Settings });
    let job = job(&inventory);
    let journal = FleetJournal::open(&state, &inventory, "one").await.unwrap();
    let checkpoint = Checkpoint { last_until: Some("2026-11-10T00:00:00Z".into()), ..Default::default() };
    journal.save(&job.key, &checkpoint).await.unwrap();
    assert!(FleetJournal::open(&state, &inventory, "one").await.is_err());
    drop(journal);
    inventory.targets[0].admission_group = "different-pool".into();
    assert!(FleetJournal::open(&state, &inventory, "one").await.is_err());
    inventory.targets[0].admission_group = "pool".into();
    let reopened = FleetJournal::open(&state, &inventory, "one").await.unwrap();
    assert_eq!(reopened.load(&job.key).await.unwrap().last_until, checkpoint.last_until);
}

#[tokio::test]
async fn a_database_recreated_during_a_history_scan_cannot_inherit_the_old_cursor() {
    let root = tempfile::tempdir().unwrap();
    let inventory = inventory(ScheduledCollection::QueryHistory { lookback_seconds: 7_200, reconcile_seconds: 7_200 });
    let journal = FleetJournal::open(&root.path().join("state"), &inventory, "one").await.unwrap();
    let mut outbox = outbox(&root.path().join("outbox")).await;
    let backend = Backend::new();
    let job = job(&inventory);
    let cancellation = CancellationToken::new();
    work::execute(&admitted(&backend), &journal, &mut CaptureStorage::local(&mut outbox), &job, &cancellation, now())
        .await
        .unwrap();
    let before = serde_json::to_value(journal.load(&job.key).await.unwrap()).unwrap();
    backend.database.lock().unwrap().incarnation = Some("new-generation".into());
    let result = work::execute(
        &admitted(&backend),
        &journal,
        &mut CaptureStorage::local(&mut outbox),
        &job,
        &cancellation,
        now(),
    )
    .await
    .unwrap();
    assert_eq!(result.event.status, CollectionStatus::Incomplete(CollectionStop::SourceChanged));
    let changed = result.changed.expect("the run learns which database it found");
    assert_eq!((changed.expected.incarnation, changed.found.incarnation), (None, Some("new-generation".into())));
    assert_eq!(serde_json::to_value(journal.load(&job.key).await.unwrap()).unwrap(), before);
}

#[tokio::test]
async fn a_clock_that_was_set_back_makes_one_schedule_wait_and_ends_nothing() {
    let root = tempfile::tempdir().unwrap();
    let inventory = inventory(ScheduledCollection::ResourceHistory { window_seconds: 300, overlap_seconds: 30 });
    let journal = FleetJournal::open(&root.path().join("state"), &inventory, "one").await.unwrap();
    let mut outbox = outbox(&root.path().join("outbox")).await;
    let backend = Backend::new();
    let job = job(&inventory);
    let read = Some((now() - chrono::TimeDelta::minutes(10)).to_rfc3339());
    journal.save(&job.key, &Checkpoint { last_until: read.clone(), ..Default::default() }).await.unwrap();
    for (hours, waits) in [(-1, true), (0, false)] {
        let now = now() + chrono::TimeDelta::hours(hours);
        let backend = admitted(&backend);
        let mut storage = CaptureStorage::local(&mut outbox);
        let running = CancellationToken::new();
        let result = work::execute(&backend, &journal, &mut storage, &job, &running, now).await.unwrap();
        if waits {
            assert_eq!(result.event.status, CollectionStatus::Incomplete(CollectionStop::ClockMovedBack));
            assert!(matches!(result.outcome, scheduler::Outcome::Skipped { more: false }), "its pool owes no rest");
            let checkpoint = journal.load(&job.key).await.unwrap();
            assert_eq!((checkpoint.last_until, checkpoint.pending), (read.clone(), None));
        } else {
            assert_eq!(result.event.status, CollectionStatus::Complete);
        }
    }
    assert_eq!(backend.requests.lock().unwrap().len(), 1, "it reads nothing while it waits");
}

#[tokio::test]
async fn a_database_renamed_during_a_history_scan_is_still_the_same_one() {
    let root = tempfile::tempdir().unwrap();
    let inventory = inventory(ScheduledCollection::QueryHistory { lookback_seconds: 7_200, reconcile_seconds: 7_200 });
    let journal = FleetJournal::open(&root.path().join("state"), &inventory, "one").await.unwrap();
    let mut outbox = outbox(&root.path().join("outbox")).await;
    let backend = Backend::new();
    backend.database.lock().unwrap().incarnation = Some("one-generation".into());
    let job = job(&inventory);
    for name in ["fixture", "renamed", "renamed"] {
        backend.database.lock().unwrap().database = name.into();
        let result = work::execute(
            &admitted(&backend),
            &journal,
            &mut CaptureStorage::local(&mut outbox),
            &job,
            &CancellationToken::new(),
            now(),
        )
        .await
        .unwrap();
        assert_eq!(result.event.status, CollectionStatus::Complete, "{name}");
        assert!(result.changed.is_none(), "{name}");
    }
}

fn backfill_gap() -> FleetGap {
    FleetGap {
        target: "fixture".into(),
        id: digest(b"gap"),
        connection: "fixture".into(),
        schedule: "test".into(),
        range: TelemetryRange::TimeWindow { from: "2026-11-01T00:00:00Z".into(), until: "2026-11-02T00:00:00Z".into() },
        reason: FleetGapReason::BackfillLimit,
        recorded_at: "2026-11-10T00:00:00Z".into(),
        capture: None,
    }
}

#[tokio::test]
async fn oversized_gap_batches_cannot_advance_the_checkpoint_or_poison_later_reads() {
    use culprit_collector_host::fleet::journal::test_support::MAX_CHECKPOINT_BYTES;

    let root = tempfile::tempdir().unwrap();
    let state = root.path().join("state");
    let inventory = inventory(ScheduledCollection::ResourceHistory { window_seconds: 300, overlap_seconds: 30 });
    let key = job(&inventory).key;
    let journal = FleetJournal::open(&state, &inventory, "one").await.unwrap();
    let next = Checkpoint { last_until: Some("2026-11-02T00:00:00Z".into()), ..Default::default() };
    let oversized = FleetGap { id: digest(b"oversized"), target: "x".repeat(MAX_CHECKPOINT_BYTES), ..backfill_gap() };
    assert!(journal.save_progress(&key, &next, std::iter::repeat(backfill_gap())).await.is_err());
    assert!(journal.save_progress(&key, &next, [backfill_gap(), oversized]).await.is_err());
    drop(journal);

    let reopened = FleetJournal::open(&state, &inventory, "one").await.unwrap();
    assert!(reopened.load(&key).await.unwrap().last_until.is_none());
    assert!(reopened.gaps(None, 10).await.unwrap().gaps.is_empty());
    reopened.save_progress(&key, &next, Some(backfill_gap())).await.unwrap();
    assert_eq!(reopened.gaps(None, 10).await.unwrap().gaps, [backfill_gap()]);
}

#[tokio::test]
async fn coverage_gaps_survive_checkpoint_reopen_and_repeated_receipts_do_not_duplicate_them() {
    let root = tempfile::tempdir().unwrap();
    let state = root.path().join("state");
    let inventory = inventory(ScheduledCollection::Snapshot { dataset: SnapshotDataset::Settings });
    let key = job(&inventory).key;
    let journal = FleetJournal::open(&state, &inventory, "one").await.unwrap();
    let gap = backfill_gap();
    let checkpoint = Checkpoint { last_until: Some("2026-11-02T00:00:00Z".into()), ..Default::default() };
    journal.save_progress(&key, &checkpoint, Some(gap.clone())).await.unwrap();
    journal.save_progress(&key, &checkpoint, Some(gap.clone())).await.unwrap();
    drop(journal);
    let reopened = FleetJournal::open(&state, &inventory, "one").await.unwrap();
    let page = reopened.gaps(None, 10).await.unwrap();
    assert_eq!(page.gaps, std::slice::from_ref(&gap));
    assert!(reopened.gaps(Some(&page.cursor), 10).await.unwrap().gaps.is_empty());
    let mut later = gap.clone();
    later.id = "0".repeat(64);
    reopened.save_progress(&key, &checkpoint, Some(later.clone())).await.unwrap();
    assert_eq!(reopened.gaps(Some(&page.cursor), 10).await.unwrap().gaps, [later]);
    assert_eq!(reopened.load(&key).await.unwrap().last_until, checkpoint.last_until);
}

#[tokio::test]
async fn failed_windows_retry_identically_and_unrecoverable_retention_advances_only_with_a_durable_gap() {
    let root = tempfile::tempdir().unwrap();
    let inventory = inventory(ScheduledCollection::ResourceHistory { window_seconds: 300, overlap_seconds: 30 });
    let journal = FleetJournal::open(&root.path().join("state"), &inventory, "one").await.unwrap();
    let mut outbox = outbox(&root.path().join("outbox")).await;
    let backend = Backend::new();
    let job = job(&inventory);
    journal
        .save(&job.key, &Checkpoint { last_until: Some("2026-10-01T00:00:00Z".into()), ..Default::default() })
        .await
        .unwrap();
    let cancellation = CancellationToken::new();
    *backend.failure.lock().unwrap() = Some(CollectionStop::TimedOut);
    work::execute(&admitted(&backend), &journal, &mut CaptureStorage::local(&mut outbox), &job, &cancellation, now())
        .await
        .unwrap();
    assert_eq!(journal.load(&job.key).await.unwrap().last_until.as_deref(), Some("2026-10-01T00:00:00Z"));
    assert!(journal.gaps(None, 10).await.unwrap().gaps.is_empty());
    work::execute(&admitted(&backend), &journal, &mut CaptureStorage::local(&mut outbox), &job, &cancellation, now())
        .await
        .unwrap();
    let requests = backend.requests.lock().unwrap().clone();
    assert_eq!(requests[0], requests[1]);
    let before = journal.load(&job.key).await.unwrap().last_until;
    let gap = journal.gaps(None, 10).await.unwrap();
    assert_eq!(gap.gaps[0].reason, FleetGapReason::BackfillLimit);
    *backend.status.lock().unwrap() = CollectionStatus::Incomplete(CollectionStop::RetentionGap);
    *backend.resource_bounds.lock().unwrap() = Some(("2026-11-10T11:59:00Z".into(), "2026-11-10T12:00:00Z".into()));
    let result = work::execute(
        &admitted(&backend),
        &journal,
        &mut CaptureStorage::local(&mut outbox),
        &job,
        &cancellation,
        now(),
    )
    .await
    .unwrap();
    assert_eq!(result.event.status, CollectionStatus::Incomplete(CollectionStop::RetentionGap));
    assert_ne!(journal.load(&job.key).await.unwrap().last_until, before);
    assert_eq!(journal.gaps(Some(&gap.cursor), 10).await.unwrap().gaps[0].reason, FleetGapReason::NativeRetention);
}

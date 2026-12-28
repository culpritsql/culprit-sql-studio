use super::*;
use crate::capture_fixtures::mssql_test_ext::{ActivityWaitFocusResult, DiagnosticFocusMssqlTestExt};
use crate::collector::delivery::diagnostic_recovery::load_diagnostic_checkpoint;
use crate::collector::delivery::diagnostic_recovery::load_diagnostic_input;
use crate::collector::delivery::object_store::{NativeRecovery, ObjectRecoveryStore, files::FileObjects};
use crate::collector::delivery::recovery::RecoveryStore;
use crate::collector::delivery::recovery::stage_and_commit;
use crate::collector::diagnostics::DiagnosticPolicies;
use crate::collector::diagnostics::drain_pending;
use crate::collector::diagnostics::set_analysis;
use crate::collector::fleet::admission::AdmittedBackend;
use crate::collector::fleet::investigations::tests::support::Harness;
use crate::collector::fleet::investigations::tests::support::capture_frame;
use crate::collector::fleet::schedule::Work;
use crate::collector::fleet::scheduler::Outcome;
use crate::collector::outbox::pass;
use culprit_core::telemetry::NativeDataset;
use culprit_evidence::delivery::contract::Contract;
use culprit_evidence::delivery::recovery::RecoveryRead as _;
use culprit_model::{
    coverage::StateSourceCoverage,
    error_detail::{DeliveryProblem, OutboxProblem},
    plan::digest,
    time::SourceContinuity,
};
use culprit_mssql::request_work::page_waits::{PageWaitRelation, PageWaitRequestState};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_mssql_portable::reports::focus::FocusSourceState;
use culprit_protocol::{
    DiagnosticAnalysisStatus, DiagnosticLifecycle, OutboxLimits, SourceWorkState,
    collector_fleet::DiagnosticAnalysisIssue,
};
use tokio_util::sync::CancellationToken;

async fn scheduler(harness: &Harness) -> Scheduler {
    let mut scheduler = Scheduler::new(&harness.inventory, "one").unwrap();
    let wall = chrono::Utc::now();
    let state = scheduler.initial_state(Duration::ZERO, wall).unwrap();
    scheduler.persisted(harness.journal.initialize_scheduler(state).await.unwrap()).unwrap();
    assert!(matches!(scheduler.take(Duration::ZERO).unwrap(), Some(Work::Scheduled(_))));
    let state = scheduler.admission_checkpoint(Duration::ZERO, wall).unwrap();
    scheduler.persisted(harness.journal.update_scheduler(state).await.unwrap()).unwrap();
    scheduler.finish(Duration::ZERO, Outcome::Complete).unwrap();
    let state = scheduler.completion_checkpoint(Duration::ZERO, wall).unwrap();
    scheduler.persisted(harness.journal.update_scheduler(state).await.unwrap()).unwrap();
    scheduler
}
fn investigations(harness: &mut Harness) -> Investigations {
    let mut investigations = Investigations::new(&harness.inventory, "one");
    investigations.bindings = std::mem::take(&mut harness.bindings);
    investigations
}
async fn enqueue(harness: &mut Harness, scheduler: &mut Scheduler) -> DiagnosticInvestigationIntent {
    let candidate = harness.prepare(&CancellationToken::new()).await.unwrap().pop().unwrap();
    harness.outbox.pin_investigation_parent(&candidate.intent).await.unwrap().unwrap();
    let FocusEnrollment::Enqueued(update) =
        scheduler.enqueue_focus(candidate.job, Duration::ZERO, chrono::Utc::now()).unwrap()
    else {
        panic!()
    };
    scheduler.persisted(harness.journal.enqueue_focused(candidate.intent.clone(), *update).await.unwrap()).unwrap();
    candidate.intent
}
/// The next poll doesn't see the request any more. Only one that saw every session shows that it ended.
async fn poll_without_the_request(harness: &mut Harness, manager: &mut Investigations, saw_every_session: bool) {
    poll_without_the_request_at("2020-01-01T12:01:00Z", harness, manager, saw_every_session).await;
}
/// Nobody waits for the page any more, and these polls show it for more than fifteen minutes.
async fn the_page_stays_quiet(harness: &mut Harness, manager: &mut Investigations) {
    for minute in (2..=16).step_by(2) {
        poll_without_the_request_at(&format!("2020-01-01T12:{minute:02}:00Z"), harness, manager, true).await;
    }
}
async fn poll_without_the_request_at(
    at: &str,
    harness: &mut Harness,
    manager: &mut Investigations,
    saw_every_session: bool,
) {
    let mut recovered = harness.backend.activity.clone();
    recovered.records.clear();
    let SourceObservation::Activity { snapshot: frame, .. } = &mut recovered.source.observation else { panic!() };
    frame.at = at.into();
    frame.observed_from = frame.at.clone();
    frame.observed_until = frame.at.clone();
    frame.native_rows = 0;
    frame.observations = 0;
    frame.coverage = StateSourceCoverage::observed(recovered.source.source.clone(), 0, saw_every_session);
    capture_frame(&mut harness.outbox, recovered.clone()).await;
    let policies = DiagnosticPolicies::from_inventory(&harness.inventory, "one").unwrap();
    drain_pending(&mut harness.outbox, &policies, &CancellationToken::new(), None).await.unwrap();
    manager.bindings.observe("target", &recovered.source, &harness.backend.revision).unwrap();
}

#[tokio::test]
async fn startup_reconciles_orphan_owners_without_removing_or_reopening_canonical_pending_work() {
    let mut harness = Harness::new(1).await;
    let mut scheduler = scheduler(&harness).await;
    let intent = enqueue(&mut harness, &mut scheduler).await;
    let key = intent.key().unwrap();
    let mut orphan_intent = intent.clone();
    orphan_intent.episode_revision = "2".parse().unwrap();
    harness.outbox.pin_investigation_parent(&orphan_intent).await.unwrap().unwrap();
    let mut manager = Investigations::new(&harness.inventory, "one");
    let source_calls = harness.backend.calls.opened.load(std::sync::atomic::Ordering::SeqCst);
    manager
        .reconcile(
            &harness.backend,
            &harness.journal,
            &mut CaptureStorage::local(&mut harness.outbox),
            &mut scheduler,
            tokio::time::Instant::now(),
            &CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(harness.outbox.investigation_parent_keys().await.unwrap().as_slice(), std::slice::from_ref(&key));
    assert_eq!(harness.journal.focused_intent(&key).await.unwrap(), Some(intent));
    assert_eq!(harness.backend.calls.opened.load(std::sync::atomic::Ordering::SeqCst), source_calls);
}

#[tokio::test]
async fn a_queued_question_stays_until_polls_that_saw_every_session_show_that_its_wait_is_over() {
    for saw_every_session in [false, true] {
        let mut harness = Harness::new(1).await;
        let mut scheduler = scheduler(&harness).await;
        let intent = enqueue(&mut harness, &mut scheduler).await;
        let mut manager = investigations(&mut harness);
        if saw_every_session {
            the_page_stays_quiet(&mut harness, &mut manager).await;
        } else {
            poll_without_the_request(&mut harness, &mut manager, false).await;
        }
        manager
            .reconcile(
                &harness.backend,
                &harness.journal,
                &mut CaptureStorage::local(&mut harness.outbox),
                &mut scheduler,
                tokio::time::Instant::now(),
                &CancellationToken::new(),
            )
            .await
            .unwrap();
        let input = harness
            .outbox
            .diagnostic_input(&intent.focus.parent().capture.observation_id, DIAGNOSTIC_CONTROLLER_VERSION)
            .await
            .unwrap();
        let mut episodes = input.checkpoint.unwrap().episodes.into_iter();
        let episode = episodes.find(|episode| episode.id == intent.episode_id);
        let queued = harness.journal.focused_intent(&intent.key().unwrap()).await.unwrap();
        if saw_every_session {
            assert!(episode.is_none() && queued.is_none(), "nothing is left to ask about it");
            assert!(harness.outbox.investigation_parent_keys().await.unwrap().is_empty());
        } else {
            let episode = episode.unwrap();
            assert_eq!(episode.lifecycle, DiagnosticLifecycle::Uncertain);
            assert!(episode.analysis.needs_work() && episode.recovery.is_none());
            assert_ne!(episode.issue, Some(DiagnosticAnalysisIssue::NativeContextGone));
            assert_eq!(queued, Some(intent));
        }
    }
}

#[tokio::test]
async fn a_stale_never_started_route_cancels_durably_without_changing_native_resource_history() {
    let mut harness = Harness::new(1).await;
    let mut scheduler = scheduler(&harness).await;
    let intent = enqueue(&mut harness, &mut scheduler).await;
    let mut manager = investigations(&mut harness);
    harness.backend.changed.store(true, std::sync::atomic::Ordering::SeqCst);
    let before = harness.journal.scheduler().await.unwrap().unwrap();
    let opened = harness.backend.calls.opened.load(std::sync::atomic::Ordering::SeqCst);
    manager
        .reconcile(
            &harness.backend,
            &harness.journal,
            &mut CaptureStorage::local(&mut harness.outbox),
            &mut scheduler,
            tokio::time::Instant::now(),
            &CancellationToken::new(),
        )
        .await
        .unwrap();
    assert!(harness.journal.focused_intents().await.unwrap().is_empty());
    assert!(harness.outbox.investigation_parent_keys().await.unwrap().is_empty());
    let receipt = harness.journal.focused_receipt(&intent.episode_stage_key().unwrap()).await.unwrap().unwrap();
    assert_eq!(
        receipt.settlement,
        crate::collector::fleet::journal::FocusedSettlement::Cancelled {
            reason: DiagnosticAnalysisIssue::SourceChanged
        }
    );
    let after = harness.journal.scheduler().await.unwrap().unwrap();
    let resource = &harness.inventory.targets[0].admission_group;
    let before = serde_json::to_value(&before.resources[resource]).unwrap();
    let after = serde_json::to_value(&after.resources[resource]).unwrap();
    assert_eq!(after["attempts"], before["attempts"]);
    assert_eq!(after["rests"], before["rests"]);
    assert_eq!(after["max_reservation_ms"], before["max_reservation_ms"]);
    assert_eq!(harness.backend.calls.opened.load(std::sync::atomic::Ordering::SeqCst), opened);
    let current = harness
        .outbox
        .diagnostic_input(&intent.focus.parent().capture.observation_id, DIAGNOSTIC_CONTROLLER_VERSION)
        .await
        .unwrap();
    let episode =
        current.checkpoint.unwrap().episodes.into_iter().find(|episode| episode.id == intent.episode_id).unwrap();
    assert_eq!(episode.lifecycle, DiagnosticLifecycle::Active);
    assert_eq!(episode.analysis, DiagnosticAnalysisStatus::Deferred);
    assert_eq!(episode.issue, Some(DiagnosticAnalysisIssue::SourceChanged));
}

#[tokio::test]
async fn declared_missing_metadata_cancels_only_the_queued_stage_and_keeps_periodic_work_runnable() {
    for code in [culprit_model::ErrorCode::NotFound, culprit_model::ErrorCode::Unsupported] {
        let mut harness = Harness::new(1).await;
        let mut scheduler = scheduler(&harness).await;
        let intent = enqueue(&mut harness, &mut scheduler).await;
        let mut manager = investigations(&mut harness);
        let jobs = harness.journal.scheduler().await.unwrap().unwrap().jobs.keys().cloned().collect::<BTreeSet<_>>();
        harness.backend.route_error = Some(culprit_model::Error::new(code, String::new()));
        let opened = harness.backend.calls.opened.load(std::sync::atomic::Ordering::SeqCst);
        manager
            .reconcile(
                &harness.backend,
                &harness.journal,
                &mut CaptureStorage::local(&mut harness.outbox),
                &mut scheduler,
                tokio::time::Instant::now(),
                &CancellationToken::new(),
            )
            .await
            .unwrap();
        assert!(harness.journal.focused_intent(&intent.key().unwrap()).await.unwrap().is_none());
        assert!(harness.outbox.investigation_parent_keys().await.unwrap().is_empty());
        let receipt = harness.journal.focused_receipt(&intent.episode_stage_key().unwrap()).await.unwrap().unwrap();
        assert_eq!(
            receipt.settlement,
            crate::collector::fleet::journal::FocusedSettlement::Cancelled {
                reason: DiagnosticAnalysisIssue::SourceUnavailable { code: None, stopped: None },
            }
        );
        assert_eq!(
            harness.journal.scheduler().await.unwrap().unwrap().jobs.keys().cloned().collect::<BTreeSet<_>>(),
            jobs
        );
        assert!(matches!(
            scheduler.take_allowed(Duration::from_secs(86_400), |_| false).unwrap(),
            Some(Work::Scheduled(_))
        ));
        assert_eq!(harness.backend.calls.opened.load(std::sync::atomic::Ordering::SeqCst), opened);
        assert_eq!(harness.backend.calls.captured.load(std::sync::atomic::Ordering::SeqCst), 0);
        let input = harness
            .outbox
            .diagnostic_input(&intent.focus.parent().capture.observation_id, DIAGNOSTIC_CONTROLLER_VERSION)
            .await
            .unwrap();
        let episode =
            input.checkpoint.unwrap().episodes.into_iter().find(|episode| episode.id == intent.episode_id).unwrap();
        assert_eq!(episode.lifecycle, DiagnosticLifecycle::Active);
        assert_eq!(episode.first, intent.focus.parent().clone());
        assert_eq!(episode.analysis, DiagnosticAnalysisStatus::Deferred);
    }
}

#[tokio::test]
async fn a_queued_question_that_fails_keeps_its_place_and_rests() {
    for problem in [DeliveryProblem::Integrity, DeliveryProblem::Storage] {
        let mut harness = Harness::new(1).await;
        let mut scheduler = scheduler(&harness).await;
        let intent = enqueue(&mut harness, &mut scheduler).await;
        let mut manager = investigations(&mut harness);
        harness.backend.route_error = Some(problem.error());
        manager
            .reconcile(
                &harness.backend,
                &harness.journal,
                &mut CaptureStorage::local(&mut harness.outbox),
                &mut scheduler,
                tokio::time::Instant::now(),
                &CancellationToken::new(),
            )
            .await
            .unwrap();
        let told = harness.outbox.records().take_untold();
        assert!(told.len() == 1 && told[0].stage == Stage::AskedQuestions && !told[0].given_up, "{told:?}");
        assert_eq!(told[0].piece, intent.key().unwrap());
        assert_eq!(harness.journal.focused_intent(&intent.key().unwrap()).await.unwrap(), Some(intent.clone()));
        assert_eq!(harness.outbox.investigation_parent_keys().await.unwrap(), [intent.key().unwrap()]);
        assert_eq!(harness.backend.calls.captured.load(std::sync::atomic::Ordering::SeqCst), 0);
    }
}

#[tokio::test]
async fn a_queued_question_that_always_fails_leaves_the_queue_and_its_incident_says_why() {
    let mut harness = Harness::new(1).await;
    let mut scheduler = scheduler(&harness).await;
    let intent = enqueue(&mut harness, &mut scheduler).await;
    let mut manager = investigations(&mut harness);
    harness.backend.route_error = Some(DeliveryProblem::Integrity.error());
    let (key, started) = (intent.key().unwrap(), tokio::time::Instant::now());
    let mut left_at = None;
    for minute in 0..30 {
        if minute > 0 {
            pass(Duration::from_secs(60)).await;
        }
        manager
            .reconcile(
                &harness.backend,
                &harness.journal,
                &mut CaptureStorage::local(&mut harness.outbox),
                &mut scheduler,
                started,
                &CancellationToken::new(),
            )
            .await
            .unwrap();
        if harness.journal.focused_intent(&key).await.unwrap().is_none() {
            left_at.get_or_insert(minute);
        }
    }
    assert_eq!(left_at, Some(23), "after 1, 2, 4, 8 and 8 minutes");
    assert_eq!(harness.outbox.records().failing().given_up_in_all(Stage::AskedQuestions), 1);
    assert!(harness.outbox.investigation_parent_keys().await.unwrap().is_empty());
    let receipt = harness.journal.focused_receipt(&intent.episode_stage_key().unwrap()).await.unwrap().unwrap();
    let crate::collector::fleet::journal::FocusedSettlement::Cancelled { reason } = receipt.settlement else {
        panic!("{receipt:?}")
    };
    assert!(matches!(reason, DiagnosticAnalysisIssue::GivenUp { tries: 6, .. }), "{reason:?}");
    let observation = &intent.focus.parent().capture.observation_id;
    let input = harness.outbox.diagnostic_input(observation, DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap();
    let episodes = input.checkpoint.unwrap().episodes;
    let episode = episodes.into_iter().find(|episode| episode.id == intent.episode_id).unwrap();
    assert_eq!((episode.analysis, episode.issue.clone()), (DiagnosticAnalysisStatus::Deferred, Some(reason)));
}

#[tokio::test]
async fn metadata_removed_after_admission_withholds_execution_without_opening_a_native_source() {
    let mut harness = Harness::new(1).await;
    let mut scheduler = scheduler(&harness).await;
    let intent = enqueue(&mut harness, &mut scheduler).await;
    let manager = investigations(&mut harness);
    let Work::Focused(job) = scheduler.take(Duration::from_secs(60)).unwrap().unwrap() else { panic!() };
    let update = scheduler.admission_checkpoint(Duration::from_secs(60), chrono::Utc::now()).unwrap();
    scheduler.persisted(harness.journal.update_scheduler(update).await.unwrap()).unwrap();
    harness.backend.route_error = Some(culprit_model::Error::new(culprit_model::ErrorCode::NotFound, String::new()));
    let admitted = AdmittedBackend::new(&harness.backend, tokio::time::Instant::now());
    let result = manager
        .execute(
            &harness.backend,
            &admitted,
            &harness.journal,
            &mut CaptureStorage::local(&mut harness.outbox),
            &job,
            &CancellationToken::new(),
        )
        .await
        .unwrap();
    assert!(matches!(result.outcome, Outcome::FocusedRetry { source_work: SourceWorkState::NotStarted, .. }));
    assert_eq!(harness.backend.calls.opened.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert_eq!(harness.backend.calls.captured.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert_eq!(harness.journal.focused_intent(&job.key).await.unwrap(), Some(intent));
}

#[tokio::test]
async fn an_interrupted_unconfirmed_admission_cannot_be_cancelled_by_a_later_route_change() {
    let mut harness = Harness::new(1).await;
    let mut scheduler = scheduler(&harness).await;
    let intent = enqueue(&mut harness, &mut scheduler).await;
    assert!(matches!(scheduler.take(Duration::from_secs(60)).unwrap(), Some(Work::Focused(_))));
    let update = scheduler.admission_checkpoint(Duration::from_secs(60), chrono::Utc::now()).unwrap();
    scheduler.persisted(harness.journal.update_scheduler(update).await.unwrap()).unwrap();
    let mut resumed = Scheduler::new(&harness.inventory, "one").unwrap();
    resumed.restore(harness.journal.scheduler().await.unwrap().unwrap(), Duration::ZERO, chrono::Utc::now()).unwrap();
    let rebase = resumed.resumed_admission_checkpoint(Duration::ZERO, chrono::Utc::now()).unwrap().unwrap();
    resumed.persisted(harness.journal.update_scheduler(rebase).await.unwrap()).unwrap();
    let mut manager = investigations(&mut harness);
    harness.backend.changed.store(true, std::sync::atomic::Ordering::SeqCst);
    manager
        .reconcile(
            &harness.backend,
            &harness.journal,
            &mut CaptureStorage::local(&mut harness.outbox),
            &mut resumed,
            tokio::time::Instant::now(),
            &CancellationToken::new(),
        )
        .await
        .unwrap();
    let state = resumed.focused_state(&intent.key().unwrap()).unwrap();
    assert_eq!(state.source_work, SourceWorkState::Unconfirmed);
    assert_eq!(harness.journal.focused_intent(&intent.key().unwrap()).await.unwrap(), Some(intent.clone()));
    assert_eq!(harness.outbox.investigation_parent_keys().await.unwrap(), [intent.key().unwrap()]);
}

#[tokio::test]
async fn an_interrupted_receipt_inventory_walk_never_turns_an_unvisited_head_into_absence() {
    let mut harness = Harness::new(1).await;
    let mut scheduler = scheduler(&harness).await;
    let intent = enqueue(&mut harness, &mut scheduler).await;
    let mut manager = investigations(&mut harness);
    harness.backend.changed.store(true, std::sync::atomic::Ordering::SeqCst);
    manager
        .reconcile(
            &harness.backend,
            &harness.journal,
            &mut CaptureStorage::local(&mut harness.outbox),
            &mut scheduler,
            tokio::time::Instant::now(),
            &CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(harness.journal.focused_receipt_episode_ids().await.unwrap(), [intent.episode_id.clone()].into());
    the_page_stays_quiet(&mut harness, &mut manager).await;
    set_analysis(
        &mut harness.outbox,
        intent.focus.parent(),
        &intent.episode_id,
        DiagnosticAnalysisStatus::Unresolved,
        Some(DiagnosticAnalysisIssue::Unsupported),
    )
    .await
    .unwrap();
    assert!(
        harness.outbox.diagnostic_checkpoints(DIAGNOSTIC_CONTROLLER_VERSION, None, 1).await.unwrap().checkpoints[0]
            .episodes
            .is_empty()
    );
    let stopped = CancellationToken::new();
    stopped.cancel();
    manager.prune_receipts(&harness.journal, &mut harness.outbox, Duration::from_secs(3_600), &stopped).await.unwrap();
    assert_eq!(
        harness.journal.focused_receipt_episode_ids().await.unwrap(),
        [intent.episode_id].into(),
        "an incomplete traversal retains every deduplication receipt"
    );
    manager
        .prune_receipts(&harness.journal, &mut harness.outbox, Duration::from_secs(3_600), &CancellationToken::new())
        .await
        .unwrap();
    assert!(harness.journal.focused_receipt_episode_ids().await.unwrap().is_empty());
}

#[test]
fn numerically_equal_cost_accounting_cannot_replace_the_original_immutable_intent_lineage() {
    let mut intent = crate::capture_fixtures::investigations::investigation_fixture().intent;
    intent.qualification.measured_mut().unwrap().read_metrics.templates[0].client_elapsed_ms = 0.0;
    let mut changed = intent.clone();
    changed.qualification.measured_mut().unwrap().read_metrics.templates[0].client_elapsed_ms = -0.0;
    assert_eq!(intent, changed, "numeric equality is weaker than canonical artifact identity");
    assert_ne!(intent.key().unwrap(), changed.key().unwrap());
    let result = ActivityWaitFocusResult {
        focus: intent.focus.page_wait().unwrap().clone(),
        observed_from: "2020-01-01T12:00:01Z".into(),
        observed_until: "2020-01-01T12:00:02Z".into(),
        source: FocusSourceState::Matched,
        request: PageWaitRequestState::Missing,
        wait: PageWaitRelation::Unqualified,
        waiters: None,
    };
    let source = CollectionDescription {
        partition: culprit_protocol::SourcePartition::Target,
        target: intent.focus.target().clone(),
        source: "focused-page-state".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::engine_snapshot(
            StateSnapshotDescription {
                dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PageWaitTargets)),
                observed_from: result.observed_from.clone(),
                observed_until: result.observed_until.clone(),
                records: 0,
                sources: vec![StateSourceCoverage::not_applicable("page wait targets".into())],
            },
            culprit_core::facts::EngineFact::Mssql(
                crate::capture_fixtures::mssql_test_ext::MssqlFact::FocusedPageWaitScope { result: Box::new(result) },
            ),
        ),
    };
    let lineage = DiagnosticInvestigationLineage::from_intent(&intent).unwrap();
    assert!(result_matches_intent(&source, Some(&lineage), &intent).unwrap());
    let lineage = DiagnosticInvestigationLineage::from_intent(&changed).unwrap();
    assert!(
        lineage.checked_intent().is_ok_and(|intent| intent.focus == changed.focus),
        "the other lineage is independently valid"
    );
    assert!(!result_matches_intent(&source, Some(&lineage), &intent).unwrap());
}

#[tokio::test]
async fn remote_retirement_waits_for_exact_result_and_analysis_archive_then_accepts_evidence_only_hydration() {
    let archive = tempfile::tempdir().unwrap();
    let contract =
        Contract::new("pipeline".into(), "shard".into(), "file:warehouse".into(), digest(b"queue-recovery-schema"))
            .unwrap();
    let recovery = ObjectRecoveryStore::create(
        NativeRecovery::fixture(),
        FileObjects::at(&archive.path().join("recovery")),
        contract.clone(),
    )
    .await
    .unwrap();
    let owner = recovery.acquire().await.unwrap();
    let mut harness = Harness::with_recovery_store(1, Some(&owner)).await;
    let mut scheduler = scheduler(&harness).await;
    let intent = enqueue(&mut harness, &mut scheduler).await;
    let mut manager = investigations(&mut harness);
    let Work::Focused(job) = scheduler.take(Duration::from_secs(60)).unwrap().unwrap() else { panic!() };
    let update = scheduler.admission_checkpoint(Duration::from_secs(60), chrono::Utc::now()).unwrap();
    scheduler.persisted(harness.journal.update_scheduler(update).await.unwrap()).unwrap();
    let admitted = AdmittedBackend::new(&harness.backend, tokio::time::Instant::now());
    let result = manager
        .execute(
            &harness.backend,
            &admitted,
            &harness.journal,
            &mut CaptureStorage { outbox: &mut harness.outbox, recovery: Some(&recovery) },
            &job,
            &CancellationToken::new(),
        )
        .await
        .unwrap();
    let Outcome::FocusedComplete { result: capture } = &result.outcome else { panic!("sealed focused result") };
    let capture = capture.clone();
    scheduler.finish(Duration::from_secs(60), result.outcome).unwrap();
    let update = scheduler.completion_checkpoint(Duration::from_secs(60), chrono::Utc::now()).unwrap();
    scheduler.persisted(harness.journal.update_scheduler(update).await.unwrap()).unwrap();
    let policies = DiagnosticPolicies::from_inventory(&harness.inventory, "one").unwrap();
    drain_pending(&mut harness.outbox, &policies, &CancellationToken::new(), Some(&recovery)).await.unwrap();
    assert_eq!(
        harness.outbox.diagnostic_input_state(&capture, DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap(),
        DiagnosticInputState::Consumed
    );
    let started = tokio::time::Instant::now();
    manager
        .reconcile(
            &harness.backend,
            &harness.journal,
            &mut CaptureStorage { outbox: &mut harness.outbox, recovery: Some(&recovery) },
            &mut scheduler,
            started,
            &CancellationToken::new(),
        )
        .await
        .unwrap();
    assert!(
        harness.journal.focused_intent(&job.key).await.unwrap().is_some(),
        "local analysis is not an archive acknowledgement"
    );
    assert_eq!(harness.outbox.investigation_parent_keys().await.unwrap().as_slice(), std::slice::from_ref(&job.key));

    let mut entries = harness.outbox.status(100, None).await.unwrap().entries;
    entries.sort_by_key(|entry| entry.capture.revision.as_ref().unwrap().sequence.parse::<u64>().unwrap());
    let mut analysis = None;
    let mut archived_result = None;
    for entry in entries {
        if matches!(&entry.request.selection, CollectionSelection::Diagnostics { parent, .. } if parent == &capture) {
            assert!(analysis.replace(entry).is_none());
            continue;
        }
        let prepared =
            harness.outbox.delivery().prepare(&entry.capture.observation_id, contract.clone(), vec![]).await.unwrap();
        let head = recovery.checkpoint_head().await.unwrap();
        let committed = stage_and_commit(&recovery, &owner, head.as_deref(), &prepared).await.unwrap();
        harness.outbox.delivery().mark_archived(&committed).await.unwrap();
        if entry.capture == capture.capture {
            assert!(archived_result.replace(committed).is_none());
        }
    }
    assert!(recovery.diagnostic_input_pending(&capture, DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap());
    assert_eq!(
        harness.outbox.diagnostic_input_state(&capture, DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap(),
        DiagnosticInputState::Consumed,
        "native archival does not undo durable consumption",
    );
    let archived_result = archived_result.expect("the focused result reached the archive");
    let result =
        harness.outbox.diagnostic_input(&capture.capture.observation_id, DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap();
    assert_eq!(result.parent, capture);
    manager
        .reconcile(
            &harness.backend,
            &harness.journal,
            &mut CaptureStorage { outbox: &mut harness.outbox, recovery: Some(&recovery) },
            &mut scheduler,
            started,
            &CancellationToken::new(),
        )
        .await
        .unwrap();
    assert!(
        harness.journal.focused_intent(&job.key).await.unwrap().is_some(),
        "archiving a native result without its analysis still owes work"
    );
    assert_eq!(harness.outbox.investigation_parent_keys().await.unwrap().as_slice(), std::slice::from_ref(&job.key));

    let analysis = analysis.unwrap();
    let prepared =
        harness.outbox.delivery().prepare(&analysis.capture.observation_id, contract.clone(), vec![]).await.unwrap();
    let head = recovery.checkpoint_head().await.unwrap();
    let committed = stage_and_commit(&recovery, &owner, head.as_deref(), &prepared).await.unwrap();
    harness.outbox.delivery().mark_archived(&committed).await.unwrap();
    assert!(!recovery.diagnostic_input_pending(&capture, DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap());
    manager
        .reconcile(
            &harness.backend,
            &harness.journal,
            &mut CaptureStorage { outbox: &mut harness.outbox, recovery: Some(&recovery) },
            &mut scheduler,
            started,
            &CancellationToken::new(),
        )
        .await
        .unwrap();
    assert!(harness.journal.focused_intent(&job.key).await.unwrap().is_none());
    assert!(harness.outbox.investigation_parent_keys().await.unwrap().is_empty());
    assert!(harness.outbox.delivery().evict(&archived_result).await.unwrap());
    assert_eq!(
        harness
            .outbox
            .diagnostic_input(&capture.capture.observation_id, DIAGNOSTIC_CONTROLLER_VERSION)
            .await
            .unwrap_err()
            .detail,
        Some(culprit_model::ErrorDetail::Outbox(OutboxProblem::MissingCapture)),
        "after both acknowledgements the exact result can leave local storage",
    );

    let heads = recovery.diagnostic_heads(None, 10).await.unwrap();
    assert_eq!(heads.heads.len(), 1);
    let cold_root = tempfile::tempdir().unwrap();
    let mut cold = crate::collector::outbox::Outbox::create_remote(
        crate::collector::capture::test_capture_admission(),
        &cold_root.path().join("outbox"),
        OutboxLimits::default(),
        recovery.id(),
    )
    .unwrap();
    cold.recover().await.unwrap();
    cold.restore_diagnostics(load_diagnostic_checkpoint(&recovery, &heads.heads[0]).await.unwrap()).await.unwrap();
    let native = recovery.capture_manifest(&capture.capture).await.unwrap();
    cold.cache_diagnostic_evidence("saved-source", load_diagnostic_input(&recovery, &native.range_id).await.unwrap())
        .await
        .unwrap();
    assert_eq!(
        cold.diagnostic_input_state(&capture, DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap(),
        DiagnosticInputState::EvidenceOnly
    );
    let used = manager
        .use_of(
            &mut CaptureStorage { outbox: &mut cold, recovery: Some(&recovery) },
            &intent,
            &job,
            &capture,
            &RoundTime::default().begin(Duration::MAX),
        )
        .await
        .unwrap();
    assert!(matches!(used, Use::Over));
    assert_eq!(
        cold.diagnostic_input_state(&capture, DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap(),
        DiagnosticInputState::EvidenceOnly,
        "remote authentication does not rewrite local queue knowledge"
    );
    assert!(cold.next_diagnostic_input(DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap().is_none());
}

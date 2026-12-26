use super::*;
use crate::capture_fixtures::current_request_work::mssql::MssqlWorkCase;
use crate::capture_fixtures::current_request_work::mssql::mssql_current_work_evidence;
use crate::collector::delivery::{diagnostic_recovery::*, recovery::*};
use culprit_core::evidence::CommittedRange;
use culprit_core::telemetry::{ActivitySessionContext, SessionNativeContext};
use culprit_evidence::delivery::mutations::Fence;
use culprit_model::{identity::SessionLifecycle, plan::digest};
use culprit_mssql::{
    activity::session_context::{MssqlSessionContext, MssqlSessionTimeTokens},
    request_work::mssql_request_statement_identity,
};
use culprit_protocol::{
    ActivityBlockingStatus, ActivityWaitClass, ActivityWaitOwner, DiagnosticAnalysisStatus, DiagnosticLifecycle,
    OutboxLimits, SourcePartition, TelemetryStream, TransactionWaitOwner,
    collector_fleet::{ActivityPolicy, DiagnosticAnalysisIssue},
};
use std::ops::RangeInclusive;

pub(super) fn observation() -> ActivityObservation {
    let mut observation: ActivityObservation = serde_json::from_value(serde_json::json!({"key":{"session":{"id":"61","generation":"2020-01-01T05:58:00.0000000"},"request":{"id":"0","generation":"2020-01-01T05:58:01.0000000"}},"blocking_status":"known","idle":false,"scope":"request-database","state":"running","open_transactions":0,"elapsed_ms":"420000","session_counters":{},"request_counters":{},"statement":{"state":"unavailable","reason":"not-collected"}})).unwrap();
    observation.statement_identity =
        Some(mssql_request_statement_identity(&"AB".repeat(64), 0, -1, 5).expect("valid synthetic native statement"));
    assert!(CurrentRequestWorkProfile::MssqlRequest.matches_identity(
        &observation.key,
        observation.scope,
        observation.statement_identity.as_ref().unwrap()
    ));
    observation
}
/// Every poll of SQL Server says this about the session of a running request.
fn session_of(row: &ActivityObservation) -> ActivitySessionContext {
    let native = MssqlSessionContext {
        native_state: "running".into(),
        login_established: true,
        tds_protocol_version: None,
        elapsed_ms: None,
        session_database_id: None,
        session_database_name: None,
        request_database_id: None,
        times: MssqlSessionTimeTokens {
            login_without_offset: row.key.session.generation.clone(),
            last_request_start_without_offset: None,
            last_request_end_without_offset: None,
        },
        has_current_request: true,
        request_connection_id: None,
        idle_connection: None,
        request: None,
        transaction: None,
    };
    ActivitySessionContext {
        lifecycle: SessionLifecycle::Running,
        login_age_ms: None,
        last_request_end_age_ms: None,
        client_library: None,
        client_process_id: None,
        native: Some(Box::new(SessionNativeContext::Mssql(native))),
    }
}
pub(super) fn pending_update(input: &DiagnosticInput, step: &str) -> DiagnosticUpdate {
    let rows = input
        .rows
        .iter()
        .filter_map(|row| match &row.row.record {
            TelemetryRecord::Activity(observation) => {
                Some(DiagnosticActivityRow { reference: &row.reference, observation })
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    // Nobody analyzes a poll before it was taken.
    let polled_at = input.source.observation.activity().map_or("", |poll| &poll.observed_until);
    let analyzed_at = polled_at.max("2020-01-01T06:03:00Z");
    let update = observe_diagnostic_activity(
        &input.source,
        &input.parent,
        &rows,
        input.checkpoint.as_ref(),
        &ActivityPolicy::default(),
        analyzed_at,
    )
    .unwrap();
    DiagnosticUpdate {
        historical_episodes: vec![],
        step_id: digest(step.as_bytes()),
        analyzed_at: culprit_model::UtcInstant::parse(analyzed_at).unwrap(),
        revisions: update.revisions,
        checkpoint: update.checkpoint,
    }
}
/// A long request opens an incident only in the second poll that sees it. This is the first one.
pub(super) async fn earlier_poll(outbox: &mut Outbox, seen: ActivityObservation, partition: SourcePartition) {
    super::eviction::activity_in_partition(outbox, "2020-01-01T05:59:58Z", Some(seen), partition).await;
    let input = outbox.next_diagnostic_input(DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap().unwrap();
    let update = pending_update(&input, "earlier");
    assert!(update.revisions.is_empty(), "one poll can't know whether the request works in rounds");
    outbox.commit_diagnostics(input, update).await.unwrap();
}
async fn archive_input_and_update(
    outbox: &mut Outbox,
    store: &dyn RecoveryStore<culprit_core::evidence::NativeRange>,
    fence: &Fence,
    contract: &culprit_evidence::delivery::contract::Contract,
) -> CommittedRange {
    let input = outbox.next_diagnostic_input(DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap().unwrap();
    let prepared =
        outbox.delivery().prepare(&input.parent.capture.observation_id, contract.clone(), vec![]).await.unwrap();
    let head = store.checkpoint_head().await.unwrap();
    stage_and_commit(store, fence, head.as_deref(), &prepared).await.unwrap();
    let derived = outbox
        .commit_diagnostics(input.clone(), pending_update(&input, &input.parent.capture.observation_id))
        .await
        .unwrap();
    let prepared = outbox.delivery().prepare(&derived.observation_id, contract.clone(), vec![]).await.unwrap();
    let head = store.checkpoint_head().await.unwrap();
    stage_and_commit(store, fence, head.as_deref(), &prepared).await.unwrap()
}
async fn checkpoint(store: &dyn RecoveryStore<culprit_core::evidence::NativeRange>) -> RecoveredDiagnosticCheckpoint {
    let heads = store.diagnostic_heads(None, 128).await.unwrap();
    assert_eq!(heads.heads.len(), 1);
    load_diagnostic_checkpoint(store, &heads.heads[0]).await.unwrap()
}
/// One incident as two archived diagnoses saw it, and what a new disk restored of each.
struct Restored {
    focus: DiagnosticFocusPlan,
    /// What the complete poll said that ended it.
    end: DiagnosticEpisode,
    open: Vec<DiagnosticEpisode>,
}
/// The incident ends with the last of these polls, which no longer see its request.
async fn restored_after_empty_polls(observation: ActivityObservation, minutes: RangeInclusive<u32>) -> Restored {
    let root = tempfile::tempdir().unwrap();
    let (store, owner, contract, mut original) = super::eviction::remote_box(root.path()).await;
    let partition = mssql_current_work_evidence(MssqlWorkCase::Observed).0.partition;
    assert!(matches!(&partition, SourcePartition::InstanceLocal { member: Some(_), epoch: Some(_) }));
    if observation.wait.is_none() {
        earlier_poll(&mut original, observation.clone(), partition.clone()).await;
    }
    super::eviction::activity_in_partition(&mut original, "2020-01-01T06:00:00Z", Some(observation), partition.clone())
        .await;
    archive_input_and_update(&mut original, &store, &owner, &contract).await;
    let first = checkpoint(&store).await;
    let [prior] = first.checkpoint().episodes.as_slice() else { panic!("the poll starts one incident") };
    let prior = prior.clone();
    assert_eq!(prior.analysis, DiagnosticAnalysisStatus::Pending);
    assert!(prior.has_owed_question());
    let (source, row) = original.diagnostic_evidence(&prior.first).await.unwrap();
    assert_eq!(source.partition, partition);
    assert_eq!(source.observation.activity().unwrap().epoch.as_deref(), partition.native_epoch());
    let TelemetryRecord::Activity(actor) = &row.record else { panic!("the authentic original activity") };
    let focus = prior.plan_focus(&source, actor, &prior.first).unwrap();
    let destination = root.path().join("replacement");
    let mut outbox = Outbox::create_remote(
        crate::collector::capture::test_capture_admission(),
        &destination,
        OutboxLimits::default(),
        store.id(),
    )
    .unwrap();
    outbox.recover().await.unwrap();
    outbox.restore_diagnostics(first).await.unwrap();
    drop(outbox);
    let mut outbox = Outbox::open(crate::collector::capture::test_capture_admission(), &destination).unwrap();
    outbox.recover().await.unwrap();
    let restored = outbox.diagnostic_checkpoints(DIAGNOSTIC_CONTROLLER_VERSION, None, 10).await.unwrap();
    assert_eq!(restored.checkpoints[0].episodes, std::slice::from_ref(&prior));

    let mut end = None;
    for minute in minutes.clone() {
        let at = format!("2020-01-01T06:{minute:02}:00Z");
        super::eviction::activity_in_partition(&mut original, &at, None, partition.clone()).await;
        let input = original.next_diagnostic_input(DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap().unwrap();
        let update = pending_update(&input, &at);
        if minute == *minutes.end() {
            let [revision] = update.revisions.as_slice() else { panic!("the poll ends the incident") };
            end = Some(revision.episode.clone());
        } else {
            assert!(update.revisions.is_empty(), "after {minute} minutes it can still go on");
            original.commit_diagnostics(input, update).await.unwrap();
        }
    }
    let end = end.unwrap();
    archive_input_and_update(&mut original, &store, &owner, &contract).await;
    outbox.restore_diagnostics(checkpoint(&store).await).await.unwrap();
    let mut restored =
        outbox.diagnostic_checkpoints(DIAGNOSTIC_CONTROLLER_VERSION, None, 10).await.unwrap().checkpoints;
    let known = original.diagnostic_checkpoints(DIAGNOSTIC_CONTROLLER_VERSION, None, 10).await.unwrap().checkpoints;
    assert_eq!(restored, known);
    assert_eq!(end.id, prior.id);
    assert_eq!(end.lifecycle, DiagnosticLifecycle::Resolved);
    assert_eq!(end.first, prior.first);
    assert_eq!(end.latest, prior.latest);
    assert_eq!(end.last_seen_at, prior.last_seen_at);
    Restored { focus, end, open: restored.remove(0).episodes }
}
#[tokio::test]
async fn volume_loss_restores_native_episode_history_and_a_quiet_time_preserves_owed_analysis() {
    // SQL Server can still say what the request ran when it has ended.
    let mut waits_for_the_log = observation();
    waits_for_the_log.session_context = Some(Box::new(session_of(&waits_for_the_log)));
    waits_for_the_log.elapsed_ms = Some(culprit_model::Counter::new(2_000));
    waits_for_the_log.wait = Some(ActivityWait {
        class: Some(ActivityWaitClass::LogRateGovernance),
        identified_resources: vec![],
        native_type: Some("LOG_RATE_GOVERNOR".into()),
        elapsed_ms: Some(culprit_model::Counter::new(1_000)),
        resources: None,
        owners: vec![],
    });
    // Others can still wait for it, so it's over only when nobody has waited for 15 minutes.
    let restored = restored_after_empty_polls(waits_for_the_log, 1..=15).await;
    let [episode] = restored.open.as_slice() else { panic!("the question is still owed") };
    assert_eq!(*episode, restored.end);
    assert_eq!(episode.analysis, DiagnosticAnalysisStatus::Pending);
    assert!(episode.has_owed_question());
}
#[tokio::test]
async fn volume_loss_restores_no_question_about_a_request_that_a_complete_poll_saw_end() {
    let restored = restored_after_empty_polls(observation(), 1..=1).await;
    assert!(matches!(
        restored.focus,
        DiagnosticFocusPlan::Ready(focus) if matches!(focus.as_ref(), DiagnosticFocus::CurrentRequestWork { .. })
    ));
    assert_eq!(restored.end.issue, Some(DiagnosticAnalysisIssue::NativeContextGone));
    assert!(!restored.end.has_owed_question() && restored.open.is_empty());
}
#[tokio::test]
async fn interrupted_checkpoint_installation_keeps_the_previous_working_set_and_atomic_retry() {
    let root = tempfile::tempdir().unwrap();
    let (store, owner, contract, mut original) = super::eviction::remote_box(root.path()).await;
    earlier_poll(&mut original, observation(), SourcePartition::Target).await;
    super::eviction::activity(&mut original, "2020-01-01T06:00:00Z", Some(observation())).await;
    archive_input_and_update(&mut original, &store, &owner, &contract).await;
    let mut outbox = Outbox::create_remote(
        crate::collector::capture::test_capture_admission(),
        &root.path().join("replacement"),
        OutboxLimits::default(),
        store.id(),
    )
    .unwrap();
    outbox.recover().await.unwrap();
    outbox.restore_diagnostics(checkpoint(&store).await).await.unwrap();
    let before = outbox.diagnostic_checkpoints(DIAGNOSTIC_CONTROLLER_VERSION, None, 10).await.unwrap().checkpoints;
    super::eviction::activity(&mut original, "2020-01-01T06:01:00Z", None).await;
    archive_input_and_update(&mut original, &store, &owner, &contract).await;
    journal_fault(
        &outbox,
        "CREATE TRIGGER fail_head BEFORE UPDATE ON diagnostic_heads BEGIN SELECT RAISE(ABORT,'test-stop'); END",
    )
    .await;
    assert!(outbox.restore_diagnostics(checkpoint(&store).await).await.is_err());
    assert_eq!(
        outbox.diagnostic_checkpoints(DIAGNOSTIC_CONTROLLER_VERSION, None, 10).await.unwrap().checkpoints,
        before
    );
    journal_fault(&outbox, "DROP TRIGGER fail_head").await;
    outbox.restore_diagnostics(checkpoint(&store).await).await.unwrap();
    assert_ne!(
        outbox.diagnostic_checkpoints(DIAGNOSTIC_CONTROLLER_VERSION, None, 10).await.unwrap().checkpoints,
        before
    );
}
#[tokio::test]
async fn exact_checkpoint_identity_complete_object_eof_and_restored_input_checksum_are_required() {
    let root = tempfile::tempdir().unwrap();
    let (store, owner, contract, mut original) = super::eviction::remote_box(root.path()).await;
    earlier_poll(&mut original, observation(), SourcePartition::Target).await;
    let native = super::eviction::activity(&mut original, "2020-01-01T06:00:00Z", Some(observation())).await;
    let committed = archive_input_and_update(&mut original, &store, &owner, &contract).await;
    let head = store.diagnostic_heads(None, 1).await.unwrap().heads.remove(0);
    let mut wrong = head.clone();
    wrong.manifest_digest = digest(b"wrong");
    assert!(load_diagnostic_checkpoint(&store, &wrong).await.is_err());
    let batch = committed
        .manifest()
        .batches
        .iter()
        .find(|batch| batch.stream == TelemetryStream::DiagnosticCheckpoints)
        .unwrap();
    let path = root.path().join("recovery").join(&batch.object);
    let body = std::fs::read(&path).unwrap();
    let mut changed = body.clone();
    let last = changed.len() - 1;
    changed[last] = b' ';
    std::fs::write(&path, &changed).unwrap();
    assert!(load_diagnostic_checkpoint(&store, &head).await.is_err());
    std::fs::write(&path, body).unwrap();
    let original = original.delivery().prepare(&native.capture.observation_id, contract, vec![]).await.unwrap();
    let recovered = load_diagnostic_input(&store, &original.manifest().range_id).await.unwrap();
    let mut outbox = Outbox::create_remote(
        crate::collector::capture::test_capture_admission(),
        &root.path().join("replacement"),
        OutboxLimits::default(),
        store.id(),
    )
    .unwrap();
    outbox.recover().await.unwrap();
    let reference = checkpoint(&store).await.checkpoint().episodes[0].first.clone();
    outbox.cache_diagnostic_evidence("renamed", recovered).await.unwrap();
    journal_fault(&outbox, "UPDATE diagnostic_inputs SET restored_json='[]'").await;
    assert!(
        outbox.diagnostic_evidence(&reference).await.is_err(),
        "valid JSON corruption is not an empty successful baseline"
    );
}
#[tokio::test]
async fn volume_loss_preserves_uncertain_signal_without_freshening_last_positive_evidence() {
    let root = tempfile::tempdir().unwrap();
    let (store, owner, contract, mut outbox) = super::eviction::remote_box(root.path()).await;
    let mut row = observation();
    row.elapsed_ms = Some(culprit_model::Counter::new(45_000));
    row.wait = Some(ActivityWait {
        class: None,
        identified_resources: vec![],
        native_type: Some("native-lock".into()),
        elapsed_ms: Some(culprit_model::Counter::new(40_000)),
        resources: None,
        owners: vec![ActivityWaitOwner::Transaction {
            native_id: "transaction-2".into(),
            owner: TransactionWaitOwner::Active,
        }],
    });
    super::eviction::activity(&mut outbox, "2020-01-01T06:00:00Z", Some(row.clone())).await;
    archive_input_and_update(&mut outbox, &store, &owner, &contract).await;
    let previous = checkpoint(&store).await.checkpoint().episodes.clone();
    assert_eq!(previous.len(), 1);
    row.blocking_status = ActivityBlockingStatus::Unknown;
    super::eviction::activity(&mut outbox, "2020-01-01T06:00:01Z", Some(row)).await;
    archive_input_and_update(&mut outbox, &store, &owner, &contract).await;
    let recovered = checkpoint(&store).await;
    let next = &recovered.checkpoint().episodes[0];
    assert_eq!(next.lifecycle, DiagnosticLifecycle::Uncertain);
    assert_eq!(next.id, previous[0].id);
    assert_eq!(next.last_seen_at, previous[0].last_seen_at);
    assert_eq!(next.latest, previous[0].latest);
    let mut restored = Outbox::create_remote(
        crate::collector::capture::test_capture_admission(),
        &root.path().join("replacement"),
        OutboxLimits::default(),
        store.id(),
    )
    .unwrap();
    restored.recover().await.unwrap();
    restored.restore_diagnostics(recovered).await.unwrap();
    assert_eq!(
        restored.diagnostic_checkpoints(DIAGNOSTIC_CONTROLLER_VERSION, None, 10).await.unwrap().checkpoints[0].episodes
            [0]
        .lifecycle,
        DiagnosticLifecycle::Uncertain
    );
}

#[tokio::test]
async fn evicted_activity_keeps_local_route_authority_until_its_diagnostic_input_retires() {
    use crate::collector::outbox::CaptureRoute;
    use culprit_evidence::delivery::recovery::reopen;
    let root = tempfile::tempdir().unwrap();
    let (store, owner, contract, mut outbox) = super::eviction::remote_box(root.path()).await;
    let route = CaptureRoute { id: "saved-1", generation: "11111111111111111111111111111111-0000000000000001" };
    earlier_poll(&mut outbox, observation(), SourcePartition::Target).await;
    let native = super::eviction::capture_activity(
        &mut outbox,
        "2020-01-01T06:00:00Z",
        Some(observation()),
        SourcePartition::Target,
        Some(route),
    )
    .await;
    let input = outbox.next_diagnostic_input(DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap().unwrap();
    let reference = input.rows[0].reference.clone();
    let checkpoint = archive_input_and_update(&mut outbox, &store, &owner, &contract).await;
    let range = store.capture_manifest(&native.capture).await.unwrap();
    let original = reopen(&store, &range.range_id).await.unwrap();
    let delivery = outbox.delivery();
    delivery.mark_archived(&original).await.unwrap();
    delivery.mark_archived(&checkpoint).await.unwrap();
    assert!(!delivery.evict(&original).await.unwrap(), "the incident is still open");
    outbox.needs_room().await;
    assert!(delivery.evict(&original).await.unwrap());
    assert_eq!(delivery.eviction_candidate(&native.capture.observation_id).await.unwrap(), None);
    drop(delivery);
    drop(outbox);

    let admission = crate::collector::capture::test_capture_admission();
    let mut resumed = Outbox::open(admission.clone(), &root.path().join("outbox")).unwrap();
    resumed.recover().await.unwrap();
    let recovered = load_diagnostic_input(&store, &range.range_id).await.unwrap();
    resumed.cache_diagnostic_evidence("fixture", recovered).await.unwrap();
    let (source, row) = resumed.diagnostic_evidence_for_saved(&reference, route.id).await.unwrap();
    assert_eq!(source, input.source);
    assert_eq!(row, input.rows[0].row);
    assert!(resumed.diagnostic_evidence_for_saved(&reference, "replacement").await.is_err());
    let mut other = reference.clone();
    other.manifest_sha256 = digest(b"other manifest").into();
    assert!(resumed.diagnostic_evidence_for_saved(&other, route.id).await.is_err());
    let id = native.capture.observation_id.clone();
    let inherited = resumed.files.run(|| move |files| files.inherited_binding([id])).await.unwrap().unwrap();
    assert_eq!(inherited, route.into());

    // A cold restore has the row but never observed a local connection seal.
    let mut cold =
        Outbox::create_remote(admission, &root.path().join("cold"), OutboxLimits::default(), store.id()).unwrap();
    cold.recover().await.unwrap();
    let recovered = load_diagnostic_input(&store, &range.range_id).await.unwrap();
    cold.cache_diagnostic_evidence("fixture", recovered).await.unwrap();
    assert!(cold.diagnostic_evidence(&reference).await.is_ok());
    assert!(cold.diagnostic_evidence_for_saved(&reference, route.id).await.is_err());

    journal_fault(&resumed, "UPDATE diagnostic_inputs SET local_manifest=zeroblob(length(local_manifest))").await;
    assert!(resumed.diagnostic_evidence_for_saved(&reference, route.id).await.is_err());
}

/// The collector's own disk knows which connection recorded an original. The archive has the original and not that, so
/// after a lost disk nobody may ask a server about it.
#[tokio::test]
async fn a_read_about_an_original_needs_the_proof_that_only_the_own_disk_has() {
    use crate::collector::outbox::CaptureRoute;
    let root = tempfile::tempdir().unwrap();
    let (store, owner, contract, mut kept) = super::eviction::remote_box(root.path()).await;
    let route = CaptureRoute { id: "saved-1", generation: "11111111111111111111111111111111-0000000000000001" };
    let partition = mssql_current_work_evidence(MssqlWorkCase::Observed).0.partition;
    earlier_poll(&mut kept, observation(), partition.clone()).await;
    let seen = Some(observation());
    let native =
        super::eviction::capture_activity(&mut kept, "2020-01-01T06:00:00Z", seen, partition, Some(route)).await;
    archive_input_and_update(&mut kept, &store, &owner, &contract).await;
    let archived = checkpoint(&store).await;
    let [incident] = archived.checkpoint().episodes.as_slice() else { panic!("the poll starts one incident") };
    let (source, row) = kept.diagnostic_evidence(&incident.first).await.unwrap();
    let TelemetryRecord::Activity(original) = &row.record else { panic!() };
    let DiagnosticFocusPlan::Ready(focus) = incident.plan_focus(&source, original, &incident.first).unwrap() else {
        panic!("the original says enough for a question")
    };
    let selection = focus.activity_selection().unwrap();
    let subject = culprit_protocol::CollectionSubject::Database;
    let about = CollectionRequest { subject, selection, budget: Default::default() };

    let admission = crate::collector::capture::test_capture_admission();
    let mut lost =
        Outbox::create_remote(admission, &root.path().join("new"), OutboxLimits::default(), store.id()).unwrap();
    lost.recover().await.unwrap();
    let range = store.capture_manifest(&native.capture).await.unwrap();
    let recovered = load_diagnostic_input(&store, &range.range_id).await.unwrap();
    lost.cache_diagnostic_evidence("fixture", recovered).await.unwrap();
    let known = store.diagnostic_heads(None, 1).await.unwrap().high_sequence;
    lost.begin_remote_epoch(&owner, known).await.unwrap();

    for (outbox, proven) in [(&mut kept, true), (&mut lost, false)] {
        assert!(outbox.diagnostic_evidence(&incident.first).await.is_ok(), "both have the original itself");
        assert_eq!(outbox.recorded_by(&about, route.id).await.unwrap(), proven);
        assert!(!outbox.recorded_by(&about, "another").await.unwrap());
        let refused = outbox.reserve_saved("fixture", &about, route).await.err();
        let missing = culprit_model::error_detail::OutboxProblem::MissingCapture;
        assert_eq!(refused.as_ref().map(kind), (!proven).then_some(missing), "{refused:?}");
    }
}

/// The diagnosis takes a slot of its own. A read that took it would leave the queue full of captures that nothing
/// can finish.
#[tokio::test]
async fn a_read_waits_while_only_the_owed_diagnosis_fits() {
    let root = tempfile::tempdir().unwrap();
    let limits = culprit_protocol::OutboxLimits { max_captures: 2, ..Default::default() };
    let admission = crate::collector::capture::test_capture_admission();
    let mut outbox = Outbox::create(admission, &root.path().join("outbox"), limits).unwrap();
    super::eviction::activity(&mut outbox, "2020-01-01T06:00:00Z", None).await;
    let refused = outbox.reserve("fixture", &request()).await.err().unwrap();
    assert_eq!(kind(&refused), culprit_model::error_detail::OutboxProblem::CapturesFull);
    let input = outbox.next_diagnostic_input(DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap().unwrap();
    outbox.commit_diagnostics(input.clone(), pending_update(&input, "owed")).await.unwrap();
    assert_eq!(outbox.status(10, None).await.unwrap().captures, 2);
}

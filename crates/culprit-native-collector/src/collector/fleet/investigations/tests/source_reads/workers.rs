//! Real planner/scheduler/Outbox answer ownership over controlled native-shaped inputs; no native approval.

use super::super::support::{assert_no_lost_change, missing_right, too_busy};
use super::*;
use crate::capture_fixtures::mssql_test_ext::MssqlAnswer;
use crate::capture_fixtures::worker_starvation::worker_starvation_basis;
use crate::capture_fixtures::worker_starvation::worker_starvation_result;
use crate::collector::fleet::scheduler::FocusRetry;
use culprit_core::telemetry::NativeDataset;
use culprit_model::{ErrorCode, SharedResourceKind, error_detail::CollectionStop};
use culprit_mssql::{
    read_sources::resources::SCHEDULERS,
    resources::{pool, schedulers},
};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_protocol::{
    ActivityWaitClass, CollectionStatus, DiagnosticLifecycle, OutboxCaptureState, SourceWorkState,
    blocking::{Contended, WaitRecurrence},
    collector_fleet::DiagnosticAnalysisIssue,
};

mod told;

pub(in crate::collector::fleet::investigations) fn frame(
    focus: &SourceReadFocus,
    execution: &SourceReadExecutionScope,
) -> Frame {
    let (source, records) = worker_starvation_result(focus, execution);
    Frame { source, records }
}
pub(in crate::collector::fleet::investigations::tests) async fn fixture(shared: bool, qualified: bool) -> Harness {
    let (source, records) = worker_starvation_basis(shared);
    fixture_of(Frame { source, records }, qualified).await
}
/// Tasks wait for a worker of a whole server, of one node or of a pool.
pub(in crate::collector::fleet::investigations) async fn shared_by(kind: SharedResourceKind) -> Harness {
    if kind == SharedResourceKind::Pool {
        return pool_fixture().await;
    }
    let (mut source, records) = worker_starvation_basis(true);
    let CollectionTarget::Shared(owner) = &mut source.target else { panic!() };
    owner.kind = kind;
    let SourcePartition::InstanceLocal { member, .. } = &mut source.partition else { panic!() };
    *member = Some(owner.clone());
    fixture_of(Frame { source, records }, true).await
}
async fn fixture_of(Frame { source, records }: Frame, qualified: bool) -> Harness {
    let fixture = if matches!(source.target, CollectionTarget::Shared(_)) {
        Harness::with_shared_original(Frame { source, records }).await
    } else {
        Harness::with_activity(Frame { source, records }).await
    };
    asks_about_workers(fixture, qualified)
}
/// Two polls of a pool in which tasks wait for a worker. The second one opens the incident.
async fn pool_fixture() -> Harness {
    let [first, second] = ["2020-01-01T11:55:00Z", "2020-01-01T12:00:00Z"].map(waiting_pool);
    let mut fixture = asks_about_workers(Harness::with_shared_original(first).await, true);
    fixture.backend.shared = Some(second);
    fixture
}
fn waiting_pool(at: &str) -> Frame {
    let pool = pool::fixture::of_process(at, at, Some("start"));
    let row = culprit_core::Observation::from_counters(SCHEDULERS.id, schedulers::fixture::with_waiting(0, 5)).unwrap();
    let source = CollectionDescription {
        target: CollectionTarget::Shared(pool.before.pool.clone()),
        partition: pool.partition(),
        source: pool::MSSQL_POOL_OPERATIONAL_SOURCE.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::engine_snapshot(
            pool::fixture::poll_of(&pool, SCHEDULERS.id, 1, true),
            crate::capture_fixtures::mssql_test_ext::MssqlFact::MssqlPoolCurrentScope { authority: Box::new(pool) },
        ),
    };
    Frame { source, records: vec![TelemetryRecord::Operational(row)] }
}
fn asks_about_workers(mut fixture: Harness, qualified: bool) -> Harness {
    fixture.backend.recipe.id = "fixture.worker-starvation".into();
    fixture.backend.recipe.selector = SourceReadQuestion::Mssql(MssqlQuestion::WorkerStarvation).selector();
    let context = fixture.backend.activity.source.source_read_context().unwrap();
    let RecipeAdmission::Measured(receipt) = &mut fixture.backend.recipe.admission else { panic!() };
    receipt.recipe_id = fixture.backend.recipe.id.clone();
    receipt.selector = fixture.backend.recipe.selector.clone();
    receipt.scope = RecipeCostScope::NativeRead(
        SourceReadExecutionScope::from_context(SourceReadQuestion::Mssql(MssqlQuestion::WorkerStarvation), &context)
            .unwrap(),
    );
    if !qualified {
        fixture.backend.recipe.admission = RecipeAdmission::Unqualified;
    }
    fixture
}
async fn owed(runtime: &Runtime) -> Vec<DiagnosticEpisode> {
    runtime
        .fixture
        .outbox
        .diagnostic_checkpoints(DIAGNOSTIC_CONTROLLER_VERSION, None, 8)
        .await
        .unwrap()
        .checkpoints
        .into_iter()
        .flat_map(|checkpoint| checkpoint.episodes)
        .filter(|episode| {
            episode
                .source_reads
                .get(SourceReadQuestion::Mssql(MssqlQuestion::WorkerStarvation))
                .is_some_and(|stage| stage.focus.question == SourceReadQuestion::Mssql(MssqlQuestion::WorkerStarvation))
        })
        .collect()
}
/// The newest state of the incident with the question about workers, whether it goes on or is over. A later diagnosis
/// can be about another incident.
async fn answered(runtime: &Runtime) -> DiagnosticEpisode {
    assert_no_lost_change(&runtime.fixture.outbox);
    let status = runtime.fixture.outbox.status(100, None).await.unwrap();
    assert!(status.next_cursor.is_none());
    let is_diagnosis = |entry: &OutboxEntry| entry.request.collection() == TelemetryCollection::Diagnostics;
    let mut diagnoses = status.entries.into_iter().filter(is_diagnosis).collect::<Vec<_>>();
    diagnoses.sort_by_key(|entry| entry.capture.revision.as_ref().unwrap().sequence.parse::<u64>().unwrap());
    for diagnosis in diagnoses.iter().rev() {
        if let Some(incident) = about_workers(runtime, diagnosis).await {
            return incident;
        }
    }
    panic!("no incident asks about workers")
}
async fn about_workers(runtime: &Runtime, latest: &OutboxEntry) -> Option<DiagnosticEpisode> {
    let operation = culprit_model::limits::OperationGuard::new(std::time::Duration::from_secs(5)).unwrap();
    runtime
        .fixture
        .outbox
        .delivery()
        .with_completed_diagnostics(
            crate::collector::outbox::CompletedCaptureLookup {
                connection_id: &latest.connection,
                observation_id: &latest.capture.observation_id,
            },
            crate::collector::outbox::CompletedCaptureBudget::default(),
            operation.handle(),
            (),
            |capture| {
                Ok(capture.records().iter().find_map(|row| match &row.record {
                    TelemetryRecord::Operational(culprit_core::Observation {
                        body: culprit_core::ObservationBody::DiagnosticRevision(revision),
                        ..
                    }) if revision
                        .episode
                        .source_reads
                        .get(SourceReadQuestion::Mssql(MssqlQuestion::WorkerStarvation))
                        .is_some_and(|stage| {
                            stage.focus.question == SourceReadQuestion::Mssql(MssqlQuestion::WorkerStarvation)
                        }) =>
                    {
                        Some(revision.episode.clone())
                    }
                    _ => None,
                }))
            },
        )
        .await
        .unwrap()
}
#[tokio::test]
async fn request_and_sessionless_shared_originals_plan_one_bounded_question_and_persist_the_exact_answer_without_reopen()
 {
    // The poll of a pool also proves its pool, and it names the role of the database that it was read in.
    for (fixture, shared) in
        [(fixture(false, true).await, false), (fixture(true, true).await, true), (pool_fixture().await, true)]
    {
        let mut runtime = Runtime::from_fixture(fixture).await;
        let original = owed(&runtime).await.into_iter().next().unwrap();
        assert_eq!(original.signal.activity_key().is_none(), shared);
        assert!(runtime.enroll().await);
        let job = runtime.take_focus().await;
        let result = runtime.execute(&job).await;
        assert_eq!(result.event.status, CollectionStatus::Complete);
        let Outcome::FocusedComplete { result: capture } = result.outcome else { panic!() };
        let input = runtime
            .fixture
            .outbox
            .diagnostic_input(&capture.capture.observation_id, DIAGNOSTIC_CONTROLLER_VERSION)
            .await
            .unwrap();
        assert_eq!(input.rows.len(), 1, "the exact canonical worker point is retained, not a pointer-only answer");
        runtime.finish(Outcome::FocusedComplete { result: capture.clone() }).await;
        let policies = runtime.policies();
        assert_eq!(
            analyze_pending(&mut runtime.fixture.outbox, &policies, &CancellationToken::new(), 10, None).await.unwrap(),
            1
        );
        let completed = answered(&runtime).await;
        assert_eq!(completed.first, original.first);
        assert_eq!(completed.report, original.report);
        let SourceReadStageState::Answered { answer } =
            &completed.source_reads.get(SourceReadQuestion::Mssql(MssqlQuestion::WorkerStarvation)).unwrap().state
        else {
            panic!()
        };
        let SourceReadAnswer::Mssql(MssqlAnswer::WorkerStarvation(answer)) = answer.as_ref() else { panic!() };
        assert_eq!(answer.result, capture);
        assert_eq!(answer.evidence.unassigned_threadpool_waits, 1);
        assert_eq!(answer.evidence.assigned_workers, 4);
        let named =
            answer.incident_history_words().any(|words| words.render().contains("than the one of session 63: 2 of 3"));
        assert!(named, "the incident says who has the workers: {answer:?}");
        runtime.reconcile().await;
        assert!(!runtime.enroll().await);
        assert_eq!(
            runtime.fixture.outbox.diagnostic_input_state(&capture, DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap(),
            DiagnosticInputState::Consumed
        );
    }
}
/// Who has the workers shows only for a moment, and the server keeps the texts for longer.
#[tokio::test]
async fn the_workers_are_asked_about_first_and_then_what_those_who_wait_run() {
    let mut fixture = fixture(false, true).await;
    let mut texts = fixture.backend.recipe.clone();
    texts.id = "fixture.texts".into();
    texts.selector = RecipeSelector::Focused(FocusedRecipeKind::Blocking);
    let RecipeAdmission::Measured(cost) = &mut texts.admission else { panic!() };
    (cost.recipe_id, cost.selector) = (texts.id.clone(), texts.selector.clone());
    cost.scope = RecipeCostScope::Activity(fixture.backend.activity.source.diagnostic_scope().unwrap());
    assert!(texts.is_valid(), "mock accounting is never production qualification");
    let order = [fixture.backend.recipe.selector.clone(), texts.selector.clone()];
    fixture.backend.additional_recipes.push(texts);
    let mut runtime = Runtime::from_fixture(fixture).await;
    assert!(runtime.enroll().await);
    let [first] = runtime.fixture.journal.focused_intents().await.unwrap().try_into().unwrap();
    let job = runtime.take_focus().await;
    let result = runtime.execute(&job).await;
    assert_eq!(result.event.status, CollectionStatus::Complete);
    runtime.finish(result.outcome).await;
    let policies = runtime.policies();
    analyze_pending(&mut runtime.fixture.outbox, &policies, &CancellationToken::new(), 10, None).await.unwrap();
    // The answered question gives its place back.
    runtime.reconcile().await;
    runtime.follow_read().await;
    // The answered question stays in the queue until the next cleaning.
    let mut asked = runtime.fixture.journal.focused_intents().await.unwrap();
    asked.retain(|intent| *intent != first);
    let [second] = asked.try_into().unwrap();
    assert_eq!([first.focus.selector(), second.focus.selector()], order);
    assert_eq!(first.episode_id, second.episode_id);
}
#[tokio::test]
async fn unqualified_worker_recipes_retain_both_original_trigger_shapes_and_open_no_native_followup() {
    for shared in [false, true] {
        let mut runtime = Runtime::from_fixture(fixture(shared, false).await).await;
        let before = runtime.native_calls();
        let episodes = owed(&runtime).await;
        assert_eq!(episodes.len(), 1);
        assert!(matches!(
            episodes[0].source_reads.get(SourceReadQuestion::Mssql(MssqlQuestion::WorkerStarvation)).unwrap().state,
            SourceReadStageState::Deferred { issue: DiagnosticAnalysisIssue::CostUnqualified }
        ));
        assert!(!runtime.enroll().await);
        assert_eq!(runtime.native_calls(), before);
    }
}
#[tokio::test]
async fn qualified_complete_actor_disappearance_stops_new_worker_escalation_and_preserves_the_original_question() {
    let mut runtime = Runtime::from_fixture(fixture(false, false).await).await;
    let original = owed(&runtime).await.into_iter().next().unwrap();
    let before = runtime.native_calls();
    runtime.fifteen_quiet_minutes().await;
    assert!(!runtime.enroll().await);
    let recovered = answered(&runtime).await;
    assert_eq!(recovered.first, original.first);
    assert_eq!(recovered.lifecycle, DiagnosticLifecycle::Resolved);
    assert!(matches!(
        recovered.source_reads.get(SourceReadQuestion::Mssql(MssqlQuestion::WorkerStarvation)).unwrap().state,
        SourceReadStageState::Recovered
    ));
    assert!(recovered.recovery.is_some());
    assert!(runtime.native_calls().iter().zip(before).all(|(after, before)| *after >= before));
}
/// Nobody has asked either of its questions. If the poll that ends it were refused, so would be every later one.
#[tokio::test]
async fn the_next_trouble_of_the_database_opens_an_incident_after_one_whose_questions_nobody_asked() {
    let mut runtime = Runtime::from_fixture(fixture(false, false).await).await;
    let ended = owed(&runtime).await.into_iter().next().unwrap();
    let mut records = runtime.fixture.backend.activity.records.clone();
    runtime.fifteen_quiet_minutes().await;

    let [TelemetryRecord::Activity(row)] = &mut records[..] else { panic!("one request") };
    let wait = row.wait.as_mut().unwrap();
    wait.class = Some(ActivityWaitClass::ExecutionGrant);
    wait.native_type = Some("RESOURCE_SEMAPHORE".into());
    runtime.next_baseline(records).await;
    let revisions = runtime.revisions_of_last_poll().await;
    // The request has run for more than a quarter of an hour by now, which is an incident of its own.
    assert!(!revisions.is_empty() && revisions.iter().all(|new| new.episode.id != ended.id), "{revisions:?}");
    let about_memory = |new: &&DiagnosticRevision| {
        let shortage =
            |seen: &WaitRecurrence| seen.waited_for == Contended::Shortage(ActivityWaitClass::ExecutionGrant);
        new.episode.seen_waits().is_some_and(shortage)
    };
    let next = revisions.iter().find(about_memory).expect("the wait for memory has an incident");
    assert_eq!((next.episode.lifecycle, &next.previous_revision), (DiagnosticLifecycle::Active, &None));
    let refused = runtime.fixture.outbox.delivery().newest_refusals();
    assert!(refused.is_empty(), "{refused:?}");
}
/// A login with rights on its database alone is refused this read. The pool takes its normal rest and goes on.
#[tokio::test]
async fn a_refused_worker_read_says_permission_and_the_pool_goes_on_with_its_other_reads() {
    let mut fixture = fixture(false, true).await;
    fixture.backend.focus_refusal = Some(ErrorCode::PermissionDenied);
    let mut runtime = Runtime::from_fixture(fixture).await;
    assert!(runtime.enroll().await);
    let job = runtime.take_focus().await;
    let result = runtime.execute(&job).await;
    assert_eq!(result.event.error_code, Some(ErrorCode::PermissionDenied));
    let told = result.event.refused_followup.as_ref().and_then(|refused| refused.missing_right.clone());
    assert_eq!(told, Some(culprit_model::t!("view.worker_starvation.missing_right")));
    assert!(matches!(
        &result.outcome,
        Outcome::FocusedRetry { reason: FocusRetry::LocalFailure, source_work: SourceWorkState::Quiescent, .. }
    ));
    runtime.finish(result.outcome).await;
    let episode = owed(&runtime).await.into_iter().next().unwrap();
    let question = SourceReadQuestion::Mssql(MssqlQuestion::WorkerStarvation);
    assert!(matches!(
        &episode.source_reads.get(question).unwrap().state,
        SourceReadStageState::Refused { issue: DiagnosticAnalysisIssue::Refused { refusal } }
            if *refusal == missing_right()
    ));
    runtime.complete_empty_baseline().await;
}
#[tokio::test]
async fn an_unapproved_release_is_the_reason_in_the_incident() {
    let mut fixture = fixture(false, true).await;
    fixture.backend.focus_refusal = Some(ErrorCode::Unsupported);
    let mut runtime = Runtime::from_fixture(fixture).await;
    assert!(runtime.enroll().await);
    let job = runtime.take_focus().await;
    let result = runtime.execute(&job).await;
    runtime.finish(result.outcome).await;
    assert_eq!(reasons(&runtime).await, [DiagnosticAnalysisIssue::Refused { refusal: unapproved_release() }]);
    runtime.complete_empty_baseline().await;
}
#[tokio::test]
async fn a_question_that_a_high_load_put_off_names_the_load_and_is_asked_again_when_there_is_room() {
    let mut fixture = fixture(false, true).await;
    fixture.inventory.targets[0].schedules[0].every_seconds = 24 * 60 * 60;
    fixture.backend.focus_failure = Some(CollectionStop::Pressure);
    let mut runtime = Runtime::from_fixture(fixture).await;
    assert!(runtime.enroll().await);
    let job = runtime.take_focus().await;
    let result = runtime.execute(&job).await;
    assert!(matches!(&result.outcome, Outcome::FocusedRetry { reason: FocusRetry::Pressure, .. }));
    runtime.finish(result.outcome).await;
    assert_eq!(reasons(&runtime).await, [DiagnosticAnalysisIssue::PutOff { load: too_busy() }]);

    runtime.fixture.backend.focus_failure = None;
    let again = runtime.take_focus().await;
    assert_eq!(again.key, job.key);
    let result = runtime.execute(&again).await;
    assert_eq!(result.event.status, CollectionStatus::Complete);
    runtime.finish(result.outcome).await;
    assert_eq!(reasons(&runtime).await, []);
}
/// A server can be busy for hours. Its tries aren't counted, so nobody gives the question up. But once the trouble is
/// over, nobody goes on with it either.
#[tokio::test]
async fn a_busy_server_is_asked_again_as_often_as_it_takes_but_not_after_the_trouble() {
    let mut fixture = fixture(false, true).await;
    fixture.inventory.targets[0].schedules[0].every_seconds = 24 * 60 * 60;
    fixture.backend.focus_failure = Some(CollectionStop::Pressure);
    let mut runtime = Runtime::from_fixture(fixture).await;
    assert!(runtime.enroll().await);
    let put_off = DiagnosticAnalysisIssue::PutOff { load: too_busy() };
    for attempt in 1..=8 {
        let job = runtime.take_focus().await;
        let result = runtime.execute(&job).await;
        assert!(result.event.refused_followup.is_none(), "{attempt}: a load is no refusal that lasts");
        runtime.finish(result.outcome).await;
        runtime.reconcile().await;
        assert_eq!(reasons(&runtime).await, std::slice::from_ref(&put_off), "{attempt}");
    }
    runtime.fifteen_quiet_minutes().await;
    let incident = answered(&runtime).await;
    assert_eq!(incident.lifecycle, DiagnosticLifecycle::Resolved);
    let stage = incident.source_reads.get(SourceReadQuestion::Mssql(MssqlQuestion::WorkerStarvation)).unwrap();
    assert_eq!(stage.state, SourceReadStageState::Refused { issue: put_off }, "it says why there is no answer");
    assert!(!incident.has_owed_question());
    runtime.reconcile().await;
    assert!(runtime.fixture.journal.focused_intents().await.unwrap().is_empty());
}
/// The reason why each incident has no answer to its worker question.
async fn reasons(runtime: &Runtime) -> Vec<DiagnosticAnalysisIssue> {
    owed(runtime)
        .await
        .iter()
        .filter_map(|episode| {
            match &episode.source_reads.get(SourceReadQuestion::Mssql(MssqlQuestion::WorkerStarvation)).unwrap().state {
                SourceReadStageState::Stopped { issue }
                | SourceReadStageState::Refused { issue }
                | SourceReadStageState::Deferred { issue } => Some(issue.clone()),
                _ => None,
            }
        })
        .collect()
}
const MINUTE: std::time::Duration = std::time::Duration::from_secs(60);
/// One incident waits for its worker question, and the next poll comes this many minutes after the first one.
async fn refused_incident(refusal: ErrorCode, next_poll: u32) -> Runtime {
    let mut fixture = fixture(false, true).await;
    fixture.inventory.targets[0].schedules[0].every_seconds = next_poll * 60;
    fixture.backend.focus_refusal = Some(refusal);
    let mut runtime = Runtime::from_fixture(fixture).await;
    assert!(runtime.enroll().await);
    refused_once(&mut runtime).await;
    runtime
}
/// What the log gets of this attempt.
async fn refused_once(runtime: &mut Runtime) -> culprit_protocol::RefusedFollowup {
    let job = runtime.take_focus().await;
    let result = runtime.execute(&job).await;
    runtime.finish(result.outcome).await;
    runtime.reconcile().await;
    result.event.refused_followup.unwrap()
}
/// Whoever grants the right because this incident asks for it sees the answer in this incident.
#[tokio::test]
async fn the_same_incident_gets_its_answer_within_an_hour_after_the_right_was_granted() {
    let mut runtime = refused_incident(ErrorCode::PermissionDenied, 24 * 60).await;
    let incident = owed(&runtime).await.into_iter().next().unwrap().id.clone();
    for _ in 0..2 {
        runtime.started -= MINUTE * 55;
        assert!(!runtime.enroll().await, "it rests for an hour");
        runtime.started -= MINUTE * 6;
        assert!(runtime.enroll().await);
        let refused = refused_once(&mut runtime).await;
        assert!(refused.repeated, "the log has named this reason already");
    }
    runtime.started -= MINUTE * 10;
    runtime.fixture.backend.focus_refusal = None;
    assert!(!runtime.enroll().await);
    runtime.started -= MINUTE * 51;
    assert!(runtime.enroll().await);
    let job = runtime.take_focus().await;
    assert!(job.refused_before && job.live.is_none(), "it takes no turn from another question");
    let result = runtime.execute(&job).await;
    assert_eq!((result.event.status, result.event.refused_followup), (CollectionStatus::Complete, None));
    runtime.finish(result.outcome).await;
    let policies = runtime.policies();
    analyze_pending(&mut runtime.fixture.outbox, &policies, &CancellationToken::new(), 10, None).await.unwrap();
    let completed = answered(&runtime).await;
    assert_eq!(completed.id, incident);
    let state = &completed.source_reads.get(SourceReadQuestion::Mssql(MssqlQuestion::WorkerStarvation)).unwrap().state;
    assert!(matches!(state, SourceReadStageState::Answered { .. }), "{state:?}");
}
#[tokio::test]
async fn a_refusal_stays_the_reason_through_the_next_poll_and_the_end_of_its_incident() {
    let mut runtime = refused_incident(ErrorCode::PermissionDenied, 10).await;
    let state = |episode: &DiagnosticEpisode| {
        episode.source_reads.get(SourceReadQuestion::Mssql(MssqlQuestion::WorkerStarvation)).unwrap().state.clone()
    };
    let [refused] = owed(&runtime).await.try_into().unwrap();
    let reason = state(&refused);
    assert!(matches!(reason, SourceReadStageState::Refused { .. }) && reason.lacks_permission(), "{reason:?}");
    let same = runtime.fixture.backend.activity.records.clone();
    runtime.next_baseline(same).await;
    let [still_waiting] = owed(&runtime).await.try_into().unwrap();
    assert_eq!(state(&still_waiting), reason);
    runtime.fifteen_quiet_minutes().await;
    let ended = answered(&runtime).await;
    assert_eq!((ended.lifecycle, state(&ended)), (DiagnosticLifecycle::Resolved, reason));
    let question = SourceReadQuestion::Mssql(MssqlQuestion::WorkerStarvation);
    let focus = Box::new(ended.source_reads.get(question).unwrap().focus.clone());
    assert!(!ended.needs_question(&DiagnosticFocus::SourceRead { focus }), "it is over, so nobody has the workers now");
}
#[tokio::test]
async fn source_failure_cancel_and_context_change_are_persisted_without_successful_worker_answers() {
    for stopped in [CollectionStop::Cancelled, CollectionStop::TimedOut, CollectionStop::SourceChanged] {
        let mut fixture = fixture(false, true).await;
        fixture.backend.focus_failure = Some(stopped);
        let mut runtime = Runtime::from_fixture(fixture).await;
        assert!(runtime.enroll().await);
        let first = owed(&runtime).await.into_iter().next().unwrap().into_history().first;
        let job = runtime.take_focus().await;
        let result = runtime.execute(&job).await;
        assert_ne!(result.event.status, CollectionStatus::Complete);
        runtime.finish(result.outcome).await;
        runtime.reconcile().await;
        let status = runtime.fixture.outbox.status(100, None).await.unwrap();
        assert!(!status.entries.iter().any(|entry| entry.request.collection()
            == TelemetryCollection::Snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
                MssqlDataset::WorkerStarvation
            )))
            && entry.state == OutboxCaptureState::Ready));
        let retained = answered(&runtime).await;
        assert_eq!(retained.first, first);
        assert!(!matches!(
            retained
                .source_reads
                .get(SourceReadQuestion::Mssql(MssqlQuestion::WorkerStarvation))
                .unwrap()
                .clone()
                .state,
            SourceReadStageState::Answered { .. }
        ));
    }
}

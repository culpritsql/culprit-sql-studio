//! Real planner/scheduler/Outbox answer ownership over controlled native-shaped inputs; no native approval.

use super::super::support::missing_right;
use super::*;
use crate::capture_fixtures::worker_starvation::worker_starvation_basis;
use crate::capture_fixtures::worker_starvation::worker_starvation_result;
use crate::collector::fleet::scheduler::FocusRetry;
use culprit_core::telemetry::NativeDataset;
use culprit_model::{ErrorCode, coverage::StateSourceCoverage, error_detail::CollectionStop};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_protocol::{
    CollectionStatus, DiagnosticLifecycle, OutboxCaptureState, SourceWorkState,
    collector_fleet::DiagnosticAnalysisIssue,
};

pub(in crate::collector::fleet::investigations) fn frame(
    focus: &SourceReadFocus,
    execution: &SourceReadExecutionScope,
) -> Frame {
    let (source, records) = worker_starvation_result(focus, execution);
    Frame { source, records }
}
async fn fixture(shared: bool, qualified: bool) -> Harness {
    let (source, records) = worker_starvation_basis(shared);
    fixture_of(source, records, shared, qualified).await
}
async fn fixture_of(
    source: CollectionDescription,
    records: Vec<TelemetryRecord>,
    shared: bool,
    qualified: bool,
) -> Harness {
    let mut fixture = if shared {
        Harness::with_shared_original(Frame { source, records }).await
    } else {
        Harness::with_activity(Frame { source, records }).await
    };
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
async fn answered(runtime: &Runtime) -> DiagnosticEpisode {
    let status = runtime.fixture.outbox.status(100, None).await.unwrap();
    assert!(status.next_cursor.is_none());
    let latest = status
        .entries
        .into_iter()
        .filter(|entry| entry.request.collection() == TelemetryCollection::Diagnostics)
        .max_by_key(|entry| entry.capture.revision.as_ref().unwrap().sequence.parse::<u64>().unwrap())
        .unwrap();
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
        .unwrap()
}
#[tokio::test]
async fn request_and_sessionless_shared_originals_plan_one_bounded_question_and_persist_the_exact_answer_without_reopen()
 {
    for shared in [false, true] {
        let mut runtime = Runtime::from_fixture(fixture(shared, true).await).await;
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
        runtime.reconcile().await;
        assert!(!runtime.enroll().await);
        assert_eq!(
            runtime.fixture.outbox.diagnostic_input_state(&capture, DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap(),
            DiagnosticInputState::Consumed
        );
    }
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
    runtime.complete_empty_baseline().await;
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
/// The same wait of another request, which makes it another incident.
fn waiting_in_session(id: &str) -> TelemetryRecord {
    let (_, mut records) = worker_starvation_basis(false);
    let TelemetryRecord::Activity(waiting) = &mut records[0] else { panic!() };
    waiting.key.session.id = id.into();
    records.remove(0)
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
/// Two incidents wait for their worker question when the source refuses the first one.
async fn two_waiting_incidents(refusal: ErrorCode, asked_again: bool) {
    let expected = match refusal {
        ErrorCode::Unsupported => DiagnosticAnalysisIssue::Refused { refusal: unapproved_release() },
        ErrorCode::PermissionDenied => DiagnosticAnalysisIssue::Refused { refusal: missing_right() },
        code => {
            let stopped = Some(CollectionStop::SourceUnavailable);
            DiagnosticAnalysisIssue::SourceUnavailable { code: Some(code), stopped }
        }
    };
    let (mut source, mut records) = worker_starvation_basis(false);
    records.push(waiting_in_session("77"));
    let SourceObservation::Activity { snapshot, .. } = &mut source.observation else { panic!() };
    (snapshot.observations, snapshot.native_rows) = (2, 2);
    snapshot.coverage = StateSourceCoverage::collected(source.source.clone(), 2);
    let mut fixture = fixture_of(source, records, false, true).await;
    fixture.backend.focus_refusal = Some(refusal);
    let mut runtime = Runtime::from_fixture(fixture).await;
    assert!(runtime.enroll().await);
    // A refusal answers the other question too, so that one is closed and takes no turn.
    for first in if asked_again { vec![true, false] } else { vec![true] } {
        let job = runtime.take_focus().await;
        let before = runtime.native_calls();
        let result = runtime.execute(&job).await;
        assert_ne!(runtime.native_calls(), before, "first: {first}");
        let rest = result.event.refused_followup;
        assert_eq!(rest.is_some(), !asked_again, "the log says it once: {rest:?}");
        if let Some(rest) = rest {
            let lacks_right = refusal == ErrorCode::PermissionDenied;
            assert_eq!((rest.rest_hours, rest.repeated), (if lacks_right { 1 } else { 24 }, false));
            let told = lacks_right.then(|| culprit_model::t!("view.worker_starvation.missing_right"));
            assert_eq!(rest.missing_right, told);
        }
        runtime.finish(result.outcome).await;
        runtime.reconcile().await;
    }
    assert!(asked_again || runtime.fixture.journal.focused_intents().await.unwrap().is_empty());
    assert_eq!(reasons(&runtime).await, [expected.clone(), expected]);
}
#[tokio::test]
async fn one_refusal_for_a_missing_right_answers_every_waiting_incident() {
    two_waiting_incidents(ErrorCode::PermissionDenied, false).await;
}
#[tokio::test]
async fn one_answer_that_the_server_does_not_support_a_question_answers_every_waiting_incident() {
    two_waiting_incidents(ErrorCode::Unsupported, false).await;
}
#[tokio::test]
async fn a_failed_login_does_not_stop_the_next_incident_from_asking() {
    two_waiting_incidents(ErrorCode::AuthFailed, true).await;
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
#[tokio::test]
async fn a_new_incident_says_permission_without_a_read_until_the_refusal_is_an_hour_old() {
    let mut runtime = refused_incident(ErrorCode::PermissionDenied, 50).await;
    let refused = runtime.started.elapsed();
    runtime.next_baseline(vec![waiting_in_session("77")]).await;
    let before = runtime.native_calls();
    assert!(!runtime.enroll().await);
    assert_eq!(runtime.native_calls(), before);
    let reasons = reasons(&runtime).await;
    assert!(!reasons.is_empty() && reasons.iter().all(DiagnosticAnalysisIssue::lacks_permission), "{reasons:?}");
    runtime.started -= (refused + MINUTE * 60).saturating_sub(runtime.started.elapsed());
    assert!(runtime.enroll().await, "an hour later the question is asked once more");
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
    assert!(job.refused_before && job.first_seen_at.is_none(), "it takes no turn from another question");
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
    runtime.complete_empty_baseline().await;
    let ended = answered(&runtime).await;
    assert_eq!((ended.lifecycle, state(&ended)), (DiagnosticLifecycle::Resolved, reason));
    assert!(owed(&runtime).await.is_empty(), "it is over, so nothing is asked about it any more");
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

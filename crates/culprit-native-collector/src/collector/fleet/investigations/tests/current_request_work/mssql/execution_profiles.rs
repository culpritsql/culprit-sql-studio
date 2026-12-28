//! The actual controller, journal and bounded source pipeline over controlled native-shaped originals.

use super::*;
use crate::capture_fixtures::current_execution_profile::ExecutionProfileCase;
use crate::capture_fixtures::current_execution_profile::current_execution_profile_basis;
use crate::capture_fixtures::current_execution_profile::current_execution_profile_result;
use crate::capture_fixtures::current_execution_profile::current_execution_profile_work;
use crate::capture_fixtures::current_execution_profile::same_plan::poll_of;
use crate::capture_fixtures::mssql_test_ext::MssqlAnswer;
use crate::collector::fleet::admission_state::FocusedJob;
use culprit_core::telemetry::NativeDataset;
use culprit_model::error_detail::CollectionStop;
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_protocol::{
    ActivityCondition, CollectionStatus, DiagnosisRefusal, DiagnosticLifecycle, OutboxCaptureState,
    collector_fleet::DiagnosticAnalysisIssue,
};
pub(in crate::collector::fleet::investigations::tests) async fn prepared(qualified: bool) -> Runtime {
    let mut runtime = asks_for_profiles(current_execution_profile_basis(), qualified).await;
    assert!(runtime.enroll().await);
    let intent = selected_intent(&runtime).await;
    let job = runtime.take_focus().await;
    look_at_its_work(&mut runtime, &intent, &job).await;
    runtime
}
/// What the request does comes before the question about its plan.
async fn look_at_its_work(runtime: &mut Runtime, intent: &DiagnosticInvestigationIntent, job: &FocusedJob) {
    let participant = intent.focus.activity_participant().unwrap();
    let (source, records) = current_execution_profile_work(participant);
    runtime.fixture.backend.current_work = Some(Frame { source, records });
    let result = runtime.execute(job).await;
    runtime.finish(result.outcome).await;
    let policies = runtime.policies();
    analyze_pending(&mut runtime.fixture.outbox, &policies, &CancellationToken::new(), 10, None).await.unwrap();
    // The real runner settles the completed CurrentWork scheduler owner before admitting another question.
    let calls = runtime.native_calls();
    runtime.reconcile().await;
    assert_eq!(runtime.native_calls(), calls);
}
/// Its plan with the numbers so far arrives and is diagnosed.
async fn read_its_plan(runtime: &mut Runtime, intent: &DiagnosticInvestigationIntent, job: &FocusedJob) {
    let DiagnosticFocus::SourceRead { focus } = &intent.focus else { panic!() };
    let execution = intent.native_execution().unwrap();
    let (source, records) = current_execution_profile_result(focus, execution, ExecutionProfileCase::Observed);
    runtime.fixture.backend.source_read_result = Some(Frame { source, records });
    let result = runtime.execute(job).await;
    runtime.finish(result.outcome).await;
    let policies = runtime.policies();
    let analyzed = analyze_pending(&mut runtime.fixture.outbox, &policies, &CancellationToken::new(), 10, None).await;
    assert_eq!(analyzed.unwrap(), 1);
}
async fn asks_for_profiles(
    (source, records): (CollectionDescription, Vec<TelemetryRecord>),
    qualified: bool,
) -> Runtime {
    let mut harness = fixture_for(Frame { source, records }).await;
    let mut profile = harness.backend.recipe.clone();
    profile.id = "controlled.current-execution-profile".into();
    profile.selector = SourceReadQuestion::Mssql(MssqlQuestion::CurrentExecutionProfile).selector();
    let RecipeAdmission::Measured(receipt) = &mut profile.admission else { panic!() };
    receipt.recipe_id = profile.id.clone();
    receipt.selector = profile.selector.clone();
    receipt.scope = RecipeCostScope::NativeRead(
        SourceReadExecutionScope::from_context(
            SourceReadQuestion::Mssql(MssqlQuestion::CurrentExecutionProfile),
            &harness.backend.activity.source.activity_read_context().unwrap(),
        )
        .unwrap(),
    );
    if !qualified {
        profile.admission = RecipeAdmission::Unqualified;
    }
    harness.backend.additional_recipes.push(profile);
    Runtime::from_fixture(harness).await
}
/// The question of a job that waits or runs.
async fn intent_of(runtime: &Runtime, job: &FocusedJob) -> DiagnosticInvestigationIntent {
    let intents = runtime.fixture.journal.focused_intents().await.unwrap();
    intents.into_iter().find(|intent| intent.key().ok().as_deref() == Some(job.key.as_str())).unwrap()
}
async fn open_episodes(runtime: &Runtime) -> Vec<DiagnosticEpisode> {
    let page = runtime.fixture.outbox.diagnostic_checkpoints(DIAGNOSTIC_CONTROLLER_VERSION, None, 8).await.unwrap();
    page.checkpoints.into_iter().flat_map(|checkpoint| checkpoint.episodes).collect()
}
async fn episode(runtime: &Runtime) -> DiagnosticEpisode {
    runtime
        .fixture
        .outbox
        .diagnostic_checkpoints(DIAGNOSTIC_CONTROLLER_VERSION, None, 8)
        .await
        .unwrap()
        .checkpoints
        .into_iter()
        .flat_map(|checkpoint| checkpoint.episodes)
        .find(|episode| {
            matches!(episode.signal, DiagnosticSignal::Activity { condition: ActivityCondition::LongRunning, .. })
        })
        .unwrap()
}
#[tokio::test]
async fn adverse_completed_current_work_runs_one_bounded_shared_profile_and_preserves_terminal_answer_and_sibling() {
    let mut runtime = prepared(true).await;
    let before = episode(&runtime).await;
    let q = SourceReadQuestion::Mssql(MssqlQuestion::CurrentExecutionProfile);
    assert!(before.source_reads.get(q).unwrap().needs_work());
    assert!(runtime.enroll().await);
    let job = runtime.take_focus().await;
    let intent = intent_of(&runtime, &job).await;
    let DiagnosticFocus::SourceRead { focus } = &intent.focus else { panic!() };
    assert_eq!(focus.question, q);
    let execution = intent.native_execution().unwrap();
    let (source, records) = current_execution_profile_result(focus, execution, ExecutionProfileCase::Observed);
    runtime.fixture.backend.source_read_result = Some(Frame { source, records });
    let result = runtime.execute(&job).await;
    let Outcome::FocusedComplete { result: capture } = &result.outcome else { panic!() };
    let capture = capture.clone();
    runtime.finish(result.outcome).await;
    let calls = runtime.native_calls();
    let policies = runtime.policies();
    assert_eq!(
        analyze_pending(&mut runtime.fixture.outbox, &policies, &CancellationToken::new(), 10, None).await.unwrap(),
        1
    );
    let answered = episode(&runtime).await;
    assert_eq!(answered.first, before.first);
    assert_eq!(answered.report, before.report);
    let SourceReadStageState::Answered { answer } = &answered.source_reads.get(q).unwrap().state else { panic!() };
    let SourceReadAnswer::Mssql(MssqlAnswer::CurrentExecutionProfile(answer)) = answer.as_ref() else { panic!() };
    assert_eq!(answer.result, capture);
    assert_eq!(answer.evidence.profile_rows, 2);
    assert_eq!(runtime.native_calls(), calls);
    assert!(
        answered.source_reads.get(SourceReadQuestion::Mssql(MssqlQuestion::RelationalInputContext)).is_some(),
        "terminal/unsupported sibling questions do not suppress this source"
    );
    runtime.reconcile().await;
    assert!(!runtime.enroll().await);
    let SourceObservation::Activity { snapshot: frame, .. } = &mut runtime.fixture.backend.activity.source.observation
    else {
        panic!()
    };
    frame.at = "2020-01-01T12:00:05Z".into();
    runtime.complete_empty_baseline().await;
    let policies = runtime.policies();
    analyze_pending(&mut runtime.fixture.outbox, &policies, &CancellationToken::new(), 10, None).await.unwrap();
    let recovered = crate::collector::fleet::investigations::tests::source_reads::temporary::latest_history_episode(
        &runtime,
        &answered.id,
    )
    .await;
    assert_eq!(recovered.lifecycle, DiagnosticLifecycle::Resolved);
    assert_eq!(recovered.first, answered.first);
    assert_eq!(recovered.source_reads.get(q), answered.source_reads.get(q));
    assert!(!runtime.enroll().await);
}
/// After an answer about a statement, the next question about the same one waits behind all others. So the plan of the
/// first request is often read before anybody has looked at the second one, which then needs no read of its own.
#[tokio::test]
async fn a_request_that_is_looked_at_after_the_plan_was_read_takes_it_over_at_once() {
    let q = SourceReadQuestion::Mssql(MssqlQuestion::CurrentExecutionProfile);
    let mut runtime = asks_for_profiles(poll_of(&["42", "43"], "00000000000000AB"), true).await;
    assert!(runtime.enroll().await);
    let job = runtime.take_focus().await;
    let intent = intent_of(&runtime, &job).await;
    look_at_its_work(&mut runtime, &intent, &job).await;
    assert!(runtime.enroll().await, "it asks for its plan");
    let job = runtime.take_focus().await;
    let first = intent_of(&runtime, &job).await;
    assert_eq!(first.episode_id, intent.episode_id, "nobody has looked at the other one yet");
    read_its_plan(&mut runtime, &first, &job).await;
    runtime.reconcile().await;

    let job = runtime.take_focus().await;
    let second = intent_of(&runtime, &job).await;
    assert_ne!(second.episode_id, first.episode_id);
    look_at_its_work(&mut runtime, &second, &job).await;
    let incidents = open_episodes(&runtime).await;
    let stage_of = |id: &str| incidents.iter().find(|incident| incident.id == id).unwrap().source_reads.get(q).unwrap();
    let (asked, took_over) = (stage_of(&first.episode_id), stage_of(&second.episode_id));
    assert!(matches!(asked.state, SourceReadStageState::Answered { .. }) && asked.asked_as.is_none());
    assert_eq!(took_over.state, asked.state);
    assert_eq!(took_over.asked_as.as_deref(), Some(&asked.focus), "it says who asked");
    assert!(!runtime.enroll().await, "nobody reads the plan again");
}
/// Two requests run the same statement with the same plan, so one profile answers both. One of their incidents can't
/// take it, because this breaks a rule. The other one has it nevertheless.
#[tokio::test]
async fn an_incident_that_refuses_a_shared_answer_does_not_take_it_from_the_other_one() {
    let q = SourceReadQuestion::Mssql(MssqlQuestion::CurrentExecutionProfile);
    let has_answer = move |incident: &DiagnosticEpisode| {
        let stage = incident.source_reads.get(q);
        stage.is_some_and(|stage| matches!(stage.state, SourceReadStageState::Answered { .. }))
    };
    for refuses_asker in [true, false] {
        let mut runtime = asks_for_profiles(poll_of(&["42", "43"], "00000000000000AB"), true).await;
        // The question about the work of both is in the queue before one asks about its plan. After an answer about the
        // same statement, the plan would go first.
        assert!(runtime.enroll().await);
        for _ in 0..2 {
            let job = runtime.take_focus().await;
            let intent = intent_of(&runtime, &job).await;
            look_at_its_work(&mut runtime, &intent, &job).await;
        }
        assert!(runtime.enroll().await);
        let job = runtime.take_focus().await;
        let intent = intent_of(&runtime, &job).await;
        let before = open_episodes(&runtime).await;
        assert!(before.len() == 2 && before.iter().all(|incident| incident.source_reads.get(q).is_some()));
        let asker = intent.episode_id.clone();
        let refused = before.iter().find(|incident| (incident.id == asker) == refuses_asker).unwrap().clone();
        let id = refused.id.clone();
        runtime.fixture.plant(move |change| change.episode.id == id && has_answer(&change.episode)).await;

        read_its_plan(&mut runtime, &intent, &job).await;
        for incident in open_episodes(&runtime).await {
            let stage = incident.source_reads.get(q).unwrap();
            if incident.id != refused.id {
                assert!(has_answer(&incident), "{refuses_asker}: {:?}", stage.state);
                assert_eq!(stage.asked_as.is_some(), refuses_asker, "it says who asked");
            } else if refuses_asker {
                let lost = DiagnosticAnalysisIssue::EvidenceUnavailable;
                assert_eq!(stage.state, SourceReadStageState::Stopped { issue: lost }, "its question is over");
            } else {
                assert_eq!(incident, refused, "it can still ask itself");
            }
        }
        let refusals = runtime.fixture.outbox.delivery().newest_refusals();
        let [((_, DiagnosisRefusal::Unfollowed { incident, .. }), 1)] = &Vec::from_iter(refusals)[..] else {
            panic!("{refuses_asker}")
        };
        assert_eq!(incident, &refused.id);
    }
}
#[tokio::test]
async fn unqualified_profile_remains_visible_without_native_dispatch() {
    let mut runtime = prepared(false).await;
    let q = SourceReadQuestion::Mssql(MssqlQuestion::CurrentExecutionProfile);
    assert!(matches!(
        episode(&runtime).await.source_reads.get(q).unwrap().state,
        SourceReadStageState::Deferred { issue: DiagnosticAnalysisIssue::CostUnqualified }
    ));
    let calls = runtime.native_calls();
    assert!(!runtime.enroll().await);
    assert_eq!(runtime.native_calls(), calls);
}
#[tokio::test]
async fn source_failure_or_cancellation_retains_original_without_successful_profile_answer() {
    for stop in [CollectionStop::Cancelled, CollectionStop::TimedOut, CollectionStop::SourceChanged] {
        let mut runtime = prepared(true).await;
        let before = episode(&runtime).await;
        runtime.fixture.backend.focus_failure = Some(stop);
        assert!(runtime.enroll().await);
        let job = runtime.take_focus().await;
        let result = runtime.execute(&job).await;
        assert_ne!(result.event.status, CollectionStatus::Complete);
        runtime.finish(result.outcome).await;
        runtime.reconcile().await;
        let retained = crate::collector::fleet::investigations::tests::source_reads::temporary::latest_history_episode(
            &runtime, &before.id,
        )
        .await;
        assert_eq!(retained.first, before.first);
        assert!(!matches!(
            retained.source_reads.get(SourceReadQuestion::Mssql(MssqlQuestion::CurrentExecutionProfile)).unwrap().state,
            SourceReadStageState::Answered { .. }
        ));
        let status = runtime.fixture.outbox.status(100, None).await.unwrap();
        assert!(!status.entries.iter().any(|entry| entry.request.collection()
            == TelemetryCollection::Snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
                MssqlDataset::CurrentExecutionProfile
            )))
            && entry.state == OutboxCaptureState::Ready));
    }
}

#[tokio::test]
async fn a_recent_fast_original_with_parallel_wait_context_creates_no_question_or_native_followup() {
    let (source, mut records) = current_execution_profile_basis();
    let TelemetryRecord::Activity(actor) = &mut records[0] else { panic!() };
    actor.elapsed_ms = Some(culprit_model::Counter::new(100));
    actor.state = "running".into();
    actor.idle = false;
    actor.waiting_on_lock = Some(false);
    actor.open_transactions = Some(0);
    actor.transaction_age_ms = None;
    actor.wait.as_mut().unwrap().elapsed_ms = Some(culprit_model::Counter::new(1));
    let mut runtime = Runtime::from_fixture(fixture_for(Frame { source, records }).await).await;
    let calls = runtime.native_calls();
    assert!(!runtime.enroll().await);
    assert_eq!(runtime.native_calls(), calls);
}

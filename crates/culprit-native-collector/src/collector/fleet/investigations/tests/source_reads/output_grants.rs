//! Controlled native facts exercise the real queue and admission owner, never source-cost qualification.

use super::super::support::missing_right;
use super::*;
use crate::capture_fixtures::mssql_test_ext::MssqlAnswer;
use crate::capture_fixtures::output_grant::OutputGrantCase;
use crate::capture_fixtures::output_grant::output_grant_original;
use crate::capture_fixtures::output_grant::output_grant_result;
use culprit_model::{ErrorCode, error_detail::CollectionStop};
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_protocol::{CollectionStatus, collector_fleet::DiagnosticAnalysisIssue};

pub(in crate::collector::fleet::investigations::tests) async fn fixture(qualified: bool) -> Harness {
    fixture_of(vec![output_grant_original().original.record], qualified).await
}
async fn fixture_of(records: Vec<TelemetryRecord>, qualified: bool) -> Harness {
    let mut source = output_grant_original().source;
    let SourceObservation::Activity { snapshot, .. } = &mut source.observation else { panic!() };
    let rows = records.len() as u32;
    (snapshot.observations, snapshot.native_rows) = (rows, rows);
    snapshot.coverage = StateSourceCoverage::collected(source.source.clone(), rows);
    let mut fixture = Harness::with_activity(Frame { source, records }).await;
    fixture.backend.recipe.id = "fixture.output-grant-retention".into();
    fixture.backend.recipe.selector = SourceReadQuestion::Mssql(MssqlQuestion::OutputGrantRetention).selector();
    let RecipeAdmission::Measured(receipt) = &mut fixture.backend.recipe.admission else { panic!() };
    receipt.recipe_id = fixture.backend.recipe.id.clone();
    receipt.selector = fixture.backend.recipe.selector.clone();
    receipt.tested_budget.max_snapshot_rows = 64;
    receipt.tested_budget.page_rows = 64;
    receipt.scope = RecipeCostScope::NativeRead(
        SourceReadExecutionScope::from_context(
            SourceReadQuestion::Mssql(MssqlQuestion::OutputGrantRetention),
            &fixture.backend.activity.source.activity_read_context().unwrap(),
        )
        .unwrap(),
    );
    if !qualified {
        fixture.backend.recipe.admission = RecipeAdmission::Unqualified;
    }
    fixture
}
/// The same wait of a request of another application, which has its own incident.
fn waiting_for_another_client() -> TelemetryRecord {
    let TelemetryRecord::Activity(mut waiting) = output_grant_original().original.record else { panic!() };
    waiting.key.session.id = "77".into();
    let (application, user) = (Some("reports".into()), Some("shop".into()));
    waiting.client = Some(culprit_model::plan::ActivityClient { application, user, host: None });
    TelemetryRecord::Activity(waiting)
}
async fn episode(runtime: &mut Runtime) -> DiagnosticEpisode {
    episodes(runtime).await.remove(0)
}
async fn episodes(runtime: &Runtime) -> Vec<DiagnosticEpisode> {
    let checkpoints = runtime.fixture.outbox.diagnostic_checkpoints(DIAGNOSTIC_CONTROLLER_VERSION, None, 8).await;
    let episodes = checkpoints.unwrap().checkpoints.into_iter().flat_map(|checkpoint| checkpoint.episodes);
    episodes.filter(|episode| matches!(episode.signal, DiagnosticSignal::ClientResultOutput { .. })).collect()
}
/// The reason why each incident has no answer to its question.
async fn reasons(runtime: &Runtime) -> Vec<DiagnosticAnalysisIssue> {
    let question = SourceReadQuestion::Mssql(MssqlQuestion::OutputGrantRetention);
    let episodes = episodes(runtime).await;
    episodes.iter().filter_map(|episode| episode.source_reads.get(question)?.state.issue().cloned()).collect()
}
#[tokio::test]
async fn an_unqualified_output_question_keeps_the_original_without_opening_another_native_source() {
    let mut runtime = Runtime::from_fixture(fixture(false).await).await;
    let before = episode(&mut runtime).await;
    assert!(matches!(
        before.source_reads.get(SourceReadQuestion::Mssql(MssqlQuestion::OutputGrantRetention)).unwrap().state,
        SourceReadStageState::Deferred { issue: DiagnosticAnalysisIssue::CostUnqualified }
    ));
    let calls = runtime.native_calls();
    assert!(!runtime.enroll().await);
    assert_eq!(runtime.native_calls(), calls);
    assert!(runtime.fixture.journal.focused_intents().await.unwrap().is_empty());
    assert_eq!(episode(&mut runtime).await.first, before.first);
}
#[tokio::test]
async fn one_output_question_uses_the_original_request_and_keeps_its_terminal_answer_without_reopening() {
    let mut runtime = Runtime::from_fixture(fixture(true).await).await;
    let before = episode(&mut runtime).await;
    let focus =
        before.source_reads.get(SourceReadQuestion::Mssql(MssqlQuestion::OutputGrantRetention)).unwrap().focus.clone();
    let execution = SourceReadExecutionScope::from_context(
        focus.question,
        &runtime.fixture.backend.activity.source.source_read_context().unwrap(),
    )
    .unwrap();
    let (source, records) = output_grant_result(&focus, &execution, OutputGrantCase::Held);
    runtime.fixture.backend.source_read_result = Some(Frame { source, records });
    assert!(runtime.enroll().await);
    let intent = runtime.fixture.journal.focused_intents().await.unwrap().remove(0);
    let DiagnosticFocus::SourceRead { focus: admitted } = &intent.focus else { panic!() };
    assert_eq!(admitted.as_ref(), &focus);
    assert_eq!(intent.focus.parent(), &before.first);
    let job = runtime.take_focus().await;
    let result = runtime.execute(&job).await;
    assert_eq!(result.event.status, CollectionStatus::Complete);
    let Outcome::FocusedComplete { result: capture } = result.outcome else { panic!() };
    runtime.finish(Outcome::FocusedComplete { result: capture.clone() }).await;
    let policies = runtime.policies();
    assert_eq!(
        analyze_pending(&mut runtime.fixture.outbox, &policies, &CancellationToken::new(), 10, None).await.unwrap(),
        1
    );
    let answered = episode(&mut runtime).await;
    assert_eq!(answered.first, before.first);
    let SourceReadStageState::Answered { answer } = &answered.source_reads.get(focus.question).unwrap().state else {
        panic!()
    };
    let SourceReadAnswer::Mssql(MssqlAnswer::OutputGrantRetention(answer)) = answer.as_ref() else { panic!() };
    assert_eq!(answer.result, capture);
    assert!(answer.subject.is_some());
    runtime.reconcile().await;
    let calls = runtime.native_calls();
    assert!(!runtime.enroll().await);
    assert_eq!(runtime.native_calls(), calls);
    assert_eq!(calls, [2; 5]);
}

/// Two incidents wait for their answer when the source refuses the first question.
async fn two_waiting_incidents(refusal: ErrorCode, asked_again: bool) {
    let expected = match refusal {
        ErrorCode::Unsupported => DiagnosticAnalysisIssue::Refused { refusal: unapproved_release() },
        ErrorCode::PermissionDenied => DiagnosticAnalysisIssue::Refused { refusal: missing_right() },
        code => {
            let stopped = Some(CollectionStop::SourceUnavailable);
            DiagnosticAnalysisIssue::SourceUnavailable { code: Some(code), stopped }
        }
    };
    let mut fixture =
        fixture_of(vec![output_grant_original().original.record, waiting_for_another_client()], true).await;
    fixture.backend.focus_refusal = Some(refusal);
    let mut runtime = Runtime::from_fixture(fixture).await;
    assert_eq!(episodes(&runtime).await.len(), 2);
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
            let hours = if refusal == ErrorCode::PermissionDenied { 1 } else { 24 };
            assert_eq!((rest.rest_hours, rest.repeated), (hours, false));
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
#[tokio::test]
async fn a_new_incident_says_permission_without_a_read_until_the_refusal_is_an_hour_old() {
    const MINUTE: std::time::Duration = std::time::Duration::from_secs(60);
    let mut fixture = fixture(true).await;
    fixture.inventory.targets[0].schedules[0].every_seconds = 50 * 60;
    fixture.backend.focus_refusal = Some(ErrorCode::PermissionDenied);
    let mut runtime = Runtime::from_fixture(fixture).await;
    let first = episode(&mut runtime).await;
    assert!(runtime.enroll().await);
    let job = runtime.take_focus().await;
    let result = runtime.execute(&job).await;
    assert!(result.event.refused_followup.is_some());
    runtime.finish(result.outcome).await;
    runtime.reconcile().await;
    let refused = runtime.started.elapsed();
    runtime.next_baseline(vec![waiting_for_another_client()]).await;
    let before = runtime.native_calls();
    assert!(!runtime.enroll().await);
    assert_eq!(runtime.native_calls(), before);
    assert!(episodes(&runtime).await.iter().any(|episode| episode.id != first.id));
    let reasons = reasons(&runtime).await;
    assert!(!reasons.is_empty() && reasons.iter().all(DiagnosticAnalysisIssue::lacks_permission), "{reasons:?}");
    runtime.started -= (refused + MINUTE * 60).saturating_sub(runtime.started.elapsed());
    assert!(runtime.enroll().await, "an hour later the question is asked once more");
}

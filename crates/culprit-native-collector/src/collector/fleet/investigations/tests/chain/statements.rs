//! The volatile lookup and the later lock read share the incident but have independent outcomes.
use super::{
    Frame, Runtime, incident, investigation_fixture, run, session, waits_behind_the_blocker, with_lock_recipe,
};
use crate::capture_fixtures::mssql_test_ext::MssqlFact;
use crate::collector::{diagnostics::analyze_pending, fleet::scheduler::Outcome};
use culprit_core::telemetry::*;
use culprit_model::{
    ErrorCode,
    error_detail::CollectionStop,
    plan::{DefinitionPayload, PayloadUnavailable},
};
use culprit_mssql::activity::blocking::statements::{BlockingStatements, SOURCE};
use culprit_mssql::dataset::MssqlDataset;
use culprit_mssql_portable::capture::MssqlFocusedRecipeKind;
use culprit_protocol::activity::{AskedChain, ChainAnswer, ChainAnswers, ChainMember};
use culprit_protocol::{DiagnosticAnalysisStatus, DiagnosticCaptureRef, DiagnosticLifecycle, SourceWorkState};
use tokio_util::sync::CancellationToken;

const STATEMENTS: &str = "fixture.blocking-statements";

pub(in crate::collector::fleet::investigations::tests) async fn both_questions() -> Runtime {
    waiting_for_lock("020000004B6C2D11").await
}

async fn waiting_for_lock(handle: &str) -> Runtime {
    let mut source = investigation_fixture().baseline_source;
    let SourceObservation::Activity { snapshot, .. } = &mut source.observation else { panic!("original poll") };
    source.partition = run(&snapshot.epoch);
    snapshot.database_writable = Some(true);
    let mut waiter = waits_behind_the_blocker();
    let TelemetryRecord::Activity(row) = &mut waiter else { panic!("waiting request") };
    row.session_context = Some(Box::new(session(&row.key, None, SessionNativeContext::Mssql)));
    row.statement_identity =
        Some(culprit_mssql::request_work::mssql_request_statement_identity(handle, 0, -1, 5).unwrap());
    row.statement = DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected };
    let mut fixture = with_lock_recipe(Frame { source, records: vec![waiter] }).await;
    let mut recipe = fixture.backend.recipe.clone();
    recipe.id = STATEMENTS.into();
    recipe.selector = RecipeSelector::Focused(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::BlockingStatements));
    let RecipeAdmission::Measured(cost) = &mut recipe.admission else { panic!("fixture measurement") };
    cost.recipe_id = recipe.id.clone();
    cost.selector = recipe.selector.clone();
    assert!(recipe.is_valid());
    fixture.backend.additional_recipes.push(recipe);
    Runtime::from_captured_fixture(fixture).await
}

pub(in crate::collector::fleet::investigations::tests) fn answer(
    focus: &ActivityRequestFocus,
    chain: &AskedChain,
) -> Frame {
    let answer = ChainAnswer {
        statement: DefinitionPayload::from_redacted_text("UPDATE items SET amount = ?".into()),
        ..ChainAnswer::about(&ChainMember::of(&focus.original))
    };
    let result = BlockingStatements {
        focus: focus.clone(),
        asked: chain.clone(),
        observed_from: "2020-01-01T12:00:02Z".into(),
        observed_until: "2020-01-01T12:00:03Z".into(),
        statements: ChainAnswers { left_out: chain.left_out, answers: vec![answer], missing: vec![] },
    };
    let snapshot = StateSnapshotDescription {
        dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::BlockingStatements)),
        observed_from: result.observed_from.clone(),
        observed_until: result.observed_until.clone(),
        records: 0,
        sources: vec![result.coverage()],
    };
    let scope = MssqlFact::BlockingStatementsScope { result: Box::new(result) };
    let source = CollectionDescription::of_read(
        focus.target.clone(),
        focus.partition.clone(),
        SOURCE,
        SourceObservation::engine_snapshot(snapshot, scope),
    );
    Frame { source, records: vec![] }
}

#[tokio::test]
async fn a_procedure_alone_goes_directly_to_the_lock_question() {
    let mut runtime = waiting_for_lock("03000500E1A3B20E").await;
    assert!(runtime.enroll().await);
    let read = runtime.take_focus().await;
    assert_eq!(read.recipe_id, runtime.fixture.backend.recipe.id);
}

async fn capture_statements(runtime: &mut Runtime) -> DiagnosticCaptureRef {
    assert!(runtime.enroll().await);
    let read = runtime.take_focus().await;
    assert_eq!(read.recipe_id, STATEMENTS);
    assert!(read.live.as_ref().unwrap().before_polls);
    let result = runtime.execute(&read).await;
    let Outcome::FocusedComplete { result: capture } = result.outcome else { panic!("statement capture failed") };
    runtime.finish(Outcome::FocusedComplete { result: capture.clone() }).await;
    runtime.reconcile().await;
    let policies = runtime.policies();
    let consumed =
        analyze_pending(&mut runtime.fixture.outbox, &policies, &CancellationToken::new(), 10, None).await.unwrap();
    assert_eq!(consumed, 1);
    capture
}

#[tokio::test]
async fn the_statement_capture_is_durable_before_the_lock_question_gets_its_turn() {
    let mut runtime = both_questions().await;
    let original = incident(&runtime).await;
    let capture = capture_statements(&mut runtime).await;
    let saved = incident(&runtime).await;
    assert_eq!(saved.first, original.first);
    assert_eq!(saved.id, original.id);
    assert_eq!(saved.analysis, DiagnosticAnalysisStatus::Pending);
    assert_eq!(saved.answers.len(), 1);
    assert_eq!(saved.answers[0].capture, capture);
    assert!(saved.has_owed_question());
    runtime.reconcile().await;
    assert!(runtime.enroll().await);
    let context = runtime.take_focus().await;
    assert_eq!(context.recipe_id, runtime.fixture.backend.recipe.id);
    assert!(context.live.is_none(), "read the remaining context at normal priority");
}

#[tokio::test]
async fn a_wait_that_ends_after_the_statement_capture_still_gets_its_first_lock_question() {
    let mut runtime = both_questions().await;
    let capture = capture_statements(&mut runtime).await;
    runtime.reconcile().await;
    let before = incident(&runtime).await;
    assert!(before.can_be_named_later && before.has_owed_question());

    runtime.baseline_after(chrono::Duration::minutes(1), vec![]).await;
    let revisions = runtime.revisions_of_last_poll().await;
    let [resolved] = revisions.as_slice() else { panic!("one wait ended") };
    let ended = &resolved.episode;
    assert_eq!(ended.id, before.id);
    assert_eq!(ended.lifecycle, DiagnosticLifecycle::Resolved);
    let [statement] = ended.answers.as_slice() else { panic!("only the statement lookup ran") };
    assert_eq!(statement.capture, capture);
    assert_eq!(ended.primary_questions(), [RecipeSelector::Focused(FocusedRecipeKind::Blocking)]);
    assert!(ended.has_owed_question(), "the SQL lookup left the lock question unanswered");

    runtime.reconcile().await;
    assert!(runtime.enroll().await);
    let context = runtime.take_focus().await;
    assert_eq!(context.recipe_id, runtime.fixture.backend.recipe.id);
    assert!(context.live.is_none());
}

#[tokio::test]
async fn a_statement_timeout_keeps_the_wait_and_does_not_consume_the_lock_question() {
    let mut runtime = both_questions().await;
    let original = incident(&runtime).await;
    assert!(runtime.enroll().await);
    let read = runtime.take_focus().await;
    assert_eq!(read.recipe_id, STATEMENTS);
    runtime.fixture.backend.focus_failure = Some(CollectionStop::TimedOut);
    let result = runtime.execute(&read).await;
    runtime.finish(result.outcome).await;
    runtime.reconcile().await;
    let saved = incident(&runtime).await;
    assert_eq!(saved.first, original.first);
    assert_eq!(saved.lifecycle, DiagnosticLifecycle::Active);
    assert!(saved.report.is_none() && saved.answers.is_empty());
    assert!(saved.has_owed_question(), "{:?}", saved.issue);
    assert!(saved.investigation_event.is_some(), "the timed out attempt has a receipt");
    assert_eq!(saved.analysis, original.analysis, "the main question has not run");
    assert!(runtime.enroll().await);
    let next = runtime.take_focus().await;
    assert_eq!(next.recipe_id, runtime.fixture.backend.recipe.id);
}

#[tokio::test]
async fn a_denied_statement_read_leaves_the_main_question_for_the_same_wait() {
    let mut runtime = both_questions().await;
    assert!(runtime.enroll().await);
    let read = runtime.take_focus().await;
    assert_eq!(read.recipe_id, STATEMENTS);
    runtime.fixture.backend.focus_refusal = Some(ErrorCode::PermissionDenied);
    let result = runtime.execute(&read).await;
    runtime.finish(result.outcome).await;
    runtime.follow_read().await;
    let [intent] = runtime.fixture.journal.focused_intents().await.unwrap().try_into().unwrap();
    assert_eq!(intent.episode_id, incident(&runtime).await.id);
    assert_eq!(intent.focus.selector(), RecipeSelector::Focused(FocusedRecipeKind::Blocking));
}

#[tokio::test]
async fn an_uncertain_stop_retains_the_original_read_and_prevents_a_second_one() {
    let mut runtime = both_questions().await;
    assert!(runtime.enroll().await);
    let read = runtime.take_focus().await;
    runtime.fixture.backend.focus_failure = Some(CollectionStop::CancellationUnconfirmed);
    let result = runtime.execute(&read).await;
    runtime.finish(result.outcome).await;
    runtime.reconcile().await;
    runtime.follow_read().await;
    let state = runtime.scheduler.focused_state(&read.key).unwrap();
    assert_eq!(state.source_work, SourceWorkState::Unconfirmed);
    assert_eq!(state.job.recipe_id, STATEMENTS);
    assert_eq!(runtime.fixture.journal.focused_intents().await.unwrap().len(), 1);
    assert_eq!(runtime.fixture.outbox.status(100, None).await.unwrap().unconfirmed_sources, 1);
}

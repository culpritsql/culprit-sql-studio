//! The lock question and the lookup of recorded SQL share the incident but have independent outcomes. Who has the lock
//! is gone with the wait, so that question goes first.
use super::{
    Frame, Runtime, incident, investigation_fixture, run, session, waits_behind_the_blocker, with_lock_recipe,
};
use crate::capture_fixtures::mssql_test_ext::MssqlFact;
use crate::collector::{
    diagnostics::analyze_pending,
    fleet::{admission_state::FocusedJob, scheduler::Outcome},
};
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
use culprit_protocol::collector_fleet::DiagnosticAnalysisIssue;
use culprit_protocol::{DiagnosticAnalysisStatus, DiagnosticCaptureRef, DiagnosticLifecycle, SourceWorkState};
use tokio_util::sync::CancellationToken;

const STATEMENTS: &str = "fixture.blocking-statements";
const LOCKS: RecipeSelector = RecipeSelector::Focused(FocusedRecipeKind::Blocking);
const SQL: RecipeSelector =
    RecipeSelector::Focused(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::BlockingStatements));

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
async fn a_procedure_alone_has_only_the_lock_question() {
    let mut runtime = waiting_for_lock("03000500E1A3B20E").await;
    deny_the_lock_question(&mut runtime).await;
    assert!(!runtime.enroll().await, "no client sent a text that could be looked up");
}

/// The incident's next question fails like the backend says, and must be the one of this recipe.
async fn fail_next(runtime: &mut Runtime, recipe: &str) -> FocusedJob {
    assert!(runtime.enroll().await);
    let read = runtime.take_focus().await;
    assert_eq!(read.recipe_id, recipe);
    assert!(read.live.as_ref().unwrap().before_polls);
    let result = runtime.execute(&read).await;
    runtime.finish(result.outcome).await;
    runtime.reconcile().await;
    let backend = &mut runtime.fixture.backend;
    (backend.focus_failure, backend.focus_refusal) = (None, None);
    read
}

async fn deny_the_lock_question(runtime: &mut Runtime) {
    let locks = runtime.fixture.backend.recipe.id.clone();
    runtime.fixture.backend.focus_refusal = Some(ErrorCode::PermissionDenied);
    fail_next(runtime, &locks).await;
}

async fn capture_statements(runtime: &mut Runtime) -> DiagnosticCaptureRef {
    assert!(runtime.enroll().await);
    let read = runtime.take_focus().await;
    assert_eq!(read.recipe_id, STATEMENTS);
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
async fn a_denied_lock_question_leaves_the_sql_for_the_same_wait_and_stays_the_reason() {
    let mut runtime = both_questions().await;
    let original = incident(&runtime).await;
    assert_eq!(original.primary_questions(), [LOCKS, SQL]);
    deny_the_lock_question(&mut runtime).await;
    let denied = incident(&runtime).await;
    assert_eq!(denied.analysis, DiagnosticAnalysisStatus::Deferred);
    let capture = capture_statements(&mut runtime).await;
    let saved = incident(&runtime).await;
    assert_eq!((&saved.id, &saved.first), (&original.id, &original.first));
    assert_eq!(saved.answers.len(), 1);
    assert_eq!(saved.answers[0].capture, capture);
    assert_eq!((saved.analysis, &saved.issue), (denied.analysis, &denied.issue), "why nobody knows who has the lock");
    assert_eq!(saved.primary_questions(), [LOCKS]);
}

#[tokio::test]
async fn a_wait_that_ends_before_anybody_asked_still_gets_both_questions() {
    let mut runtime = both_questions().await;
    let before = incident(&runtime).await;
    assert!(before.can_be_named_later);

    runtime.baseline_after(chrono::Duration::minutes(1), vec![]).await;
    let revisions = runtime.revisions_of_last_poll().await;
    let [resolved] = revisions.as_slice() else { panic!("one wait ended") };
    let ended = &resolved.episode;
    assert_eq!((&ended.id, ended.lifecycle), (&before.id, DiagnosticLifecycle::Resolved));
    assert_eq!(ended.primary_questions(), [LOCKS, SQL]);
    assert!(ended.has_owed_question());

    runtime.reconcile().await;
    let locks = runtime.fixture.backend.recipe.id.clone();
    runtime.fixture.backend.focus_failure = Some(CollectionStop::TimedOut);
    fail_next(&mut runtime, &locks).await;
    let capture = capture_statements(&mut runtime).await;
    let saved = incident(&runtime).await;
    assert_eq!(saved.lifecycle, DiagnosticLifecycle::Resolved);
    let [sql] = saved.answers.as_slice() else { panic!("only the SQL lookup had an answer") };
    assert_eq!(sql.capture, capture);
    assert!(runtime.enroll().await);
    assert_eq!(runtime.take_focus().await.recipe_id, locks, "it comes up again after the lookup");
}

/// The statement can leave the plan cache before a slow server is asked for the second time who has the lock.
#[tokio::test]
async fn a_lock_question_that_ran_out_of_time_lets_the_sql_go_first_once() {
    let mut runtime = both_questions().await;
    let locks = runtime.fixture.backend.recipe.id.clone();
    for next in [STATEMENTS, &locks] {
        runtime.fixture.backend.focus_failure = Some(CollectionStop::TimedOut);
        fail_next(&mut runtime, &locks).await;
        let slow = incident(&runtime).await;
        assert_eq!(slow.analysis, DiagnosticAnalysisStatus::Deferred);
        let has_failed = matches!(&slow.issue, Some(DiagnosticAnalysisIssue::SourceUnavailable { .. }));
        assert!(has_failed, "{:?}", slow.issue);
        if next == STATEMENTS {
            runtime.fixture.backend.focus_failure = Some(CollectionStop::TimedOut);
            fail_next(&mut runtime, STATEMENTS).await;
            assert_eq!(
                incident(&runtime).await.issue,
                slow.issue,
                "the incident says why nobody knows who has the lock"
            );
        }
    }
    assert!(!runtime.enroll().await, "the question about the lock keeps its place now");
    assert_eq!(runtime.take_focus().await.recipe_id, locks);
}

#[tokio::test]
async fn a_statement_timeout_keeps_the_wait_and_what_the_lock_question_came_to() {
    let mut runtime = both_questions().await;
    deny_the_lock_question(&mut runtime).await;
    let denied = incident(&runtime).await;
    runtime.fixture.backend.focus_failure = Some(CollectionStop::TimedOut);
    fail_next(&mut runtime, STATEMENTS).await;
    let saved = incident(&runtime).await;
    assert_eq!((&saved.first, saved.lifecycle), (&denied.first, DiagnosticLifecycle::Active));
    assert!(saved.report.is_none() && saved.answers.is_empty());
    assert!(saved.has_owed_question(), "{:?}", saved.issue);
    assert!(saved.investigation_event.is_some(), "the timed out attempt has a receipt");
    assert_ne!(saved.investigation_event, denied.investigation_event, "and one of its own");
    assert_eq!((saved.analysis, &saved.issue), (denied.analysis, &denied.issue));
}

#[tokio::test]
async fn an_uncertain_stop_retains_the_original_read_and_prevents_a_second_one() {
    let mut runtime = both_questions().await;
    deny_the_lock_question(&mut runtime).await;
    runtime.fixture.backend.focus_failure = Some(CollectionStop::CancellationUnconfirmed);
    let read = fail_next(&mut runtime, STATEMENTS).await;
    runtime.follow_read().await;
    let state = runtime.scheduler.focused_state(&read.key).unwrap();
    assert_eq!(state.source_work, SourceWorkState::Unconfirmed);
    assert_eq!(state.job.recipe_id, STATEMENTS);
    assert_eq!(runtime.fixture.journal.focused_intents().await.unwrap().len(), 1);
    assert_eq!(runtime.fixture.outbox.status(100, None).await.unwrap().unconfirmed_sources, 1);
}

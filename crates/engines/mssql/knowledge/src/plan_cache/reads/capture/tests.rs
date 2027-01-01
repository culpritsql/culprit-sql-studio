//! What a capture of the plan cache says about the server that it asked.
use super::*;
use crate::{
    activity::reads::held::database_context::fixture::row_without_a_start,
    local_source::fixture::{azure_platform, local_owner, local_replies},
    plan_cache::reads::{
        cached_runtime::CachedRuntime,
        statement_plans::fixture::{locator, ran},
    },
    plan_cache::runtime::CachedStatementLocator,
    row::{Val, replace},
    session::{
        StreamDeclaration as _,
        scripted::{FakeRead, refusal},
    },
};
use culprit_model::{ErrorCode, UnplacedAnswer};
use culprit_protocol::{LocalResourceReadScope, NativeReadContext, source_read::SameAs, text_query::ReadBinding};

const AT: &str = "2020-01-01T06:00:00Z";

/// A capture of this database that has all of its rows, before the server says again who it is.
fn before_the_recheck<D: CacheRecipe>(
    recipe: D,
    focus: Option<CacheFocus>,
    owner: Context,
    layout: Option<D::Layout>,
) -> CacheCapture<D> {
    let target = owner.completed(&owner).unwrap().target;
    let mut capture = CacheCapture::new(recipe, CollectionBudget::default(), focus, "fixture.invalid".into(), 1433);
    capture.observed = Some(ObservedCache {
        owner,
        scope: CensusScope::Database,
        target,
        layout,
        unread_counts: vec![],
        goes_on: false,
        twins: Twins::default(),
    });
    capture
}

/// Whether the capture has the server with the role of the database, which only some reads can say in their rows.
async fn names_its_server<D: CacheRecipe>(recipe: D, selected: Option<CacheSelection>) -> bool {
    let owner = local_owner(AT).await;
    let context = owner.completed(&owner).unwrap();
    let focus = selected
        .map(|selected| CacheFocus { selected, owner: LocalResourceReadScope::from_context(&context).unwrap().into() });
    let capture = before_the_recheck(recipe, focus, owner, None);
    let checked = capture.recheck(&mut FakeRead::new(local_replies(AT))).await.unwrap();
    if let Some(execution) = &checked.execution {
        assert_eq!(**execution, context);
    }
    checked.execution.is_some()
}

#[tokio::test]
async fn a_capture_names_its_server_for_a_question_and_when_its_rows_need_the_role() {
    assert!(names_its_server(CachedRuntime, None).await);
    assert!(!names_its_server(statement_plans::StatementPlans, None).await);
    let one = CacheSelection::Statements(vec![locator()]);
    assert!(names_its_server(statement_plans::StatementPlans, Some(one)).await);
}

/// The cache ends with the process. If the server hides its start, an answer counts only if the connection was there before
/// the report that the question is about, and then nothing of it is missing.
#[tokio::test]
async fn an_answer_from_the_cache_counts_only_if_the_server_was_already_running_at_the_report() {
    let answer = |login: &'static str| async move {
        let says = |at: &str| Ok(vec![row_without_a_start(at, login)]);
        // The finished runs of the statement come between the two answers about the server.
        let finished = Ok(vec![ran(0)]);
        let mut io = FakeRead::new(vec![Ok(vec![azure_platform()]), says(AT), finished, says("2020-01-01T06:00:01Z")]);
        let owner = Context::read(&mut io, "fixture.invalid", 1433).await.unwrap();
        let read = owner.completed(&owner).unwrap();
        let asked = LocalResourceReadScope::for_question(SameAs::Run, &read).unwrap();
        let focus = CacheFocus { selected: CacheSelection::Statements(vec![locator()]), owner: asked.into() };
        let recipe = statement_plans::StatementPlans;
        let layout = recipe.layout(&mut io, &CollectionBudget::default(), Some(&focus.selected)).await.unwrap();
        before_the_recheck(recipe, Some(focus), owner, layout).recheck(&mut io).await
    };
    let scope = answer("2020-01-01T05:59:59").await.unwrap().scopes.pop().unwrap();
    assert!(scope.is_whole(), "every row of the run that the question is about");
    assert!(matches!(scope, SnapshotScope::Available { hidden_start: Some(_), .. }));
    let dropped = answer("2020-01-01T06:00:00.5").await.err().unwrap();
    let why = dropped.diagnostic().and_then(|said| said.refusal.clone()).unwrap();
    assert_eq!(why.labels(), ("unproven-run", "##MS_ServerStateReader##".to_owned()));
}

/// It would answer that it doesn't have the statement, and that would be wrong.
#[tokio::test]
async fn a_database_is_never_asked_for_a_statement_of_another_one() {
    let owner = local_owner(AT).await;
    let read = owner.completed(&owner).unwrap();
    for (database_id, goes_on) in [(owner.database_id, true), (owner.database_id + 1, false)] {
        let statement = CachedStatementLocator { database_id, ..locator() };
        let focus = CacheFocus {
            selected: CacheSelection::Statements(vec![statement]),
            owner: LocalResourceReadScope::for_question(SameAs::Run, &read).unwrap().into(),
        };
        let (recipe, host) = (statement_plans::StatementPlans, "fixture.invalid".into());
        let mut capture = CacheCapture::new(recipe, CollectionBudget::default(), Some(focus), host, 1433);
        let mut answers = local_replies(AT);
        let who_it_is = answers.len() as u32;
        answers.push(Err(refusal(ErrorCode::PermissionDenied, 300)));
        let mut reader = FakeRead::new(answers);
        assert!(capture.describe(&mut reader).await.is_err());
        assert_eq!(reader.queries(), who_it_is + u32::from(goes_on), "{database_id}");
    }
}

/// Without the right to see the whole server, the cache only shows the statements of this login. A right that somebody
/// took away or gave during the read can have hidden some of the rows.
#[tokio::test]
async fn a_capture_names_the_right_that_it_lacked_before_or_after_its_rows() {
    for (before, after, has_all) in [(1, 1, true), (0, 1, false), (1, 0, false), (0, 0, false)] {
        let answers = |database_wide| {
            let mut answers = local_replies(AT);
            let who_it_is = answers.pop().unwrap().unwrap().remove(0);
            answers.push(Ok(vec![replace(&who_it_is, &[("database_wide", Val::Int(database_wide))])]));
            FakeRead::new(answers)
        };
        let owner = Context::read(&mut answers(before), "fixture.invalid", 1433).await.unwrap();
        let asked = LocalResourceReadScope::from_context(&owner.completed(&owner).unwrap()).unwrap();
        let focus = CacheFocus { selected: CacheSelection::Statements(vec![locator()]), owner: asked.into() };
        let (recipe, budget) = (statement_plans::StatementPlans, CollectionBudget::default());
        let mut finished = FakeRead::new(vec![Ok(vec![ran(0)])]);
        let layout = recipe.layout(&mut finished, &budget, Some(&focus.selected)).await.unwrap();
        let checked = before_the_recheck(recipe, Some(focus), owner, layout).recheck(&mut answers(after)).await;
        let scope = checked.unwrap().scopes.pop().unwrap();
        let SnapshotScope::Available { failure, .. } = scope else { panic!("the cache has the statement") };
        assert_eq!(failure.is_none(), has_all, "{before} and then {after}");
    }
}

/// An approval for a server that is another one by now.
struct ForAnotherServer;
impl ReadBinding for ForAnotherServer {
    fn ensure_active(&self) -> Result<()> {
        Ok(())
    }
    fn check_connection(&self, _: Option<u64>) -> Result<()> {
        Ok(())
    }
    fn bind_server(&self, _: &NativeReadContext, _: Option<&UnplacedAnswer>, _: Option<u64>) -> Result<()> {
        Err(CollectionStop::SourceChanged.error())
    }
    fn verify_server(&self, _: &NativeReadContext, _: Option<&UnplacedAnswer>, _: Option<u64>) -> Result<()> {
        Err(CollectionStop::SourceChanged.error())
    }
}

/// The approval of a question is for one server, so it hears who answers before the cache is read.
#[tokio::test]
async fn a_question_with_an_approval_for_another_server_never_comes_to_the_cache() {
    let owner = local_owner(AT).await;
    let asked = LocalResourceReadScope::from_context(&owner.completed(&owner).unwrap()).unwrap();
    let question = CacheFocus { selected: CacheSelection::Statements(vec![locator()]), owner: asked.into() };
    for (focus, goes_on) in [(Some(question), false), (None, true)] {
        let (recipe, host) = (statement_plans::StatementPlans, "fixture.invalid".into());
        let mut capture = CacheCapture::new(recipe, CollectionBudget::default(), focus, host, 1433);
        let mut answers = local_replies(AT);
        let who_it_is = answers.len() as u32;
        answers.push(Err(refusal(ErrorCode::PermissionDenied, 300)));
        let mut reader = FakeRead::new(answers).with_binding(ForAnotherServer);
        assert!(capture.describe(&mut reader).await.is_err());
        assert_eq!(reader.queries(), who_it_is + u32::from(goes_on));
    }
}

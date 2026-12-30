//! What a capture of the plan cache says about the server that it asked.
use super::*;
use crate::{
    local_source::fixture::{local_owner, local_replies},
    plan_cache::reads::{cached_runtime::CachedRuntime, statement_plans::fixture::locator},
    session::{StreamDeclaration as _, scripted::FakeRead},
};
use culprit_protocol::LocalResourceReadScope;

const AT: &str = "2020-01-01T06:00:00Z";

/// Whether the capture has the server with the role of the database, which only some reads can say in their rows.
async fn names_its_server<D: CacheRecipe>(recipe: D, selected: Option<CacheSelection>) -> bool {
    let owner = local_owner(AT).await;
    let context = owner.completed(&owner).unwrap();
    let focus = selected
        .map(|selected| CacheFocus { selected, owner: LocalResourceReadScope::from_context(&context).unwrap() });
    let mut capture = CacheCapture::new(recipe, CollectionBudget::default(), focus, "fixture.invalid".into(), 1433);
    capture.observed =
        Some(ObservedCache { owner, layout: None, unread_counts: vec![], goes_on: false, twins: Twins::default() });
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

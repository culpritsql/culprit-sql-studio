use super::*;
use crate::resources::test_support::FakeRead;
use culprit_mssql_knowledge::activity::reads::held::blocking::metadata_locks::fixture::{endpoint, entries, replies};
use culprit_protocol::SourceShutdown;

#[tokio::test]
async fn the_original_caller_allowance_still_pays_setup_and_cannot_skip_the_last_native_guard() {
    let lookup = culprit_mssql_knowledge::activity::reads::held::blocking::fixture::native_lookup().await;
    let budget = CollectionBudget { max_queries: 11, ..Default::default() };
    let allowed = crate::read::ReadSession::budget_after_setup(budget.clone()).unwrap().max_queries;
    let io = FakeRead::new(replies(endpoint(entries()), endpoint(entries()))).with_query_limit(allowed);
    let mut current = ActivityReader::new(
        io,
        crate::activity::ReadOptions { budget, identity: crate::activity::IdentityDetail::Endpoint },
        "fixture.invalid".into(),
        1433,
    );
    let error = current.capture_focused_blocking_with_profile(&lookup, None).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::QueryLimit);
    assert_eq!(current.query_count(), 10);
    assert_eq!(current.close().await, SourceShutdown::Quiescent);
}

#[test]
fn the_actual_read_session_focused_capture_future_and_output_have_bounded_inline_storage_without_starting_work() {
    fn storage<A, F: std::future::Future>(_: impl FnOnce(A) -> F) -> (usize, usize) {
        (std::mem::size_of::<F>(), std::mem::size_of::<F::Output>())
    }
    let (future, output) = storage(
        |(reader, lookup): (&'static mut ActivityReader<crate::read::ReadSession>, &'static BlockingLookup)| {
            reader.capture_focused_blocking_with_profile(lookup, None)
        },
    );
    assert!(future <= 64 * 1024, "actual held selected source future {future}");
    assert!(output <= 16 * 1024, "actual source output {output}");
}

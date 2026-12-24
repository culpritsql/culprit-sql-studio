use super::*;
use crate::resources::test_support::FakeRead;
use culprit_mssql_knowledge::query_store::reads::reader::fixture::{observe, original, profile_replies};

#[tokio::test]
async fn cancellation_interrupts_only_the_borrowed_read_and_the_same_owner_is_closed_before_return() {
    let cancellation = CancellationToken::new();
    let native = original();
    let mut owner = FakeRead::new(profile_replies()).pause_on_query(4);
    let mut points = culprit_mssql_knowledge::query_store::reads::reader::fixture::Observations::default();
    let result = {
        let work = until_cancelled(&cancellation, observe(&mut owner, &native, "fixture", &mut points));
        tokio::pin!(work);
        tokio::select! {biased;result=&mut work=>panic!("paused native fixture ended unexpectedly: {result:?}"),_ = tokio::task::yield_now()=>()}
        cancellation.cancel();
        work.await
    };
    assert_eq!(result.unwrap_err().detail, CollectionStop::Cancelled.error().detail);
    assert_eq!(owner.calls.len(), 4);
    assert_eq!(owner.close().await, SourceShutdown::Quiescent);
    assert_eq!(owner.closed, 1);
    assert!(points.before.is_some() && points.after.is_none());
}

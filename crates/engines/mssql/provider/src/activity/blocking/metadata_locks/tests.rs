use super::*;
use crate::resources::test_support::FakeRead;
use culprit_mssql_knowledge::activity::reads::held::blocking::metadata_locks::fixture::{endpoint, entries, replies};
use culprit_protocol::SourceShutdown;

#[tokio::test]
async fn the_original_caller_allowance_still_pays_setup_and_cannot_skip_the_last_native_guard() {
    let lookup = culprit_mssql_knowledge::activity::reads::held::blocking::fixture::native_lookup().await;
    use culprit_protocol::activity::{AnswerPart, MissingPart, MissingReason};
    // Setup, census and final source proof are essential. Text and both lock lists then spend the remaining allowance.
    for total in 10..=14 {
        let budget = CollectionBudget { max_queries: total, ..Default::default() };
        let allowed = crate::read::ReadSession::budget_after_setup(budget.clone()).unwrap().max_queries;
        let io = FakeRead::new(replies(endpoint(entries()), endpoint(entries()))).with_query_limit(allowed);
        let mut current = ActivityReader::new(
            io,
            crate::activity::ReadOptions { budget, identity: crate::activity::IdentityDetail::Endpoint },
            "fixture.invalid".into(),
            1433,
        );
        let observed = current.capture_focused_blocking_with_profile(&lookup, None).await;
        if total < 11 {
            assert_eq!(CollectionStop::from_error(&observed.err().unwrap()), CollectionStop::QueryLimit);
        } else {
            let read = observed.unwrap();
            let missing = |part| read.missing.contains(&MissingPart { part, reason: MissingReason::LimitReached });
            assert_eq!(missing(AnswerPart::Statements), total == 11);
            assert_eq!(missing(AnswerPart::Locks), total < 14);
            assert_eq!(read.frame.rows.iter().any(|point| point.statement.is_available()), total >= 12);
            assert_eq!(read.frame.rows.len(), 3);
        }
        assert_eq!(current.query_count(), allowed);
        assert_eq!(current.close().await, SourceShutdown::Quiescent);
    }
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

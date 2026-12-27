//! What a batch with several results answers, on a scripted SQL Server socket.
use super::refusal_tests::{AT_ONCE, NEVER, Reply, answer, read, session};
use super::*;
use crate::{
    interactive_tests::{column, row},
    scripted_tds::{DONE, rejection},
};
use culprit_model::error::DatabaseCode;
use culprit_protocol::SourceShutdown;
use std::sync::atomic::Ordering;
use tokio::sync::Notify;

/// How many rows each result of the batch has. An empty one is an answer too.
const RESULTS: [usize; 4] = [1, 0, 2, 1];

/// One result, after which more of the batch follows.
fn result(rows: usize) -> Vec<u8> {
    let mut answer = answer(rows);
    let more = answer.len() - DONE.len() + 1;
    answer[more] |= 1;
    answer
}

/// The first results of the batch, without its end.
fn first_results(count: usize) -> Vec<u8> {
    RESULTS[..count].iter().flat_map(|&rows| result(rows)).collect()
}

/// The end of a batch whose last statement returned nothing.
fn ended(answered: Vec<u8>) -> Vec<u8> {
    [answered, DONE.to_vec()].concat()
}

async fn batch(reader: &mut ReadSession, row_limits: [usize; 4]) -> ReadResult<[usize; 4]> {
    let asked = culprit_mssql_knowledge::session::results(reader, "SELECT scripted_batch", vec![], row_limits).await;
    asked.map(|results| results.map(|rows| rows.len()))
}

#[tokio::test]
async fn each_result_of_a_batch_comes_at_its_place_and_an_empty_one_too() {
    let replies = vec![Reply::Whole(ended(first_results(4))), Reply::Whole(answer(1))];
    let (mut reader, _, _) = session(replies, AT_ONCE).await;
    assert_eq!(batch(&mut reader, [1, 1, 2, 1]).await.unwrap(), RESULTS);
    assert_eq!(reader.queries(), 1, "it is one statement for the server");
    assert_eq!(read(&mut reader, 1).await.unwrap(), 1, "the session goes on");
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

/// The rows that arrived before the break are the same as those of a whole answer. The reader must not get them.
#[tokio::test]
async fn a_batch_that_breaks_after_any_of_its_results_gives_none_of_them() {
    for count in 0..RESULTS.len() {
        // The batch ends early, and SQL Server reports no error.
        let (mut reader, _, _) = session(vec![Reply::Whole(ended(first_results(count)))], AT_ONCE).await;
        let missing = batch(&mut reader, RESULTS.map(|rows| rows.max(1))).await.unwrap_err();
        assert_eq!(missing.stop(), Some(CollectionStop::InvalidPage), "{count}: {missing:?}");
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);

        // SQL Server refuses the next statement.
        let refused = [first_results(count), rejection(300, "scripted refusal")].concat();
        let (mut reader, _, _) = session(vec![Reply::Whole(refused), Reply::Whole(answer(1))], AT_ONCE).await;
        let ReadError::Source(refusal) = batch(&mut reader, RESULTS.map(|rows| rows.max(1))).await.unwrap_err() else {
            panic!("{count}: the server's own answer")
        };
        assert_eq!(refusal.diagnostic().unwrap().native_code(), Some(DatabaseCode::Number(300)), "{count}");
        assert_eq!(read(&mut reader, 1).await.unwrap(), 1, "{count}: a refusal leaves the session");
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);

        // The connection closes, once between two results and once within the next one.
        for next in [vec![], [column("id"), row("7")].concat()] {
            let (mut reader, _, _) = session(vec![Reply::CutOff([first_results(count), next].concat())], NEVER).await;
            let lost = batch(&mut reader, RESULTS.map(|rows| rows.max(1))).await.unwrap_err();
            assert!(lost.is_unconfirmed(), "{count}: {lost:?}");
            assert_eq!(reader.close().await, SourceShutdown::Unconfirmed);
        }

        // The time of the read is over before the next result.
        let started = if count == 0 { Reply::Never } else { Reply::Unfinished(first_results(count)) };
        let (mut reader, _, server) = session(vec![Reply::Whole(answer(1)), started], AT_ONCE).await;
        read(&mut reader, 1).await.unwrap();
        let budget = CollectionBudget { total_timeout_ms: 300, ..Default::default() };
        reader.time = culprit_read::ReadTime::new(&budget, reader.pool.sessions.clone());
        let late = batch(&mut reader, RESULTS.map(|rows| rows.max(1))).await.unwrap_err();
        assert_eq!(late.stop(), Some(CollectionStop::TimedOut), "{count}");
        assert_eq!(server.stops.load(Ordering::SeqCst), 1, "{count}");
    }
}

#[tokio::test]
async fn a_result_too_many_or_a_row_too_many_ends_the_batch() {
    let whole = || vec![Reply::Whole(ended([first_results(4), result(0)].concat()))];
    let (mut reader, _, _) = session(whole(), AT_ONCE).await;
    let error = batch(&mut reader, [2; 4]).await.unwrap_err();
    assert_eq!(error.stop(), Some(CollectionStop::InvalidPage));
    // The third result has two rows, and the others would leave it room.
    let (mut reader, _, _) = session(vec![Reply::Whole(ended(first_results(4)))], AT_ONCE).await;
    let error = batch(&mut reader, [9, 9, 1, 9]).await.unwrap_err();
    assert_eq!(error.stop(), Some(CollectionStop::RowLimit));
}

#[tokio::test]
async fn each_result_spends_the_remaining_byte_allowance_of_the_same_page() {
    // All four rows of the batch are a one-byte string.
    for cap in [3, 4] {
        let (mut reader, _, _) = session(vec![Reply::Whole(ended(first_results(4)))], AT_ONCE).await;
        reader.budget.page_bytes = cap;
        let result = batch(&mut reader, [2; 4]).await;
        if cap == 4 {
            assert_eq!(result.unwrap(), RESULTS);
        } else {
            assert_eq!(result.unwrap_err().stop(), Some(CollectionStop::ByteLimit));
        }
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn the_statement_timeout_covers_the_whole_batch() {
    for statements in [false, true] {
        let (sent, end) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
        let answered = if statements { result(1) } else { first_results(4) };
        let held = Reply::Held { first: vec![], second: answered, sent, end: end.clone() };
        let (mut reader, _, _) = session(vec![held], AT_ONCE).await;
        reader.budget.statement_timeout_ms = 200;
        let asked = async {
            if statements {
                return read(&mut reader, 9).await.map(|_| RESULTS).map_err(|error| error.stop());
            }
            batch(&mut reader, [2; 4]).await.map_err(|error| error.stop())
        };
        let free_worker = async {
            tokio::time::sleep(Duration::from_millis(600)).await;
            end.notify_one();
        };
        assert_eq!(tokio::join!(asked, free_worker).0, Err(Some(CollectionStop::TimedOut)));
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}

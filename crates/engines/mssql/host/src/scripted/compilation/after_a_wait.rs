//! After a request waited to be compiled, the collector asks which queries needed the most memory to compile. The rows
//! go the whole way here: from the server's pages to the answer that the incident explains.
use super::{selected::stored_answer, *};
use culprit_core::telemetry::MssqlAnswer;
use culprit_model::{Result, coverage::SourceState, error::SourceRefusal};
use culprit_mssql::source_read::recent_compilations::RecentCompilationsAnswer;
use culprit_read::ReadBatch;

/// Query Store recorded so many queries in the last hour. The server sends what the statement and its limit allow.
async fn answer(recorded: i64, query_store: &'static str) -> Result<RecentCompilationsAnswer> {
    let rows = (1..=recorded.min(21))
        .map(|id| {
            let memory = Val::Int(1_000_000 - id);
            replace(&compilation::row(), &[("query_id", Val::Int(id)), ("last_compile_memory_kb", memory)])
        })
        .collect();
    let batches = vec![Ok(ReadBatch { rows, complete: true })];
    let original = original_wait();
    let request = request();
    let (mut source, trace) = bind(Script { batches, query_store, ..Default::default() }, &request);
    let initial = source.describe().await.unwrap();
    let CollectionRead::Page { records, next_cursor } =
        source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap()
    else {
        panic!("one page")
    };
    assert!(next_cursor.is_none());
    let call = &trace.calls()[5];
    assert_eq!((call.sql.as_str(), call.limit), (compilation::heaviest_sql().as_str(), 21));
    assert!(call.parameters.is_empty());
    let finished = source.finish().await;
    if finished.is_err() {
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
    let completed = initial.completed(finished?).unwrap().unwrap();
    completed.matches_request(&request).unwrap();
    assert_eq!(source.query_count(), 9);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    match stored_answer((&original.source, &original.row), &request, &completed, records) {
        MssqlAnswer::RecentCompilations(answer) => Ok(*answer),
        _ => panic!("the compile history of the last hour"),
    }
}

#[tokio::test]
async fn a_compile_wait_is_answered_however_many_queries_were_compiled() {
    for (recorded, queries, state) in
        [(1, 1, SourceState::Collected), (20, 20, SourceState::Collected), (257, 20, SourceState::Partial)]
    {
        let answer = answer(recorded, "READ_WRITE").await.unwrap();
        assert_eq!((answer.queries, answer.source_state), (queries, state), "{recorded}");
        assert_eq!(answer.heaviest[0].counters.identity.query_id, "1");
    }
}

#[tokio::test]
async fn an_hour_without_a_compilation_differs_from_an_hour_that_was_not_recorded() {
    for (query_store, state) in [("READ_WRITE", SourceState::Empty), ("ERROR", SourceState::Unavailable)] {
        let answer = answer(0, query_store).await.unwrap();
        assert_eq!((answer.queries, answer.source_state), (0, state), "{query_store}");
    }
    for (query_store, setting) in [("READ_ONLY", "QUERY_STORE (OPERATION_MODE = READ_WRITE)"), ("OFF", "QUERY_STORE")] {
        let refused = answer(0, query_store).await.unwrap_err();
        let refusal = refused.diagnostic().and_then(|cause| cause.refusal.clone());
        assert_eq!(refusal, Some(SourceRefusal::switched_off(setting)));
    }
}

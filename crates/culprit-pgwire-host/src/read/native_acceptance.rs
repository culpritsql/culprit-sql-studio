//! Existing native driver acceptance assertions shared by nonce-owned fixture entry points only.
use super::*;
use culprit_model::ErrorCode;
use culprit_protocol::text_query::MeteredQuery as _;

/// The answer of a statement that never ends by itself comes after this limit of the server. Returns how long it took.
async fn runs_out_of_time(reader: &mut ReadSession, sql: &str, limit: Duration) -> Duration {
    let started = Instant::now();
    let error = reader.query(sql, 1).await.err().unwrap();
    let took = started.elapsed();
    println!("the answer came {:?} after the server's limit of {limit:?}", took.saturating_sub(limit));
    assert!(error.code == ErrorCode::Timeout || CollectionStop::from_error(&error) == CollectionStop::TimedOut);
    assert!(took >= limit, "something else ended it");
    took
}

pub async fn timeout_confirmed(connector: &Connector) -> ClientReadMetrics {
    // The error has to come within a tenth of the limit. Of 31,576 on servers with a lot of work, the latest came after 67 ms.
    const SHORTER: Duration = Duration::from_secs(2);
    // The session may get ready later than that, and it still has to show which of the two limits it has.
    const LIMIT: Duration = Duration::from_secs(5);
    let mut reader = ReadSession::new(
        connector.clone(),
        CollectionBudget {
            statement_timeout_ms: LIMIT.as_millis() as u32,
            // A busy server can take seconds for the login alone.
            total_timeout_ms: 30_000,
            ..Default::default()
        },
    );
    let started = Instant::now();
    reader.initialize().await.unwrap();
    println!("the login and the setup of its session took {:?}", started.elapsed());
    runs_out_of_time(&mut reader, "SELECT pg_catalog.pg_sleep(30)", LIMIT).await;
    // The server ended it at its own limit, so the same session answers the next statement.
    assert_eq!(reader.connection_generation(), Some(1));
    assert_eq!(reader.query("SELECT 1", 1).await.unwrap().len(), 1);
    assert_eq!(reader.connection_generation(), Some(1));
    // A read may give the server a shorter limit for the rest of its session.
    reader.query("SELECT pg_catalog.set_config('statement_timeout', '2s', false)", 1).await.unwrap();
    culprit_protocol::text_query::TimedQuery::server_stops_after(&mut reader, SHORTER);
    let took = runs_out_of_time(&mut reader, "SELECT pg_catalog.pg_sleep(30) AS shorter", SHORTER).await;
    assert!(
        SHORTER + culprit_pgwire::READY_AFTER_ERROR < LIMIT && took < LIMIT,
        "the server still has its first limit"
    );
    assert_eq!(reader.connection_generation(), Some(1));
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    let metrics = reader.metrics().unwrap();
    assert!(metrics.is_valid() && !metrics.has_unconfirmed_work());
    assert_eq!(metrics.active_tasks, 0);
    assert_eq!(reader.queries(), 5);
    assert_eq!(metrics.templates.iter().map(|metric| metric.timeouts).sum::<u32>(), 2);
    metrics
}
pub async fn dropped_caller_confirmed(connector: &Connector) -> ClientReadMetrics {
    let mut reader = ReadSession::new(
        connector.clone(),
        CollectionBudget { statement_timeout_ms: 10000, total_timeout_ms: 30000, ..Default::default() },
    );
    reader.query("SELECT 1", 1).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(100), reader.query("SELECT pg_catalog.pg_sleep(30)", 1))
            .await
            .is_err()
    );
    let dispatched = reader.queries();
    let error = reader.query("SELECT 42", 1).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::CancellationUnconfirmed);
    assert_eq!(reader.queries(), dispatched, "an unsettled caller cannot start a replacement task");
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    let metrics = reader.metrics().unwrap();
    assert!(metrics.is_valid() && !metrics.has_unconfirmed_work());
    assert_eq!(metrics.active_tasks, 0);
    assert_eq!(reader.queries(), 3);
    assert_eq!(metrics.templates.iter().map(|metric| metric.cancellations).sum::<u32>(), 1);
    assert!(!reader.fence.is_uncertain());
    metrics
}

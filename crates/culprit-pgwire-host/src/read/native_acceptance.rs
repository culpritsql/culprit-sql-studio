//! Existing native driver acceptance assertions shared by nonce-owned fixture entry points only.
use super::*;
use culprit_model::ErrorCode;
use culprit_protocol::text_query::MeteredQuery as _;

pub async fn timeout_confirmed(connector: &Connector) -> ClientReadMetrics {
    let mut reader = ReadSession::new(
        connector.clone(),
        CollectionBudget { statement_timeout_ms: 2000, total_timeout_ms: 10000, ..Default::default() },
    );
    let started = Instant::now();
    let error = reader.query("SELECT pg_catalog.pg_sleep(30)", 1).await.err().unwrap();
    assert!(error.code == ErrorCode::Timeout || CollectionStop::from_error(&error) == CollectionStop::TimedOut);
    assert!(started.elapsed() < Duration::from_secs(8));
    // The server ended it at its own limit, so the same session answers the next statement.
    assert_eq!(reader.connection_generation(), Some(1));
    assert_eq!(reader.query("SELECT 1", 1).await.unwrap().len(), 1);
    assert_eq!(reader.connection_generation(), Some(1));
    // A read may give the server a shorter limit for the rest of its session.
    reader.query("SELECT pg_catalog.set_config('statement_timeout', '1s', false)", 1).await.unwrap();
    culprit_protocol::text_query::TimedQuery::server_stops_after(&mut reader, Duration::from_secs(1));
    let started = Instant::now();
    let error = reader.query("SELECT pg_catalog.pg_sleep(30) AS shorter", 1).await.err().unwrap();
    assert!(error.code == ErrorCode::Timeout || CollectionStop::from_error(&error) == CollectionStop::TimedOut);
    assert!(started.elapsed() < Duration::from_secs(2));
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

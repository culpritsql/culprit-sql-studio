use super::*;
use crate::{native::scheduled_events::test_support::*, read::test_support::Read};
use culprit_mysql_knowledge::{jobs::event_budget as bounded_budget, reads::capture::database::ScheduledEvents};
use culprit_protocol::{CollectionReadFields, CollectionStop};
use culprit_read::FrozenStream;

use culprit_protocol::connection::ConnectionSpec;
pub(crate) fn connector() -> std::sync::Arc<Connector> {
    std::sync::Arc::new(
        Connector::new(&ConnectionSpec {
            engine: Some(culprit_mysql_knowledge::ID),
            host: "127.0.0.1".into(),
            port: Some(1),
            database: Some("shop".into()),
            user: Some("unused".into()),
            password: Some("unused".into()),
            ..Default::default()
        })
        .unwrap(),
    )
}
fn budget() -> CollectionBudget {
    bounded_budget(&CollectionBudget { page_rows: 1, ..Default::default() })
}
fn reader() -> Reader<Read, ScheduledEvents> {
    let mut rows = replies(vec![event("first"), event("second")]);
    rows.extend(context("2026-11-20T12:00:03Z", None));
    Reader {
        query: ScheduledEvents,
        io: Read::with(rows).with_query_budget(budget().max_queries, 7).with_native_phases(),
        connector: connector(),
        context: None,
        budget: budget(),
    }
}
#[tokio::test]
async fn actual_event_source_constructor_is_idle_and_frozen_pages_keep_one_original_native_owner() {
    let mut original = source(connector(), ScheduledEvents, &budget());
    assert_eq!(original.query_count(), 0);
    assert_eq!(original.close().await, SourceShutdown::Quiescent);
    let mut reader = reader();
    let FrozenCapture::ScheduledEvents(events) = reader.observe().await.unwrap() else {
        panic!("scheduled event capture")
    };
    assert!(events.is_valid());
    assert_eq!(events.observations.len(), 2);
    assert_eq!(reader.query_count(), 19);
    let mut buffer = FrozenStream::new(events.observations);
    let CollectionReadFields::Page { records, next_cursor: Some(cursor) } = buffer.page(None, &budget()).unwrap()
    else {
        panic!("first scheduled event page")
    };
    assert_eq!(records.len(), 1);
    assert!(matches!(
        buffer.page(Some(&cursor), &budget()).unwrap(),
        CollectionReadFields::Page { records, next_cursor: None } if records.len() == 1
    ));
    assert_eq!(reader.query_count(), 19);
    assert!(reader.verify().await.unwrap());
    assert_eq!(reader.query_count(), 23);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}
#[tokio::test]
async fn final_original_owner_verification_honors_prepare_execute_setup_budget_and_changed_connection() {
    let mut reader = reader();
    reader.budget.max_queries = 22;
    reader.io = reader.io.with_query_budget(22, 7);
    assert!(reader.observe().await.is_ok());
    assert_eq!(CollectionStop::from_error(&reader.verify().await.unwrap_err()), CollectionStop::QueryLimit);
    assert_eq!(reader.query_count(), 22);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    let mut reader = self::reader();
    let mut rows = replies(vec![event("one")]);
    // What the login may do is only known of the first connection.
    let mut changed = context("2026-11-20T12:00:03Z", Some("SELECT, EVENT"));
    let original = changed.remove(0).unwrap().remove(0);
    changed.insert(0, Ok(vec![original.with_fields(&[("connection_id", crate::rows::Value::UInt(56))])]));
    rows.extend(changed);
    reader.io = Read::with(rows);
    assert!(reader.observe().await.is_ok());
    assert!(!reader.verify().await.unwrap());
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}
#[tokio::test]
async fn unconfirmed_close_is_never_a_successful_original_capture() {
    let mut reader = reader();
    reader.io.shutdown = Some(SourceShutdown::Unconfirmed);
    assert!(reader.observe().await.is_ok());
    assert_eq!(reader.close().await, SourceShutdown::Unconfirmed);
}
#[test]
fn event_profile_is_a_strict_intersection_and_never_an_automatic_cost_approval() {
    let limits = bounded_budget(&CollectionBudget::upper_limits());
    assert_eq!(limits.max_queries, 23);
    assert_eq!(limits.max_snapshot_rows, 128);
    assert_eq!(limits.statement_timeout_ms, 2000);
    assert_eq!(limits.total_timeout_ms, 10000);
    let requested = CollectionBudget {
        max_queries: 4,
        max_snapshot_rows: 2,
        page_rows: 1,
        page_bytes: 1024,
        total_bytes: 2048,
        statement_timeout_ms: 10,
        total_timeout_ms: 40,
        ..Default::default()
    };
    assert_eq!(bounded_budget(&requested), requested);
}

use super::*;
use crate::native::{error_log, local_context};
type Reader<R> = InstanceReader<R, Point<NativeFailures>>;

use crate::rows::Value;
use crate::{
    native::error_log::{
        context::tests as context_rows,
        tests::{AT, row},
    },
    read::test_support::Read,
};
use culprit_mysql_knowledge::{
    native_failures::error_log::MysqlErrorLogObservation,
    reads::{
        FrozenRows, Point, ReadRow, RowsFrame, acquire::native_failures::tests::frame,
        native::error_log::NativeFailures, session::SESSION_SETUP_QUERIES,
    },
};
use culprit_protocol::{CollectionReadFields, CollectionStop};
use culprit_read::FrozenStream;

fn budget() -> CollectionBudget {
    CollectionBudget { page_rows: 1, ..Default::default() }
}

fn rows(count: usize) -> Vec<crate::rows::Rec> {
    (0..count).map(|_| row(AT, Value::UInt(u64::MAX), Value::from("MY-999999"))).collect()
}

fn failures(capture: FrozenCapture) -> RowsFrame<MysqlErrorLogObservation> {
    let FrozenCapture::Rows(rows) = capture else { panic!("another capture") };
    let FrozenRows::NativeFailures(frame) = *rows else { panic!("rows of another read") };
    frame
}

fn reader(count: usize) -> Reader<Read> {
    let mut replies = frame(rows(count));
    replies.extend(context_rows::rows());
    Reader {
        io: Read::with(replies),
        context: None,
        expected: context_rows::resource(),
        limit: budget().max_snapshot_rows as usize,
    }
}

fn connector() -> Arc<Connector> {
    Arc::new(
        Connector::new(&culprit_protocol::connection::ConnectionSpec {
            engine: Some(culprit_mysql_knowledge::ID),
            host: "127.0.0.1".into(),
            port: Some(1),
            user: Some("unused".into()),
            password: Some("unused".into()),
            ..Default::default()
        })
        .unwrap(),
    )
}

#[tokio::test]
async fn constructing_a_native_failure_capture_does_not_connect_or_run_setup() {
    let mut source = source(connector(), context_rows::resource(), InstanceRead::NativeFailures, &budget());
    assert_eq!(source.query_count(), 0);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(source.query_count(), 0);
}

#[tokio::test]
async fn final_verification_cannot_bypass_the_caller_budget_after_owned_setup() {
    for limit in [24, 17] {
        let limits =
            InstanceRead::NativeFailures.declared().bounded(&CollectionBudget { max_queries: limit, ..budget() });
        let mut reader = reader(1);
        reader.io = reader.io.with_query_budget(limits.max_queries, SESSION_SETUP_QUERIES).with_native_phases();
        let mut source = reader;
        source.limit = limits.max_snapshot_rows as usize;
        assert!(source.observe().await.is_ok());
        assert_eq!(source.query_count(), 15);
        if limit == 24 {
            assert!(source.verify().await.unwrap());
            assert_eq!(source.query_count(), 18);
        } else {
            assert_eq!(CollectionStop::from_error(&source.verify().await.unwrap_err()), CollectionStop::QueryLimit);
            assert_eq!(source.query_count(), 17);
        }
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn frozen_native_rows_share_scan_decoder_and_never_requery_or_attach_current_threads_while_paging() {
    let mut source = reader(2);
    source.limit = budget().max_snapshot_rows as usize;
    let RowsFrame { owner, coverage, rows } = failures(source.observe().await.unwrap());
    assert_eq!(owner.member, context_rows::resource());
    assert_eq!(owner.process_epoch, local_context::process_epoch(10_000 - 100));
    assert!(coverage.complete_scope);
    assert_eq!(rows.len(), 2);
    assert_eq!(source.query_count(), 7);
    let mut stream = FrozenStream::new(rows);
    let CollectionReadFields::Page { records: first, next_cursor } = stream.page(None, &budget()).unwrap() else {
        panic!("first frozen page")
    };
    let CollectionReadFields::Page { records: second, next_cursor: None } =
        stream.page(next_cursor.as_deref(), &budget()).unwrap()
    else {
        panic!("second frozen page")
    };
    assert_eq!((first.len(), second.len()), (1, 1));
    assert_eq!(source.query_count(), 7, "pages cannot repeat a native read");
    let expected = error_log::decode(&row(AT, Value::UInt(u64::MAX), Value::from("MY-999999")), 0).unwrap();
    assert_eq!(first[0], expected);
    assert_ne!(first[0].key().unwrap(), second[0].key().unwrap(), "duplicate metadata retire distinct positions");
    assert!(source.verify().await.unwrap());
    assert_eq!(source.query_count(), 10);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn a_known_limit_is_partial_and_changed_native_context_cannot_complete_the_capture() {
    let mut source = reader(3);
    source.limit = 2;
    let RowsFrame { coverage, rows, .. } = failures(source.observe().await.unwrap());
    assert_eq!(rows.len(), 2);
    assert!(!coverage.complete_scope);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);

    let mut reader = reader(1);
    reader.io.replies.pop_back();
    reader.io.replies.push_back(Ok(vec![context_rows::process(10_000, 99)]));
    let mut source = reader;
    source.limit = 2;
    assert!(source.observe().await.is_ok());
    assert!(!source.verify().await.unwrap());
    assert_eq!(source.query_count(), 10);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn mismatched_native_owners_fail_before_the_error_log_query() {
    let mut source = reader(0);
    source.expected.native.id = "f54a461c-0001-4000-8000-000000000002".into();
    source.io = Read::with(context_rows::rows());
    assert_eq!(source.observe().await.err().unwrap().detail, CollectionStop::SourceChanged.error().detail);
    assert_eq!(source.query_count(), 3);
}

#[tokio::test]
async fn a_terminal_native_failure_cannot_run_final_metadata_rechecks_or_a_source_fallback() {
    let mut replies = context_rows::rows();
    replies.push(Err(CollectionStop::CancellationUnconfirmed.error()));
    let mut reader = reader(0);
    reader.io = Read::with(replies);
    let mut source = reader;
    assert!(source.observe().await.is_err());
    assert!(source.verify().await.is_err());
    assert_eq!(source.query_count(), 4);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn a_failed_second_observation_cannot_verify_the_previous_owner() {
    let mut source = reader(1);
    source.observe().await.unwrap();
    source.io.replies.push_back(Err(CollectionStop::TimedOut.error()));
    assert!(source.observe().await.is_err());
    let consumed = source.query_count();
    assert!(source.verify().await.is_err());
    assert_eq!(source.query_count(), consumed);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

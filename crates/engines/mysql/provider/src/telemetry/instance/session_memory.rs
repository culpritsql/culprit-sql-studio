use super::*;
use crate::session_memory;
type Reader<R> = InstanceReader<R, SessionMemory>;

use crate::{
    native::{error_log::context::tests as instance_rows, session_memory::tests as native_rows},
    read::test_support::Read,
};
use culprit_model::{Error, ErrorCode, SourceState};
use culprit_mysql_knowledge::reads::session::SESSION_SETUP_QUERIES;
use culprit_protocol::{CollectionReadFields, CollectionStop};
use culprit_read::FrozenStream;

fn budget() -> CollectionBudget {
    CollectionBudget { page_rows: 1, ..Default::default() }
}

fn reader() -> Reader<Read> {
    let mut replies = session_memory::tests::frame();
    replies.extend(native_rows::context_rows_at("2026-11-13T10:00:00.123459Z"));
    Reader {
        io: Read::with(replies),
        context: None,
        expected: instance_rows::resource(),
        limit: budget().max_snapshot_rows as usize,
    }
}

#[tokio::test]
async fn constructing_a_session_memory_capture_does_not_connect_or_run_setup() {
    let connector = Arc::new(
        Connector::new(&culprit_protocol::connection::ConnectionSpec {
            engine: Some(culprit_mysql_knowledge::ID),
            host: "127.0.0.1".into(),
            port: Some(1),
            user: Some("unused".into()),
            password: Some("unused".into()),
            ..Default::default()
        })
        .unwrap(),
    );
    let mut source = source(connector, instance_rows::resource(), InstanceRead::SessionMemory, &budget()).unwrap();
    assert_eq!(source.query_count(), 0);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(source.query_count(), 0);
}

#[tokio::test]
async fn the_final_owner_check_uses_the_remaining_caller_allowance_after_owned_setup() {
    for limit in [24, 22] {
        let limits = session_memory::bounded_budget(&CollectionBudget { max_queries: limit, ..budget() });
        let mut reader = reader();
        reader.io = reader.io.with_query_budget(limits.max_queries, SESSION_SETUP_QUERIES).with_native_phases();
        let mut source = reader;
        assert!(source.observe().await.is_ok());
        assert_eq!(source.query_count(), 19);
        if limit == 24 {
            assert!(source.verify().await.unwrap());
            assert_eq!(source.query_count(), 23);
        } else {
            assert_eq!(CollectionStop::from_error(&source.verify().await.unwrap_err()), CollectionStop::QueryLimit);
            assert_eq!(source.query_count(), 22);
        }
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn collection_uses_the_same_native_projection_as_scan_then_freezes_rows_without_requerying_pages() {
    let mut scan = Read::with(session_memory::tests::frame());
    let expected = session_memory::capture(&mut scan, 128, None).await.unwrap().snapshot.observations.remove(0);
    let mut source = reader();
    let FrozenCapture::SessionMemory { snapshot, coverage } = source.observe().await.unwrap() else {
        panic!("native session memory")
    };
    assert_eq!(snapshot.resource, instance_rows::resource());
    assert!(snapshot.is_valid());
    assert_eq!(coverage.state, SourceState::Collected);
    assert_eq!(source.query_count(), 10);
    let mut stream = FrozenStream::new(snapshot.observations);
    let CollectionReadFields::Page { records, next_cursor: None } = stream.page(None, &budget()).unwrap() else {
        panic!("one frozen memory page")
    };
    assert_eq!(source.query_count(), 10);
    assert_eq!(records, [expected]);
    assert!(source.verify().await.unwrap());
    assert_eq!(source.query_count(), 14);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn generation_and_consumer_changes_at_finish_cannot_verify_provisional_participants() {
    let mut source = reader();
    source.io.replies[12] = Ok(vec![instance_rows::process(10_000, 99)]);
    assert!(source.observe().await.is_ok());
    assert!(!source.verify().await.unwrap());
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn the_requested_native_owner_is_established_before_any_thread_or_statement_data_read() {
    let mut source = reader();
    source.expected.native.id = "f54a461c-0001-4000-8000-000000000002".into();
    assert_eq!(source.observe().await.err().unwrap().detail, CollectionStop::SourceChanged.error().detail);
    assert_eq!(source.query_count(), 4);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn a_known_context_permission_gap_is_published_as_partial_with_its_native_error_code() {
    let mut reader = reader();
    reader.io.replies[5] = Err(Error::new(ErrorCode::PermissionDenied, "native context source denied"));
    let mut source = reader;
    let FrozenCapture::SessionMemory { snapshot, coverage } = source.observe().await.unwrap() else {
        panic!("native session memory")
    };
    assert_eq!(snapshot.observations.len(), 1);
    assert_eq!(coverage.state, SourceState::Partial);
    assert_eq!(coverage.error_code, Some(ErrorCode::PermissionDenied));
    assert_eq!(
        coverage.missing_right,
        Some(culprit_model::MissingRight::Named { rights: vec!["SELECT ON performance_schema.*".into()] })
    );
    assert!(!coverage.complete_scope);
    assert!(source.verify().await.unwrap());
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn uncertain_native_reads_cannot_run_final_checks_or_reopen_the_recipe() {
    let mut reader = reader();
    reader.io.replies[5] = Err(CollectionStop::CancellationUnconfirmed.error());
    let mut source = reader;
    assert!(source.observe().await.is_err());
    assert!(source.verify().await.is_err());
    assert_eq!(source.query_count(), 6);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

use super::*;
use culprit_mysql_knowledge::group_replication::MYSQL_GROUP_MAX_MEMBERS;
use culprit_mysql_knowledge::reads::{
    ReadRow,
    capture::group_replication::{GroupReplication, budget},
};
use culprit_protocol::CollectionStop;
type Reader<R> = InstanceReader<R, GroupReplication>;

use crate::{
    native::{error_log::context::tests as instances, group_replication::tests as rows},
    read::test_support::Read,
};
use culprit_model::SourceState;
use culprit_protocol::{CollectionReadFields, connection::ConnectionSpec};
use culprit_read::FrozenStream;

fn source_reader() -> Reader<Read> {
    let mut replies = rows::frame();
    replies.extend(rows::context_rows("2026-11-13T10:00:00.123459Z"));
    reader_of(replies)
}

fn reader_of(replies: Vec<Result<Vec<crate::rows::Rec>>>) -> Reader<Read> {
    Reader { io: Read::with(replies), context: None, expected: instances::resource(), limit: MYSQL_GROUP_MAX_MEMBERS }
}
#[tokio::test]
async fn native_factory_construction_is_idle() {
    let provider = crate::MysqlProvider::new(&ConnectionSpec {
        engine: Some(culprit_mysql_knowledge::ID),
        host: "127.0.0.1".into(),
        port: Some(1),
        user: Some("unused".into()),
        password: Some("unused".into()),
        ..Default::default()
    })
    .unwrap();
    let mut reader =
        source(provider.connector.clone(), instances::resource(), InstanceRead::GroupReplication, &budget());
    assert_eq!(reader.query_count(), 0);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}
#[tokio::test]
async fn original_frozen_group_read_uses_one_native_decoder_and_no_page_requery() {
    let mut reader = source_reader();
    let FrozenCapture::GroupReplication { owner, metadata, points, coverage } = reader.observe().await.unwrap() else {
        panic!("group replication capture")
    };
    assert_eq!(owner.member, instances::resource());
    assert!(!owner.process_epoch.is_empty());
    assert_eq!(coverage.iter().map(|source| source.records).sum::<u32>(), 2);
    assert_eq!(points.len(), 2);
    assert!(points.iter().all(|point| {
        point.key().is_ok() && point.fits_capture(&metadata, &owner.observed_from, &owner.observed_until)
    }));
    assert_eq!(reader.query_count(), 10);
    let mut buffer = FrozenStream::new(points);
    let budget = CollectionBudget { page_rows: 1, ..budget() };
    let CollectionReadFields::Page { records, next_cursor: Some(cursor) } = buffer.page(None, &budget).unwrap() else {
        panic!("first group replication page")
    };
    assert_eq!(records.len(), 1);
    assert!(matches!(
        buffer.page(Some(&cursor), &budget).unwrap(),
        CollectionReadFields::Page { records, next_cursor: None } if records.len() == 1
    ));
    assert_eq!(reader.query_count(), 10);
    assert!(reader.verify().await.unwrap());
    assert_eq!(reader.query_count(), 14);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}
#[tokio::test]
async fn prepared_data_reads_and_existing_native_setup_consume_the_same_aggregate_query_allowance() {
    for max in [23, 22] {
        let mut reader = source_reader();
        reader.io = reader.io.with_query_budget(max, 7).with_native_phases();
        assert!(reader.observe().await.is_ok());
        assert_eq!(reader.query_count(), 19);
        if max == 23 {
            assert!(reader.verify().await.unwrap());
            assert_eq!(reader.query_count(), 23);
        } else {
            assert_eq!(CollectionStop::from_error(&reader.verify().await.unwrap_err()), CollectionStop::QueryLimit);
            assert_eq!(reader.query_count(), 22);
        }
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}
#[tokio::test]
async fn changed_member_process_group_or_layout_at_the_original_final_check_refuses_verification() {
    for change in ["process", "member", "group", "layout"] {
        let mut reader = source_reader();
        match change {
            "process" => reader.io.replies[12] = Ok(vec![instances::process(10000, 99)]),
            "layout" => reader.io.replies[13] = Ok(vec![]),
            _ => {
                let mut frame = rows::context_rows("2026-11-13T10:00:00.123459Z");
                let mut row = frame.remove(1).unwrap().remove(0);
                row = row.with_fields(&[(
                    if change == "member" { "server_uuid" } else { "group_id" },
                    crate::rows::Value::from("cccccccc-0000-4000-8000-000000000003"),
                )]);
                reader.io.replies[11] = Ok(vec![row]);
            }
        }
        assert!(reader.observe().await.is_ok());
        assert!(!reader.verify().await.unwrap(), "{change}");
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn final_native_clock_accepts_later_or_equal_points_and_refuses_a_same_process_backward_point() {
    for (at, expected) in [
        ("2026-11-13T10:00:00.123459Z", true),
        ("2026-11-13T10:00:00.123458Z", true),
        ("2026-11-13T10:00:00.123457Z", false),
    ] {
        let mut reader = source_reader();
        reader.io.replies.truncate(10);
        reader.io.replies.extend(rows::context_rows(at));
        let FrozenCapture::GroupReplication { points, .. } = reader.observe().await.unwrap() else {
            panic!("group replication capture")
        };
        assert_eq!(reader.query_count(), 10);
        assert_eq!(points.len(), 2);
        assert_eq!(reader.verify().await.unwrap(), expected, "{at}");
        assert_eq!(reader.query_count(), 14);
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn optional_denial_and_original_partial_counts_remain_independent_while_cancelled_reads_never_run_final_queries()
{
    let mut reader = source_reader();
    reader.io.replies[5] = Err(culprit_model::Error::new(culprit_model::ErrorCode::PermissionDenied, "denied"));
    let FrozenCapture::GroupReplication { points, coverage, .. } = reader.observe().await.unwrap() else {
        panic!("group replication capture")
    };
    assert_eq!(coverage[0].state, SourceState::Collected);
    assert_eq!(coverage[1].state, SourceState::Unavailable);
    assert_eq!(points.len(), 1);
    assert!(reader.verify().await.unwrap());
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    let mut reader = source_reader();
    reader.io.replies[5] = Err(CollectionStop::CancellationUnconfirmed.error());
    reader.io.shutdown = Some(SourceShutdown::Unconfirmed);
    assert!(reader.observe().await.is_err());
    assert!(reader.verify().await.is_err());
    assert_eq!(reader.query_count(), 6);
    assert_eq!(reader.close().await, SourceShutdown::Unconfirmed);
}

#[tokio::test]
async fn an_insufficient_total_row_allowance_refuses_before_either_native_group_table() {
    let mut reader = source_reader();
    reader.limit = 0;
    assert_eq!(CollectionStop::from_error(&reader.observe().await.err().unwrap()), CollectionStop::RowLimit);
    assert_eq!(reader.query_count(), 4);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn a_route_label_or_foreign_requested_instance_never_admits_native_group_table_work() {
    let mut reader = source_reader();
    reader.expected.native.id = "cccccccc-0000-4000-8000-000000000003".into();
    assert_eq!(CollectionStop::from_error(&reader.observe().await.err().unwrap()), CollectionStop::SourceChanged);
    assert_eq!(reader.query_count(), 4);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn a_server_without_a_group_gets_three_short_statements_and_nothing_to_verify() {
    let mut replies = rows::context_rows("2026-11-13T10:00:00.123456Z");
    replies[1] = Ok(vec![rows::no_group("2026-11-13T10:00:00.123456Z")]);
    replies.truncate(3);
    let mut reader = reader_of(replies);
    let FrozenCapture::GroupReplication { owner, points, coverage, .. } = reader.observe().await.unwrap() else {
        panic!("group replication capture")
    };
    assert_eq!(owner.member, instances::resource());
    assert_eq!(owner.observed_from, owner.observed_until);
    assert!(points.is_empty());
    assert_eq!(coverage.iter().map(|source| source.state).collect::<Vec<_>>(), [SourceState::NotApplicable; 2]);
    assert!(reader.verify().await.unwrap());
    assert_eq!(reader.query_count(), 3);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

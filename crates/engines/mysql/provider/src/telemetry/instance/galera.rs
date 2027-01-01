use super::*;
use culprit_model::{ErrorCode, SourceState};
use culprit_mysql_knowledge::reads::{
    ReadRow,
    capture::galera::{Galera, budget},
};
use culprit_protocol::CollectionStop;
type Reader<R> = InstanceReader<R, Galera>;

use crate::rows::Value;
use crate::{native::galera::tests as rows, read::test_support::Read};
use culprit_protocol::{
    CollectionReadFields, CollectionTarget, NativeReadContext, SourcePartition, connection::ConnectionSpec,
};
use culprit_read::FrozenStream;

fn reader() -> Reader<Read> {
    let mut replies = rows::frame();
    replies.extend(rows::context_rows("2026-11-13T10:00:00.123459Z"));
    Reader { io: Read::with(replies), context: None, limit: 1, expected: rows::resource() }
}
#[tokio::test]
async fn explicit_native_factory_never_collects_during_construction() {
    let provider = crate::MysqlProvider::new(&ConnectionSpec {
        engine: Some(culprit_mysql_knowledge::ID),
        host: "127.0.0.1".into(),
        port: Some(1),
        user: Some("unused".into()),
        password: Some("unused".into()),
        ..Default::default()
    })
    .unwrap();
    let mut reader = source(provider.connector.clone(), rows::resource(), InstanceRead::Galera, &budget());
    assert_eq!(reader.query_count(), 0);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}
#[tokio::test]
async fn original_native_point_admits_its_context_and_final_owner_closes_the_same_reader() {
    let mut reader = reader();
    let FrozenCapture::Galera { owner, metadata, point, coverage } = reader.observe().await.unwrap() else {
        panic!("Galera capture")
    };
    let context = NativeReadContext {
        target: CollectionTarget::Shared(owner.member.clone()),
        partition: SourcePartition::InstanceLocal { member: Some(owner.member), epoch: Some(owner.process_epoch) },
        observed_from: owner.observed_from,
        observed_until: owner.observed_until,
        database_writable: None,
    };
    let point = point.unwrap();
    assert!(point.matches_capture(&context, &metadata, &coverage));
    assert!(point.key().is_ok());
    let mut buffer = FrozenStream::new(vec![point]);
    assert!(matches!(
        buffer.page(None, &budget()).unwrap(),
        CollectionReadFields::Page { records, next_cursor: None } if records.len() == 1
    ));
    assert_eq!(reader.query_count(), 7);
    assert!(reader.verify().await.unwrap());
    assert_eq!(reader.query_count(), 10);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}
#[tokio::test]
async fn setup_and_all_native_contexts_share_one_paid_limit_without_prepared_or_page_work() {
    for max in [17, 16] {
        let mut reader = reader();
        reader.io = reader.io.with_query_budget(max, 7).with_native_phases();
        assert!(reader.observe().await.is_ok());
        assert_eq!(reader.query_count(), 14);
        if max == 17 {
            assert!(reader.verify().await.unwrap());
            assert_eq!(reader.query_count(), 17);
        } else {
            assert_eq!(CollectionStop::from_error(&reader.verify().await.unwrap_err()), CollectionStop::QueryLimit);
            assert_eq!(reader.query_count(), 16);
        }
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}
#[tokio::test]
async fn disabled_unknown_unsupported_and_denied_keep_original_configuration_without_healthy_empty() {
    for case in ["disabled", "unknown", "empty", "denied"] {
        let mut reader = reader();
        if matches!(case, "disabled" | "unknown") {
            for index in [1, 5, 8] {
                reader.io.replies[index] = Ok(vec![crate::rows::Rec::from_values(vec![
                    ("server_uid", Value::from(rows::UID)),
                    ("wsrep_on", if case == "disabled" { Value::from("OFF") } else { Value::Null }),
                    ("node_name", Value::from("db-1")),
                    ("observed_at", Value::from("2026-11-13T10:00:00.123458Z")),
                ])]);
            }
            reader.io.replies.remove(3);
        } else if case == "empty" {
            reader.io.replies[3] = Ok(vec![]);
        } else {
            reader.io.replies[3] = Err(culprit_model::Error::new(
                ErrorCode::PermissionDenied,
                culprit_model::message!("collection.unsupported"),
            ));
        }
        let FrozenCapture::Galera { point, coverage, .. } = reader.observe().await.unwrap() else {
            panic!("Galera capture")
        };
        assert!(point.is_none());
        assert_eq!(coverage.records, 0, "{case}");
        assert_ne!(coverage.state, SourceState::Empty, "{case}");
        assert!(reader.verify().await.unwrap(), "{case}");
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}
#[tokio::test]
async fn final_native_socket_member_process_configuration_or_clock_change_withdraws_original() {
    for change in ["member", "socket", "process", "enabled", "clock"] {
        let mut reader = reader();
        let mut final_rows = rows::context_rows("2026-11-13T10:00:00.123459Z");
        let row = |fields: &[(&str, Value)]| crate::rows::Rec::from_values(fields.to_vec());
        match change {
            "member" => {
                final_rows[1] = Ok(vec![row(&[
                    ("server_uid", Value::from("iFL88RG7XPipmQ5HOnA9iLqJw6x=")),
                    ("wsrep_on", Value::from("ON")),
                    ("node_name", Value::from("db-1")),
                    ("observed_at", Value::from("2026-11-13T10:00:00.123459Z")),
                ])])
            }
            "socket" => {
                let original = final_rows.remove(0).unwrap();
                let rows =
                    original.into_iter().map(|row| row.with_fields(&[("connection_id", Value::UInt(99))])).collect();
                final_rows.insert(0, Ok(rows));
            }
            "process" => final_rows[2] = Ok(vec![crate::native::error_log::context::tests::process(10001, 100)]),
            "enabled" => {
                final_rows[1] = Ok(vec![row(&[
                    ("server_uid", Value::from(rows::UID)),
                    ("wsrep_on", Value::from("OFF")),
                    ("node_name", Value::from("db-1")),
                    ("observed_at", Value::from("2026-11-13T10:00:00.123459Z")),
                ])])
            }
            "clock" => {
                final_rows[1] = Ok(vec![row(&[
                    ("server_uid", Value::from(rows::UID)),
                    ("wsrep_on", Value::from("ON")),
                    ("node_name", Value::from("db-1")),
                    ("observed_at", Value::from("2026-11-13T10:00:00.123457Z")),
                ])])
            }
            _ => unreachable!(),
        }
        reader.io.replies.truncate(7);
        reader.io.replies.extend(final_rows);
        assert!(reader.observe().await.is_ok());
        assert!(!reader.verify().await.unwrap(), "{change}");
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn timeout_unconfirmed_and_budget_failures_preserve_first_error_without_more_native_work() {
    for stop in [
        CollectionStop::TimedOut,
        CollectionStop::CancellationUnconfirmed,
        CollectionStop::QueryLimit,
        CollectionStop::InvalidPage,
    ] {
        let mut reader = reader();
        reader.io.replies[3] = Err(stop.error());
        let error = reader.observe().await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), stop);
        assert_eq!(reader.io.queries.len(), 4);
        assert!(reader.context.is_none());
        if stop == CollectionStop::CancellationUnconfirmed {
            reader.io.shutdown = Some(SourceShutdown::Unconfirmed);
        }
        let shutdown = reader.close().await;
        assert_eq!(reader.io.closed, 1);
        assert_eq!(
            shutdown,
            if stop == CollectionStop::CancellationUnconfirmed {
                SourceShutdown::Unconfirmed
            } else {
                SourceShutdown::Quiescent
            }
        );
    }
}

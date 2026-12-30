use super::*;
use crate::reads::session::Rec;
#[cfg(test)]
use crate::reads::{Flavor, testing::Read};
#[cfg(test)]
use culprit_model::Error;
#[cfg(test)]
use culprit_protocol::CollectionStop;

pub const AT: u64 = 1_700_000_000_123_456;

pub fn row(at: u64, thread: Value, code: Value) -> Rec {
    Rec::from_values(vec![
        ("logged_microseconds", Value::UInt(at)),
        ("thread_id", thread),
        ("priority", Value::from("Error")),
        ("error_code", code),
        ("subsystem", Value::from("Server")),
    ])
}

#[test]
fn structured_metadata_preserves_exact_thread_identity_unknown_codes_and_adjacent_native_microseconds() {
    let first = decode(&row(AT, Value::UInt(u64::MAX), Value::from("MY-999999")), 0).unwrap();
    assert_eq!(first.thread_id.as_deref(), Some("18446744073709551615"));
    assert_eq!(first.error_code.as_deref(), Some("MY-999999"));
    assert_eq!(first.logged_at, "2023-11-14T22:13:20.123456Z");
    assert!(first.message.is_none(), "native DATA is omitted rather than guessed safe");
    let next = decode(&row(AT + 1, Value::UInt(0), Value::Null), 1).unwrap();
    assert_eq!(next.logged_at, "2023-11-14T22:13:20.123457Z");
    assert_eq!(next.thread_id.as_deref(), Some("0"), "background thread is a native zero, not a query owner");
    assert!(next.error_code.is_none());
    assert_ne!(first.key().unwrap(), next.key().unwrap());
}

#[test]
fn native_nulls_and_duplicates_are_preserved_without_synthesizing_an_event_or_current_session() {
    let row = row(AT, Value::Null, Value::Null);
    let first = decode(&row, 0).unwrap();
    let second = decode(&row, 1).unwrap();
    assert!(first.thread_id.is_none());
    assert!(first.error_code.is_none());
    assert_eq!(first.logged_at, second.logged_at);
    assert_ne!(first.key().unwrap(), second.key().unwrap(), "capture-local positions preserve repeated rows");
}

#[test]
fn missing_columns_malformed_text_and_invalid_native_epochs_never_become_zero_or_empty() {
    for malformed in [
        Rec::from_values(vec![]),
        row(0, Value::Null, Value::Null),
        row(u64::MAX, Value::Null, Value::Null),
        row(AT, Value::Int(-1), Value::Null),
        row(AT, Value::from("18446744073709551616"), Value::Null),
        row(AT, Value::Null, Value::Bytes(vec![0xff])),
    ] {
        assert!(decode(&malformed, 0).is_err());
    }
    let maximum = i32::MAX as u64 * 1_000_000 + 999_999;
    assert_eq!(decode(&row(maximum, Value::Null, Value::Null), 0).unwrap().logged_at, "2038-01-19T03:14:07.999999Z");
    assert!(decode(&row(maximum + 1, Value::Null, Value::Null), 0).is_err());
}

#[test]
fn data_query_reads_no_free_form_messages_and_leaves_no_entry_out_but_by_its_limit() {
    let sql = query().to_ascii_uppercase();
    assert!(sql.contains("UNIX_TIMESTAMP(LOGGED)"));
    assert!(sql.contains("FROM PERFORMANCE_SCHEMA.ERROR_LOG") && sql.ends_with("LIMIT ?"));
    for excluded in [" DATA", "WHERE", "GROUP BY", "JOIN", "JSON", "PROCESSLIST", "THREADS", "SELECT *"] {
        assert!(!sql.contains(excluded), "{excluded}: {sql}");
    }
}

/// The server keeps the oldest entries first, and notes are in it too.
#[test]
fn a_limit_keeps_the_newest_entry_of_each_error_before_anything_else() {
    let sql = query();
    let order = &sql[sql.find("ORDER BY").unwrap()..];
    let newest_of_each = "ROW_NUMBER() OVER (PARTITION BY PRIO<>'Error', ERROR_CODE ORDER BY LOGGED DESC)";
    assert!(order.starts_with(&format!("ORDER BY PRIO<>'Error', {newest_of_each}, LOGGED DESC")), "{order}");
}

#[test]
fn the_answer_has_the_order_of_the_log() {
    crate::reads::testing::complete(async {
        let at = |micros| row(AT + micros, Value::Null, Value::Null);
        let mut reader = Read::with(vec![Ok(vec![at(5), at(1), at(3), at(0)])]);
        let observed = read(&mut reader, 3).await.unwrap();
        let expected = [1, 3, 5].map(|micros| decode(&at(micros), 0).unwrap().logged_at);
        assert_eq!(observed.rows.iter().map(|row| row.logged_at.clone()).collect::<Vec<_>>(), expected);
        assert_eq!(observed.rows.iter().map(|row| row.position).collect::<Vec<_>>(), [0, 1, 2]);
        assert!(observed.truncated);
    });
}

#[test]
fn bounded_native_acquisition_retains_the_prefix_and_marks_a_limit_witness_without_claiming_history() {
    crate::reads::testing::complete(async {
        let mut reader = Read::with(vec![Ok(vec![
            row(AT, Value::Null, Value::Null),
            row(AT, Value::Null, Value::Null),
            row(AT, Value::Null, Value::Null),
        ])]);
        let observed = read(&mut reader, 2).await.unwrap();
        assert_eq!(observed.rows.len(), 2);
        assert!(observed.truncated);
        assert_eq!(observed.rows.iter().map(|row| row.position).collect::<Vec<_>>(), [0, 1]);
        assert_eq!(reader.queries[0].1, [Value::UInt(3)]);
        assert_eq!(reader.queries[0].2, 3);
        assert_eq!(reader.closed, 0, "a borrowed native reader never closes its owner's session");
        assert!(read(&mut reader, 0).await.is_err());
        assert!(read(&mut reader, MAX_ROWS + 1).await.is_err());
        assert_eq!(reader.queries.len(), 1);
    });
}

#[test]
fn failed_or_interrupted_native_reads_have_no_alternate_source_query() {
    crate::reads::testing::complete(async {
        for error in [
            CollectionStop::TimedOut.error(),
            CollectionStop::CancellationUnconfirmed.error(),
            CollectionStop::ByteLimit.error(),
            Error::new(culprit_model::ErrorCode::PermissionDenied, "native permission"),
        ] {
            let expected = error.code;
            let mut reader = Read::with(vec![Err(error)]);
            assert_eq!(read(&mut reader, 2).await.err().unwrap().code, expected);
            assert_eq!(reader.queries.len(), 1);
        }
    });
}

#[test]
fn maria_and_old_mysql_are_not_guessed_to_have_the_new_native_table() {
    assert_eq!(availability(Flavor::Mariadb, "11.8.0-MariaDB", true), Availability::UnsupportedProduct);
    assert_eq!(availability(Flavor::Mysql, "8.0.21", true), Availability::UnsupportedVersion);
    assert_eq!(availability(Flavor::Mysql, "8.0.22", false), Availability::InstrumentationDisabled);
    assert_eq!(availability(Flavor::Mysql, "8.0.22", true), Availability::Available);
    assert_eq!(availability(Flavor::Mysql, "8.4.0", true), Availability::Available);
}

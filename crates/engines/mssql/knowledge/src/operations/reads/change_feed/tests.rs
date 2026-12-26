use super::{
    fixture::{error_row, scan_row},
    *,
};
use crate::{
    row::{Val, lacks, replace},
    session::scripted::FakeRead,
};
use culprit_model::Counter;
#[test]
fn change_feed_sql_is_a_separate_bounded_read_only_native_projection_without_private_error_payload() {
    for query in [sql::availability(), sql::SCANS.into(), sql::ERRORS.into()] {
        assert!(query.contains("/* culprit */"));
        assert!(!query.contains("error_message"));
        for forbidden in ["ORDER BY", "SELECT *", "sp_change_feed", "sp_cdc", "sys.dm_cdc", "INSERT", "ALTER", "DBCC"] {
            assert!(!query.contains(forbidden), "{forbidden}");
        }
    }
    assert!(sql::SCANS.contains("TOP (@P1)"));
    assert!(sql::ERRORS.contains("TOP (@P1)"));
    assert!(sql::availability().contains("VIEW DATABASE STATE"));
    assert!(sql::availability().contains("VIEW DATABASE PERFORMANCE STATE"));
    assert!(sql::SCANS.contains("FROM sys.dm_change_feed_log_scan_sessions"));
    assert!(sql::ERRORS.contains("FROM sys.dm_change_feed_errors"));
}
#[tokio::test]
async fn native_null_zero_exact_counts_task_codes_and_local_clocks_survive_the_real_decoder() {
    let mut io = FakeRead::new(vec![Ok(vec![scan_row()]), Ok(vec![error_row()])]);
    let scan = scans(&mut io, 5, 33).await.unwrap().points.remove(0);
    let MssqlChangeFeedData::ScanSession(scan) = scan.data else { unreachable!() };
    assert_eq!(scan.session_id, 0);
    assert_eq!(scan.transactions, Some(Counter::new(9_007_199_254_740_993)));
    assert_eq!(scan.duration_seconds, Some(Counter::new(0)));
    assert!(scan.ended_without_offset.is_none());
    assert_eq!(scan.started_without_offset.as_deref(), Some("2019-12-31T23:00:00.0000000"));
    let error = errors(&mut io, 5, 64).await.unwrap().points.remove(0);
    let MssqlChangeFeedData::Error(error) = error.data else { unreachable!() };
    assert_eq!(error.session_id, 0);
    assert_eq!(error.source_task, Some(5));
    assert!(error.table_id.is_none() && error.table_group_id.is_none() && error.command_id.is_none());
    assert_eq!(error.entered_without_offset.as_deref(), Some("2019-12-31T23:00:00.9990000"));
    assert_eq!(io.calls.len(), 2);
    assert_eq!(io.calls[0].limit, 34);
    assert_eq!(io.calls[1].limit, 65);
}
#[tokio::test]
async fn a_foreign_database_and_an_invalid_task_or_table_refuse_the_read() {
    for (name, value) in [
        ("database_id", Val::Int(6)),
        ("source_task", Val::Int(256)),
        ("error_count", Val::Float(f64::NAN)),
        ("table_group_id", Val::Text("not-guid".into())),
    ] {
        let error_side = matches!(name, "source_task" | "table_group_id");
        let native = if error_side { error_row() } else { scan_row() };
        let mut io = FakeRead::new(vec![Ok(vec![replace(&native, &[(name, value)])])]);
        let result = if error_side { errors(&mut io, 5, 64).await } else { scans(&mut io, 5, 33).await };
        assert!(result.is_err(), "{name}");
        assert_eq!(io.calls.len(), 1);
    }
}
#[tokio::test]
async fn a_counter_that_can_not_be_right_is_missing_and_never_zero() {
    let sent = replace(&scan_row(), &[("error_count", Val::Int(-1))]);
    let read = scans(&mut FakeRead::new(vec![Ok(vec![sent])]), 5, 33).await.unwrap();
    let MssqlChangeFeedData::ScanSession(scan) = &read.points[0].data else { unreachable!() };
    assert_eq!(scan.error_count, None);
    assert!(scan.transactions.is_some());
    assert_eq!(read.unread_counts, [lacks("error_count", 1)]);
    assert!(!read.limited);
}

use super::{
    fixture::{error_row, scan_row},
    *,
};
use crate::{
    row::{Val, lacks, names, replace},
    session::{SqlServerSession, scripted::FakeRead},
};
use culprit_model::Counter;
#[test]
fn sql_reads_only_documented_bounded_native_columns_without_private_error_payload_or_sort() {
    for sql in [sql::status(), sql::SCANS.into(), sql::ERRORS.into()] {
        assert!(sql.contains("/* culprit */"));
        assert!(!sql.contains("error_message"));
        for forbidden in
            ["sp_cdc_enable", "sp_cdc_scan", "sp_start_job", "ORDER BY", "SELECT *", "fn_cdc_get", "cdc.change_tables"]
        {
            assert!(!sql.contains(forbidden), "{forbidden}");
        }
    }
    assert!(sql::SCANS.contains("SELECT TOP (@P1)"));
    assert!(sql::ERRORS.contains("SELECT TOP (@P1)"));
    assert!(sql::SCANS.contains("FROM sys.dm_cdc_log_scan_sessions"));
    assert!(sql::ERRORS.contains("FROM sys.dm_cdc_errors"));
    assert!(sql::status().contains("@P1 nvarchar(128)"));
}
#[tokio::test]
async fn null_sentinels_and_native_local_values_survive_without_utc_or_sql_reconstruction() {
    let mut io = FakeRead::new(vec![Ok(vec![scan_row()]), Ok(vec![error_row()])]);
    let scan = scans(&mut io, 5, 33).await.unwrap().points.remove(0);
    let MssqlCdcData::ScanSession(scan) = scan.data else { unreachable!() };
    assert_eq!(scan.session_id, 0);
    assert_eq!(scan.duration_seconds, Some(Counter::new(0)));
    assert_eq!(scan.commands, None);
    assert_eq!(scan.started_without_offset.as_deref(), Some("2019-12-31T23:00:00.0000000"));
    assert_eq!(scan.ended_without_offset, None);
    assert_eq!(scan.current_lsn.as_deref(), Some("0"));
    let error = errors(&mut io, 5, 64).await.unwrap().points.remove(0);
    let MssqlCdcData::Error(error) = error.data else { unreachable!() };
    assert_eq!(error.error_number, 2628);
    assert_eq!(error.entered_without_offset.as_deref(), Some("2019-12-31T23:00:00.9990000"));
    assert_eq!(error.begin_lsn, None);
}
#[tokio::test]
async fn native_fixed_width_lsn_terminators_are_normalized_for_scan_and_error_rows() {
    let lsn = "0000002B:000001A8:0001";
    let terminated = format!("{lsn}\0");
    let scan = replace(
        &scan_row(),
        &[
            ("start_lsn", Val::Text(terminated.clone())),
            ("current_lsn", Val::Text("0\0".into())),
            ("end_lsn", Val::Null),
        ],
    );
    let error = replace(
        &error_row(),
        &[
            ("start_lsn", Val::Text(terminated.clone())),
            ("begin_lsn", Val::Null),
            ("sequence_value", Val::Text(terminated)),
        ],
    );
    let mut io = FakeRead::new(vec![Ok(vec![scan]), Ok(vec![error])]);
    let scan = scans(&mut io, 5, 33).await.unwrap().points.remove(0);
    let MssqlCdcData::ScanSession(scan) = scan.data else { unreachable!() };
    assert_eq!(scan.start_lsn.as_deref(), Some(lsn));
    assert_eq!(scan.current_lsn.as_deref(), Some("0"));
    assert_eq!(scan.end_lsn, None);
    let error = errors(&mut io, 5, 64).await.unwrap().points.remove(0);
    let MssqlCdcData::Error(error) = error.data else { unreachable!() };
    assert_eq!(error.start_lsn.as_deref(), Some(lsn));
    assert_eq!(error.begin_lsn, None);
    assert_eq!(error.sequence_value.as_deref(), Some(lsn));
}

#[tokio::test]
async fn lsn_normalization_never_hides_embedded_repeated_or_other_invalid_native_bytes() {
    for value in ["0000002B\0:000001A8:0001", "0000002B:000001A8:0001\0\0", "0000002B:000001A8:0001 ", "\0"] {
        let scan = replace(&scan_row(), &[("start_lsn", Val::Text(value.into()))]);
        let error = replace(&error_row(), &[("sequence_value", Val::Text(value.into()))]);
        let mut io = FakeRead::new(vec![Ok(vec![scan]), Ok(vec![error])]);
        assert!(scans(&mut io, 5, 33).await.is_err(), "{value:?}");
        assert!(errors(&mut io, 5, 64).await.is_err(), "{value:?}");
    }
}

#[tokio::test]
async fn a_wrong_database_and_a_malformed_native_time_withdraw_the_population() {
    for (key, value) in [
        ("database_id", Val::Int(1)),
        ("started", Val::Text("unknown".into())),
        ("start_lsn", Val::Text("secret SQL value".into())),
    ] {
        let changed = replace(&scan_row(), &[(key, value)]);
        let mut io = FakeRead::new(vec![Ok(vec![changed])]);
        assert!(scans(&mut io, 5, 33).await.is_err(), "{key}");
        assert_eq!(io.queries(), 1);
    }
}

#[tokio::test]
async fn a_counter_that_can_not_be_right_costs_only_itself() {
    let sent = replace(&scan_row(), &[("duration", Val::Int(-1)), ("latency", Val::Int(-1))]);
    let mut io = FakeRead::new(vec![Ok(vec![sent.clone(), scan_row(), sent])]);
    let read = scans(&mut io, 5, 2).await.unwrap();
    // The third row only says that there are more. What it lacks belongs to no scan that is shown.
    assert!(read.limited);
    assert_eq!(read.unread_counts, [lacks("duration", 1), lacks("latency", 1)]);
    let shown = read.points.iter().map(|point| {
        let MssqlCdcData::ScanSession(scan) = &point.data else { unreachable!() };
        (scan.duration_seconds.is_some(), scan.transactions.is_some())
    });
    assert_eq!(shown.collect::<Vec<_>>(), [(false, true), (true, true)]);
}
#[tokio::test]
async fn an_error_whose_phase_is_out_of_range_ends_the_read_and_names_the_column() {
    let sent = replace(&error_row(), &[("phase_number", Val::Int(-1))]);
    let refused = errors(&mut FakeRead::new(vec![Ok(vec![sent])]), 5, 64).await.err().unwrap();
    assert!(names(&refused, "phase_number"), "{refused:?}");
}

#[test]
fn status_binds_both_native_namespaces_into_the_same_optional_column_batch() {
    let native = sql::status();
    assert!(native.starts_with(crate::database_identity::catalog::BINDING));
    assert_eq!(native.matches("WHERE d.name=@culprit_catalog_current_name").count(), 2);
    assert!(!native.contains("WHERE d.database_id=DB_ID()"));
    assert!(native.contains("@culprit_catalog_current_id AS database_id"));
    assert!(native.contains("@P1 nvarchar(128),@culprit_catalog_current_id int,@culprit_catalog_current_name sysname"));
    assert!(native.contains("@culprit_catalog_current_id=@culprit_catalog_current_id,@culprit_catalog_current_name=@culprit_catalog_current_name"));
    assert!(native.contains("COL_LENGTH(N'sys.databases',N'is_cdc_enabled')"));
    assert!(sql::SCANS.contains("DB_ID() AS database_id"));
    assert!(sql::ERRORS.contains("DB_ID() AS database_id"));
}

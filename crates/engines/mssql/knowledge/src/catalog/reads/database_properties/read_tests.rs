use super::fixture::{at, row};
use super::*;
use crate::catalog::database_properties::{
    DatabasePropertiesObservation, DatabasePropertyCodeKind, DatabasePropertyState,
};
use crate::row::{NativeRow, Val, replace};
use crate::session::ReadError;
use crate::session::scripted::FakeRead;
use culprit_model::{ErrorCode, ErrorDetail};
use culprit_protocol::CollectionStop;

#[tokio::test]
async fn the_one_selected_catalog_read_keeps_native_codes_zeroes_and_connection_updateability_separate() {
    let native = replace(&row(at()), &[("updateability", Val::Text("READ_ONLY".into()))]);
    let mut io = FakeRead::new(vec![Ok(vec![native])]);
    let read = read(&mut io).await.unwrap();
    let point = read.properties.unwrap();
    assert_eq!(point.catalog_read_only, Some(false));
    assert_eq!(point.writable(), Some(false));
    assert_eq!(point.catalog_state.code, Some(0));
    assert_eq!(point.target_recovery_time_seconds, Some(0));
    assert_eq!(point.observed_at, at());
    assert_eq!(point.database, read.database);
    assert_eq!(io.calls.len(), 1);
    assert_eq!(io.calls[0].limit, 2, "second native row is an ambiguity witness");
    assert!(io.calls[0].parameters.is_empty());
    assert!(io.calls[0].sql.contains("d.name=@culprit_properties_database_name"));
}

#[tokio::test]
async fn null_fields_and_unrecognized_codes_are_not_replaced_by_flags_or_native_description_text() {
    let native = replace(
        &row(at()),
        &[
            ("is_query_store_on", Val::Null),
            ("state", Val::Int(255)),
            ("snapshot_isolation_state", Val::Null),
            ("target_recovery_time_in_seconds", Val::Null),
        ],
    );
    let mut io = FakeRead::new(vec![Ok(vec![native])]);
    let point = read(&mut io).await.unwrap().properties.unwrap();
    assert_eq!(point.query_store_enabled, None);
    assert_eq!(point.target_recovery_time_seconds, None);
    assert_eq!(point.catalog_state.description.as_deref(), Some("ONLINE"));
    assert_eq!(point.state(DatabasePropertyCodeKind::CatalogState), None);
    assert_eq!(point.state(DatabasePropertyCodeKind::SnapshotIsolation), None);
}

#[tokio::test]
async fn hidden_or_unsupported_property_details_retain_the_same_bounded_ordinary_clock_without_fallback_io() {
    for (code, expected) in [(229, ErrorCode::PermissionDenied), (208, ErrorCode::Unsupported)] {
        let fallback = NativeRow::of(&[
            ("observed_at", Val::Text(at().into())),
            ("metadata_visibility", Val::Int(0)),
            ("selected_database", Val::Text("sample".into())),
            ("property_error_number", Val::Int(code)),
        ]);
        let mut io = FakeRead::new(vec![Ok(vec![fallback])]);
        let frame = read(&mut io).await.unwrap();
        assert_eq!(frame.observed_at, at());
        assert!(!frame.metadata_visible);
        assert_eq!(frame.properties.unwrap_err().code, expected);
        assert_eq!(io.calls.len(), 1);
    }
}

#[tokio::test]
async fn foreign_rows_duplicates_malformed_values_and_terminal_native_errors_do_not_become_properties() {
    for rows in [
        vec![],
        vec![row(at()), row(at())],
        vec![replace(&row(at()), &[("catalog_database_id", Val::Int(6))])],
        vec![replace(&row(at()), &[("database_name", Val::Text("foreign".into()))])],
        vec![replace(&row(at()), &[("is_read_only", Val::Int(2))])],
        vec![replace(&row(at()), &[("is_auto_shrink_on", Val::Int(2))])],
        vec![replace(&row(at()), &[("is_in_standby", Val::Int(2))])],
        vec![replace(&row(at()), &[("is_broker_enabled", Val::Int(2))])],
        vec![replace(&row(at()), &[("delayed_durability", Val::Int(-1))])],
        vec![replace(&row(at()), &[("compatibility_level", Val::Int(-1))])],
        vec![replace(&row(at()), &[("target_recovery_time_in_seconds", Val::Int(-1))])],
    ] {
        let mut io = FakeRead::new(vec![Ok(rows)]);
        let result = read(&mut io).await;
        assert!(result.is_err() || result.unwrap().properties.is_err());
        assert_eq!(io.calls.len(), 1);
    }
    for stop in [
        CollectionStop::TimedOut,
        CollectionStop::Cancelled,
        CollectionStop::CancellationUnconfirmed,
        CollectionStop::ByteLimit,
    ] {
        let mut io = FakeRead::new(vec![Err(ReadError::Stopped(stop))]);
        assert_eq!(read(&mut io).await.err().unwrap().detail, Some(ErrorDetail::CollectionStopped(stop)));
        assert_eq!(io.calls.len(), 1);
    }
}

#[test]
fn optional_columns_bind_only_inside_fixed_native_sql_and_the_default_authority_clock_is_not_replaced() {
    let sql = query();
    assert!(sql.contains("COL_LENGTH(N'sys.databases',N'is_query_store_on')"));
    assert!(sql.contains("CAST(NULL AS bit) AS is_query_store_on"));
    assert!(sql.contains("sys.sp_executesql @culprit_database_properties"));
    assert!(sql.contains(&format!("IF ERROR_NUMBER() NOT IN(207,208,{MISSING_RIGHT_ERRORS}) THROW")));
    assert!(!sql.contains("sys.database_query_store_options"), "independent Query Store modes keep their own source");
    assert!(!sql.contains("synchronization_health"), "the optional local-role point is not member health");
}

#[tokio::test]
async fn recorded_checkdb_sentinel_and_null_are_independent_of_utc_acquisition_and_connected_role() {
    for (value, recorded) in [
        (Some("2019-12-28T23:10:00.003"), Some(true)),
        (Some("1900-01-01T00:00:00"), Some(false)),
        (Some("1900-01-01T00:00:00.000"), Some(false)),
        (None, None),
    ] {
        let native = replace(
            &row(at()),
            &[
                ("last_good_checkdb_without_offset", value.map(|value| Val::Text(value.into())).unwrap_or(Val::Null)),
                ("metadata_visibility", Val::Int(i64::from(value.is_some()))),
                ("updateability", Val::Text("READ_ONLY".into())),
            ],
        );
        let mut io = FakeRead::new(vec![Ok(vec![native])]);
        let point = read(&mut io).await.unwrap().properties.unwrap();
        assert_eq!(point.last_good_checkdb_without_offset.as_deref(), value);
        assert_eq!(point.has_recorded_checkdb(), recorded);
        assert_eq!(point.observed_at, at());
        assert_eq!(point.writable(), Some(false), "a reported primary check is not local writeability");
        assert_eq!(io.calls.len(), 1);
        assert!(io.calls[0].sql.contains("DATABASEPROPERTYEX(DB_NAME(),''LastGoodCheckDbTime'')"));
        assert!(!io.calls[0].sql.contains("DBCC "));
    }
}

#[tokio::test]
async fn malformed_or_offset_bearing_checkdb_metadata_cannot_borrow_a_valid_catalog_clock() {
    for value in [
        "2026-11-13T10:00:00Z",
        "2026-11-13T10:00:00+02:00",
        "2026-02-30T10:00:00",
        "2026-11-13T10:00:00.1234",
        "1752-12-31T23:59:59",
        "",
    ] {
        let native = replace(&row(at()), &[("last_good_checkdb_without_offset", Val::Text(value.into()))]);
        let mut io = FakeRead::new(vec![Ok(vec![native])]);
        let result = read(&mut io).await.unwrap();
        assert_eq!(result.observed_at, at());
        assert!(result.properties.is_err(), "{value}");
        assert_eq!(io.calls.len(), 1, "invalid metadata never starts a repair query");
    }
}

#[tokio::test]
async fn selected_database_auto_shrink_is_a_nullable_native_bit_in_the_same_single_catalog_read() {
    for (native, expected) in [(Val::Bool(true), Some(true)), (Val::Bool(false), Some(false)), (Val::Null, None)] {
        let native = replace(&row(at()), &[("is_auto_shrink_on", native)]);
        let mut io = FakeRead::new(vec![Ok(vec![native])]);
        let frame = read(&mut io).await.unwrap();
        let point = frame.properties.unwrap();
        assert_eq!(point.auto_shrink, expected);
        assert_eq!(point.observed_at, at());
        assert_eq!(point.database, frame.database);
        assert_eq!(io.calls.len(), 1);
        assert_eq!(io.calls[0].limit, 2);
        assert!(io.calls[0].sql.contains("d.is_auto_shrink_on"));
        assert!(io.calls[0].sql.contains("d.name=@culprit_properties_database_name"));
    }
}

#[tokio::test]
async fn standby_and_optional_delayed_durability_preserve_true_false_null_and_unknown_codes_in_one_read() {
    for (standby, code, description, expected_standby, expected_code) in [
        (Val::Bool(true), Val::Int(1), Val::Text("ALLOWED".into()), Some(true), Some(1)),
        (Val::Bool(false), Val::Int(2), Val::Text("FORCED".into()), Some(false), Some(2)),
        (Val::Null, Val::Null, Val::Null, None, None),
        (Val::Bool(false), Val::Int(255), Val::Text("DISABLED".into()), Some(false), Some(255)),
        (Val::Bool(false), Val::Null, Val::Text("FORCED".into()), Some(false), None),
    ] {
        let native = replace(
            &row(at()),
            &[("is_in_standby", standby), ("delayed_durability", code), ("delayed_durability_desc", description)],
        );
        let mut io = FakeRead::new(vec![Ok(vec![native])]);
        let frame = read(&mut io).await.unwrap();
        let point = frame.properties.unwrap();
        assert_eq!(point.in_standby, expected_standby);
        assert_eq!(point.delayed_durability.code, expected_code);
        assert_eq!(point.observed_at, at());
        assert_eq!(io.calls.len(), 1);
        if expected_code == Some(255) {
            assert_eq!(point.state(DatabasePropertyCodeKind::DelayedDurability), None);
        }
    }
}
#[tokio::test]
async fn service_broker_native_bit_keeps_null_and_same_selected_database_clock_without_new_io() {
    for (native, expected) in [(Val::Bool(true), Some(true)), (Val::Bool(false), Some(false)), (Val::Null, None)] {
        let native = replace(&row(at()), &[("is_broker_enabled", native)]);
        let mut io = FakeRead::new(vec![Ok(vec![native])]);
        let frame = read(&mut io).await.unwrap();
        let point = frame.properties.unwrap();
        assert_eq!(point.broker_enabled, expected);
        assert_eq!(point.observed_at, at());
        assert_eq!(point.database, frame.database);
        assert_eq!(io.calls.len(), 1);
        assert_eq!(io.calls[0].limit, 2);
        assert!(io.calls[0].sql.contains("d.is_broker_enabled"));
        assert!(io.calls[0].sql.contains("d.name=@culprit_properties_database_name"));
    }
}

fn feature_bits(point: &DatabasePropertiesObservation) -> [Option<bool>; 8] {
    [
        point.encrypted,
        point.ledger_enabled,
        point.change_feed_enabled,
        point.published,
        point.subscribed,
        point.merge_published,
        point.distributor,
        point.accelerated_recovery_enabled,
    ]
}
const FEATURE_COLUMNS: [&str; 8] = [
    "is_encrypted",
    "is_ledger_on",
    "is_change_feed_enabled",
    "is_published",
    "is_subscribed",
    "is_merge_published",
    "is_distributor",
    "is_accelerated_database_recovery_on",
];

#[tokio::test]
async fn independent_catalog_bits_preserve_native_true_false_null_and_never_start_another_read() {
    for (index, column) in FEATURE_COLUMNS.iter().enumerate() {
        for (native, expected) in [(Val::Bool(true), Some(true)), (Val::Bool(false), Some(false)), (Val::Null, None)] {
            let mut io = FakeRead::new(vec![Ok(vec![replace(&row(at()), &[(column, native)])])]);
            let read = read(&mut io).await.unwrap();
            let point = read.properties.unwrap();
            let mut expected_bits = [Some(false); 8];
            expected_bits[index] = expected;
            assert_eq!(feature_bits(&point), expected_bits, "{column}");
            assert_eq!(point.observed_at, at());
            assert_eq!(point.database, read.database);
            assert_eq!(io.calls.len(), 1);
            assert_eq!(io.calls[0].limit, 2);
        }
        for malformed in [Val::Int(2), Val::Text("false".into()), Val::Float(0.0)] {
            let mut io = FakeRead::new(vec![Ok(vec![replace(&row(at()), &[(column, malformed)])])]);
            let frame = read(&mut io).await.unwrap();
            assert_eq!(frame.observed_at, at());
            assert!(frame.properties.is_err(), "{column}");
            assert_eq!(io.calls.len(), 1);
        }
    }
}

#[tokio::test]
async fn unavailable_versioned_columns_preserve_other_same_row_features_and_native_containment_codes() {
    let native = replace(
        &row(at()),
        &[
            ("is_ledger_on", Val::Null),
            ("is_change_feed_enabled", Val::Null),
            ("is_accelerated_database_recovery_on", Val::Null),
            ("is_encrypted", Val::Bool(true)),
            ("is_published", Val::Bool(true)),
            ("containment", Val::Int(255)),
            ("containment_desc", Val::Text("PARTIAL".into())),
        ],
    );
    let mut io = FakeRead::new(vec![Ok(vec![native])]);
    let point = read(&mut io).await.unwrap().properties.unwrap();
    assert_eq!(point.ledger_enabled, None);
    assert_eq!(point.change_feed_enabled, None);
    assert_eq!(point.accelerated_recovery_enabled, None);
    assert_eq!(point.encrypted, Some(true));
    assert_eq!(point.published, Some(true));
    assert_eq!(point.containment.description.as_deref(), Some("PARTIAL"));
    assert_eq!(point.state(DatabasePropertyCodeKind::Containment), None);
    assert_eq!(point.catalog_state.code, Some(0));
    assert_eq!(io.calls.len(), 1);
    for (native, expected) in [
        (Val::Int(0), Some(DatabasePropertyState::NoContainment)),
        (Val::Int(1), Some(DatabasePropertyState::PartialContainment)),
        (Val::Null, None),
    ] {
        let mut io = FakeRead::new(vec![Ok(vec![replace(&row(at()), &[("containment", native)])])]);
        assert_eq!(
            read(&mut io).await.unwrap().properties.unwrap().state(DatabasePropertyCodeKind::Containment),
            expected
        );
    }
}

#[test]
fn new_catalog_capabilities_share_the_same_fixed_singleton_dispatch_and_guard_independent_columns() {
    let sql = query();
    for column in FEATURE_COLUMNS {
        assert!(sql.contains(&format!("COL_LENGTH(N'sys.databases',N'{column}') IS NULL")), "{column}");
        assert!(sql.contains(&format!("CAST(NULL AS bit) AS {column}")), "{column}");
        assert!(sql.contains(&format!(",d.{column}")), "{column}");
    }
    assert!(sql.contains("COL_LENGTH(N'sys.databases',N'containment') IS NULL OR COL_LENGTH(N'sys.databases',N'containment_desc') IS NULL"));
    assert_eq!(sql.matches("sys.sp_executesql @culprit_database_properties").count(), 1);
    assert_eq!(sql.matches("LEFT JOIN sys.databases AS d ON d.name=@culprit_properties_database_name").count(), 1);
    assert!(!sql.contains("dm_tran_persistent_version_store_stats"));
    assert!(!sql.contains("sys.tables"));
}

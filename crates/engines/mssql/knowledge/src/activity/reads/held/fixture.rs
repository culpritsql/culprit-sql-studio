use crate::row::{NativeRow, Val};

pub fn metadata(id: i64) -> NativeRow {
    NativeRow::of(&[
        ("edition", Val::Int(5)),
        ("major", Val::Int(12)),
        ("server_version", Val::Text("12.0.2000.8".into())),
        ("compatibility_level", Val::Int(150)),
        ("reader_login", Val::Text("monitor".into())),
        ("reader_user", Val::Text("monitor".into())),
        ("database_wide", Val::Int(1)),
        ("database_name", Val::Text("shop".into())),
        ("incarnation", Val::Text("logical-guid".into())),
        ("physical_incarnation", Val::Text("physical-guid".into())),
        ("replica_id", Val::Text("91487244-730d-4b83-8e49-d482241c7288".into())),
        ("updateability", Val::Text("READ_WRITE".into())),
        ("observed_at", Val::Text("2020-01-01T06:00:00Z".into())),
        ("native_observed_at", Val::Text("2020-01-01T08:00:00".into())),
        ("session_id", Val::Int(id)),
        ("session_generation", Val::Text("2020-01-01T07:00:00.1533333".into())),
        ("request_id", Val::Int(0)),
        ("request_generation", Val::Text("2020-01-01T07:58:00.3066667".into())),
        ("no_current_request", Val::Int(0)),
        ("scope_basis", Val::Int(1)),
        ("session_database", Val::Text("shop".into())),
        ("command", Val::Text("SELECT".into())),
        ("state", Val::Text("suspended".into())),
        ("program_name", Val::Text("app".into())),
        ("login_name", Val::Text("app_user".into())),
        ("host_name", Val::Text("app_host".into())),
        ("open_transaction_count", Val::Int(1)),
        ("transaction_id", Val::Int(123)),
        ("transaction_start", Val::Text("2020-01-01T07:58:30".into())),
        ("elapsed_ms", Val::Int(100_000)),
        ("last_request_start", Val::Text("2020-01-01T07:55:00".into())),
        ("last_request_end", Val::Text("2020-01-01T07:59:00".into())),
        ("session_cpu_ms", Val::Int(1000)),
        ("session_logical_reads", Val::Int(9007199254740993)),
        ("session_physical_reads", Val::Int(100)),
        ("session_writes", Val::Int(200)),
        ("request_cpu_ms", Val::Int(10)),
        ("request_logical_reads", Val::Int(20)),
        ("request_physical_reads", Val::Int(30)),
        ("request_writes", Val::Int(40)),
        ("wait_type", Val::Text("LCK_M_X".into())),
        ("wait_resource", Val::Null),
        ("wait_ms", Val::Int(40_000)),
        ("blocking_session_id", Val::Int(55)),
        ("blocker_generation", Val::Text("2020-01-01T07:00:00.1533333".into())),
        ("query_hash", Val::Text("0123456789ABCDEF".into())),
        ("sql_handle", Val::Text("AB".repeat(64))),
        ("statement_start", Val::Int(0)),
        ("statement_end", Val::Int(-1)),
        ("request_database_id", Val::Int(7)),
    ])
}

/// SQL Server shows a request like this when its last statement has ended while the request itself still waits.
pub fn awaiting_command(row: &NativeRow) -> NativeRow {
    crate::row::replace(
        row,
        &[
            ("command", Val::Text("AWAITING COMMAND".into())),
            ("query_hash", Val::Null),
            ("sql_handle", Val::Null),
            ("statement_start", Val::Null),
            ("statement_end", Val::Null),
        ],
    )
}

pub fn waiter_row() -> NativeRow {
    crate::row::replace(
        &metadata(42),
        &[
            ("wait_type", Val::Text(crate::activity::waits::COMPILATION_ADMISSION_WAIT.into())),
            ("blocking_session_id", Val::Int(0)),
        ],
    )
}

pub fn details(id: i64, sql: &str) -> NativeRow {
    NativeRow::of(&[
        ("session_id", Val::Int(id)),
        ("session_generation", Val::Text("2020-01-01T07:00:00.1533333".into())),
        ("request_id", Val::Int(0)),
        ("request_generation", Val::Text("2020-01-01T07:58:00.3066667".into())),
        ("matched", Val::Int(1)),
        ("encrypted", Val::Bool(false)),
        ("source_bytes", Val::Int((sql.encode_utf16().count() * 2) as i64)),
        ("payload", Val::Text(sql.into())),
    ])
}

pub fn authority(row: &NativeRow) -> NativeRow {
    let mut columns: Vec<_> = row.columns().map(|(name, value)| (name, value.clone())).collect();
    columns.extend([
        ("selected_database_id", Val::Int(7)),
        ("catalog_database_id", Val::Int(7)),
        ("catalog_database_name", Val::Text(crate::row::text(row, "database_name").unwrap())),
        ("database_created_without_offset", Val::Text("2019-01-01T00:00:00".into())),
        ("database_file_guid", Val::Text("11111111-2222-3333-4444-555555555555".into())),
        ("database_file_create_lsn", Val::Null),
        ("database_guid", Val::Null),
        ("recovery_fork_guid", Val::Null),
    ]);
    columns.extend(crate::activity::reads::held::database_context::fixture::epoch_fields(true));
    NativeRow::of(&columns)
}

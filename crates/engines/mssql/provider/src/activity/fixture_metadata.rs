//! Native Activity metadata shared by the reader fixtures.
use crate::value::{Rec, Val};

pub(crate) fn metadata(id: i64) -> Rec {
    Rec::of(&[
        ("edition", Val::Int(5)),
        ("major", Val::Int(16)),
        ("server_version", Val::Text("16.0.1234.5".into())),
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

#[cfg(any(test, all(feature = "native-test-support", debug_assertions)))]
pub(crate) fn waiter_row() -> Rec {
    crate::resources::test_support::replace(
        &metadata(42),
        &[
            ("wait_type", Val::Text(culprit_mssql_knowledge::activity::waits::COMPILATION_ADMISSION_WAIT.into())),
            ("blocking_session_id", Val::Int(0)),
        ],
    )
}

#[cfg(all(feature = "native-test-support", debug_assertions))]
pub(crate) fn compiler_waiter() -> culprit_mssql_knowledge::activity::MssqlActivityPoint {
    super::rows::record(&waiter_row()).unwrap().unwrap().facts
}

//! Native current request fixtures shared by the pure readers and driver acceptance tests.
use super::{Flavor, MAX_SOURCE_QUERIES, Result};
use crate::reads::{
    native::activity::test_support::{consumers, row},
    session::{Rec, Value},
    testing::Read,
};

pub const UUID: &str = "f54a461c-0001-4000-8000-000000000001";

pub const UID: &str = "q83hHHfky00d9QAi5bwmy+JVlfE=";
pub const BEFORE: &str = "2020-01-01T06:00:00Z";
pub const POINT: &str = "2020-01-01T06:00:00.100000Z";
pub const AFTER: &str = "2020-01-01T06:00:00.800000Z";
const OBSERVED_SECOND: u64 = 1_577_858_400;
pub const STARTED_SECOND: u64 = OBSERVED_SECOND - 100;

pub fn bound(
    at: &str,
    version: &str,
    member: Option<&str>,
    readonly: bool,
    uptime: u64,
    stages: bool,
) -> Vec<Result<Vec<Rec>>> {
    let flavor = Flavor::of_version(version);
    let mut rows = vec![Ok(vec![Rec::from_values(vec![
        ("database_name", "shop".into()),
        ("names_case", 0u64.into()),
        ("server_id", 1u64.into()),
        ("server_name", "fixture".into()),
        ("connection_id", 90u64.into()),
        ("version", version.into()),
        ("login", "reader@%".into()),
        ("performance_schema", 1u64.into()),
        ("read_only", u64::from(readonly).into()),
        ("innodb_read_only", 0u64.into()),
        ("observed_at", at.into()),
    ])])];
    if flavor == Flavor::Mysql || crate::reads::native::local_context::has_mariadb_uid(version) {
        let field = if flavor == Flavor::Mysql { "server_uuid" } else { "server_uid" };
        rows.push(Ok(vec![Rec::from_values(vec![(field, member.map(Value::from).unwrap_or(Value::Null))])]));
    }
    rows.push(Ok(vec![Rec::from_values(vec![("observed_second", OBSERVED_SECOND.into()), ("uptime", uptime.into())])]));
    let mut enabled = consumers(true);
    enabled.push(Rec::from_values(vec![
        ("name", "events_stages_current".into()),
        ("enabled", if stages { "YES" } else { "NO" }.into()),
    ]));
    rows.push(Ok(enabled));
    rows
}

pub fn statement(changes: &[(&str, Value)]) -> Rec {
    let sql = "SELECT private_value FROM orders WHERE id=9264";
    row(7, "Query", true)
        .with_fields(&[
            ("sql_text", sql.into()),
            ("sql_text_bytes", (sql.len() as u64).into()),
            ("is_listed", 0u64.into()),
            ("is_cut", 0u64.into()),
            ("rows_examined", 9_007_199_254_740_993u64.into()),
            ("rows_sent", 0u64.into()),
            ("created_tmp_tables", 1u64.into()),
            ("created_tmp_disk_tables", 0u64.into()),
            ("sort_merge_passes", Value::Null),
        ])
        .with_fields(changes)
}
pub fn stage(changes: &[(&str, Value)]) -> Rec {
    Rec::from_values(vec![
        ("thread_id", 107u64.into()),
        ("event_id", 4u64.into()),
        ("end_event_id", Value::Null),
        ("nesting_event_id", 3u64.into()),
        ("nesting_event_type", "STATEMENT".into()),
        ("event_name", "stage/sql/copy to tmp table".into()),
        ("timer_start_ps", Value::Null),
        ("timer_wait_ps", 0u64.into()),
        ("work_completed", 9_007_199_254_740_993u64.into()),
        ("work_estimated", 9_007_199_254_740_994u64.into()),
    ])
    .with_fields(changes)
}
pub fn reader(after: Vec<Result<Vec<Rec>>>, stage: Result<Vec<Rec>>, last: Rec) -> Read {
    let mut rows = bound(BEFORE, "8.4.0", Some(UUID), false, 100, true);
    rows.push(Ok(vec![statement(&[])]));
    rows.push(stage);
    rows.push(Ok(vec![last]));
    rows.extend(after);
    Read::with(rows).with_native_phases().with_query_budget(MAX_SOURCE_QUERIES, 7)
}

pub fn session_point(changes: &[(&str, Value)]) -> Rec {
    let sql = "ALTER TABLE orders ADD INDEX ix_customer(customer_id)";
    Rec::from_values(vec![
        ("id", 7u64.into()),
        ("db", "shop".into()),
        ("command", "Query".into()),
        ("state", "copy to tmp table".into()),
        ("sql_text", sql.into()),
        ("sql_text_bytes", (sql.len() as u64).into()),
        ("stage", Value::Null),
        ("max_stage", Value::Null),
        ("progress", Value::Null),
        ("observed_at", POINT.into()),
    ])
    .with_fields(changes)
}

pub fn without_performance_schema(at: &str, version: &str) -> Vec<Result<Vec<Rec>>> {
    let mut rows = bound(at, version, None, false, 100, false);
    let context = rows.remove(0).unwrap().remove(0).with_fields(&[("performance_schema", 0u64.into())]);
    vec![Ok(vec![context])]
}

pub fn without_statement_consumers(at: &str) -> Vec<Result<Vec<Rec>>> {
    let mut rows = bound(at, "8.4.0", Some(UUID), false, 100, false);
    let mut disabled = consumers(false);
    disabled.push(Rec::from_values(vec![("name", "events_stages_current".into()), ("enabled", "NO".into())]));
    *rows.last_mut().unwrap() = Ok(disabled);
    rows
}

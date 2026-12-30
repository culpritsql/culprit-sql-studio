//! What the read saw of sessions on real servers that a script had made.
use super::{MAX_LOCK_HEADS, sql};
use crate::row::{NativeRow, Val};
use crate::sql_parameter::SqlParameter;
use serde_json::Value;
use std::collections::BTreeMap;

/// What the read saw on SQL Server 2025, with optimized locking and without. A script played each case, so the
/// statement that took the lock is known. `cursors` was asked for apart, as the read does without the list of locks.
/// SQL Server 2022 said the same in all of them but two. 8v began in the same tick as its request there, which leaves
/// it open, and 4c is recorded there.
pub const RECORDED: &str = include_str!("recorded.jsonl");

/// The same for a login on Azure SQL Database that doesn't own the database and doesn't see its definitions. A 2022 server
/// played it with that edition in the statement, and the cases that begin with a letter were tried only there. The ones
/// with `forced` ran in a database that replaces every constant by a parameter.
pub const RECORDED_FOR_A_GUEST: &str = include_str!("recorded_for_a_guest.jsonl");

/// Whether a statement asks about the locks of heads.
pub fn asks_about_heads(sql: &str) -> bool {
    sql == sql::query()
}

/// The heads that a question names, each by its columns in the statement.
pub fn heads_asked_about(parameters: &[SqlParameter]) -> Vec<BTreeMap<&'static str, &SqlParameter>> {
    let [_, heads @ ..] = parameters else { panic!("the most locks and the heads") };
    assert_eq!(heads.len(), MAX_LOCK_HEADS * sql::HEAD.len());
    let columns = || sql::HEAD.iter().map(|(name, ..)| *name);
    let heads = heads.chunks(sql::HEAD.len()).map(|head| columns().zip(head).collect::<BTreeMap<_, _>>());
    heads.filter(|head| *head["session_id"] != SqlParameter::NullInteger).collect()
}

pub fn recorded(case: &str) -> Value {
    played(RECORDED, case, |_| true)
}

/// The same case on a server on which a request waits for a transaction and not for the lock of a row.
pub fn recorded_with_optimized_locking(case: &str) -> Value {
    played(RECORDED, case, |server| server.contains("optimized locking"))
}

pub fn recorded_for_a_guest(case: &str) -> Value {
    played(RECORDED_FOR_A_GUEST, case, |_| true)
}

fn played(lines: &str, case: &str, on: impl Fn(&str) -> bool) -> Value {
    let mut lines = lines.lines().map(|line| serde_json::from_str::<Value>(line).unwrap());
    let is_it = |line: &Value| line["case"] == case && on(line["server"].as_str().unwrap());
    lines.find(is_it).unwrap_or_else(|| panic!("{case} is recorded"))
}

/// The recorded servers show how a request was started, and they have Service Broker.
pub fn row(ordinal: i64, line: &Value) -> NativeRow {
    let mut columns = vec![
        ("ordinal", Val::Int(ordinal)),
        ("read_at", Val::Text("2026-11-13T11:00:01.1234567Z".into())),
        ("locks", Val::Text(line["locks"].to_string())),
        ("started", Val::Text(line["started"].as_str().unwrap_or("shown").into())),
        ("has_service_broker", Val::Bool(line["has_service_broker"].as_bool().unwrap_or(true))),
    ];
    for column in [
        "list",
        "locks_held",
        "all_visible",
        "clr_enabled",
        "still_runs",
        "still_idle",
        "named_as_blocker",
        "command",
        "nest_level",
        "requests",
        "transaction_name",
        "transaction_type",
        "opened_by_user",
        "enlisted",
        "bound",
        "module_type",
        "native",
        "event_type",
        "sent_as_such",
        "named_parameters",
        "connections",
        "began_in_last_request",
        "cursors",
    ] {
        let value = match &line["look"][column] {
            Value::Bool(value) => Val::Bool(*value),
            Value::Number(value) => Val::Int(value.as_i64().unwrap()),
            Value::String(value) => Val::Text(value.clone()),
            _ => Val::Null,
        };
        columns.push((column, value));
    }
    NativeRow::new(columns)
}

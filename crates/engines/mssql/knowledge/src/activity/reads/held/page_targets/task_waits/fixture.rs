use crate::activity::reads::held::fixture::details;
use crate::activity::reads::held::page_targets::fixture::{CHECK_AFTER, HEADER_AFTER, HEADER_BEFORE, SQL_TEXT};
use crate::row::{NativeRow, Val, replace};
use crate::session::ReadResult;

pub fn task_row(address: &str, context: i64) -> NativeRow {
    replace(
        &crate::activity::reads::held::page_targets::fixture::page_wait(42, "CXCONSUMER", ""),
        &[
            ("task_address", Val::Text(address.into())),
            ("task_session_id", Val::Int(42)),
            ("task_request_id", Val::Int(0)),
            ("task_execution_context_id", Val::Int(context)),
            ("task_wait_type", Val::Text("PAGELATCH_EX".into())),
            ("task_wait_duration_ms", Val::Int(9007199254740993)),
            ("task_resource_description", Val::Text("7:1:4144".into())),
            ("task_resource_address", Val::Text("00000000DDDD0001".into())),
            ("task_blocking_address", Val::Text("00000000AAAA0001".into())),
            ("task_blocking_session_id", Val::Int(-4)),
            ("task_blocking_execution_context_id", Val::Null),
        ],
    )
}

pub fn buffer_resource(page: u32, task: &str) -> String {
    format!(
        "7:1:{page} (LATCH 0x0000000BF6759098: Class: BUFFER KP: 0 SH: 0 UP: 0 EX: 1 DT: 0 Sublatch: 0 HasWaiters: 1 Task: 0x{task} AnyReleasor: 0)"
    )
}

pub fn checked(ordinal: usize, row: &NativeRow) -> NativeRow {
    let participant = crate::activity::reads::held::page_targets::fixture::participant(ordinal, row);
    let mut fields = participant.columns().map(|(key, value)| (key, value.clone())).collect::<Vec<_>>();
    fields.push(("waits_listed", Val::Bool(true)));
    for (output, input) in [
        ("checked_task_address", "task_address"),
        ("checked_task_session_id", "task_session_id"),
        ("checked_task_request_id", "task_request_id"),
        ("checked_task_execution_context_id", "task_execution_context_id"),
        ("checked_task_wait_type", "task_wait_type"),
        ("checked_task_resource", "task_resource_description"),
    ] {
        fields.push((output, crate::activity::reads::held::rows::value(row, input).unwrap().clone()));
    }
    NativeRow::of(&fields)
}

/// The check of several requests at once. Each task that still waits for a page has a row of its own.
pub fn checks_of(rows: &[NativeRow]) -> Vec<NativeRow> {
    apart(&rows.iter().enumerate().map(|(index, row)| checked(index, row)).collect::<Vec<_>>())
}

/// The same rows as SQL Server sends them for several requests: first the requests, and then the tasks.
pub fn apart(checked: &[NativeRow]) -> Vec<NativeRow> {
    let is_of_a_task = |name: &str| name.starts_with("checked_task_");
    let is_of_both = |name: &str| name == "waits_listed";
    let without = |row: &NativeRow, hidden: &dyn Fn(&str) -> bool| {
        NativeRow::new(row.columns().map(|(name, value)| (name, if hidden(name) { Val::Null } else { value.clone() })))
    };
    let waits = |row: &&NativeRow| {
        ["checked_task_address", "checked_task_wait_type"].iter().all(|name| row.get(name) != Some(&Val::Null))
    };
    let requests = checked.iter().map(|row| without(row, &is_of_a_task));
    let tasks = checked.iter().filter(waits).map(|row| without(row, &|name| !is_of_a_task(name) && !is_of_both(name)));
    requests.chain(tasks).collect()
}

pub fn replies(rows: Vec<NativeRow>) -> Vec<ReadResult<Vec<NativeRow>>> {
    let checks = checks_of(&rows);
    let mut replies = crate::activity::reads::held::page_targets::fixture::successful_replies(rows);
    replies[2] = Ok(checks.clone());
    replies[HEADER_BEFORE] = Ok(vec![crate::activity::reads::held::page_targets::fixture::header(0, 4144)]);
    replies[HEADER_AFTER] = Ok(vec![crate::activity::reads::held::page_targets::fixture::header(0, 4144)]);
    replies[SQL_TEXT] = Ok(vec![details(0, "SELECT * FROM dbo.orders WHERE value=N'private-task-canary'")]);
    replies[CHECK_AFTER] = Ok(checks);
    replies
}

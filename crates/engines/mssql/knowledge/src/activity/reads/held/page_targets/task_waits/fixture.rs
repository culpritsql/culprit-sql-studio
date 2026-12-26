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

pub fn replies(rows: Vec<NativeRow>) -> Vec<ReadResult<Vec<NativeRow>>> {
    let checks = rows.iter().enumerate().map(|(index, row)| checked(index, row)).collect::<Vec<_>>();
    let mut replies = crate::activity::reads::held::page_targets::fixture::successful_replies(rows);
    replies[2] = Ok(checks.clone());
    replies[HEADER_BEFORE] = Ok(vec![crate::activity::reads::held::page_targets::fixture::header(0, 4144)]);
    replies[HEADER_AFTER] = Ok(vec![crate::activity::reads::held::page_targets::fixture::header(0, 4144)]);
    replies[SQL_TEXT] = Ok(vec![details(0, "SELECT * FROM dbo.orders WHERE value=N'private-task-canary'")]);
    replies[CHECK_AFTER] = Ok(checks);
    replies
}

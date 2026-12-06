//! Scripted native page-target rows for Workspace binding conformance tests.
use super::{fields, rows::PageAddress, task_waits};
use crate::{
    activity::{database_context, fixture_metadata::metadata as activity_metadata},
    read::{ReadError, scripted_input::replace as replace_native},
    value::{Rec, Val},
};
use culprit_mssql_knowledge::row::NativeRow;
use std::collections::BTreeSet;

pub type Reply = std::result::Result<Vec<NativeRow>, ReadError>;

pub const TASK_CHECK_AFTER: usize = 9;
pub const HOLDER_FINAL_HEADER: usize = 13;

fn native<'a>(row: &'a Rec, name: &str) -> &'a Val {
    row.columns().find(|(key, _)| *key == name).map(|(_, value)| value).unwrap()
}

fn replace_rec(row: &Rec, edits: &[(&str, Val)]) -> Rec {
    Rec::from_native(replace_native(&row.clone().into_native(), edits))
}

fn merge_rec(row: &Rec, extra: &Rec, additional: &[(&str, Val)]) -> Rec {
    let mut values = row.columns().map(|(name, value)| (name, value.clone())).collect::<Vec<_>>();
    for (name, value) in extra.columns().map(|(name, value)| (name, value.clone())).chain(additional.iter().cloned()) {
        if let Some((_, prior)) = values.iter_mut().find(|(key, _)| *key == name) {
            *prior = value;
        } else {
            values.push((name, value));
        }
    }
    Rec::of(&values)
}

pub fn platform_azure() -> NativeRow {
    replace_native(&crate::instance::test_support::metadata().into_native(), &[("edition", Val::Int(5))])
}

pub fn context() -> NativeRow {
    context_rec().into_native()
}

fn context_rec() -> Rec {
    let base = database_context::fixture::row(5);
    let mut values = base.columns().map(|(key, value)| (key, value.clone())).collect::<Vec<_>>();
    values.extend([
        ("page_info_available", Val::Int(1)),
        ("page_permission", Val::Int(1)),
        ("task_visibility", Val::Bool(true)),
    ]);
    replace_rec(&Rec::of(&values), &[("session_id", Val::Null)])
}

pub fn metadata(session: i64) -> NativeRow {
    activity_metadata(session).into_native()
}

pub fn details(id: i64, sql: &str) -> NativeRow {
    details_rec(id, sql).into_native()
}

fn details_rec(id: i64, sql: &str) -> Rec {
    Rec::of(&[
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

fn healthy_resources_rec() -> Rec {
    replace_rec(
        &crate::resources::test_support::latest_row("2020-01-01T05:59:59Z"),
        &[
            ("observed_at", Val::Text("2020-01-01T06:00:00Z".into())),
            ("avg_cpu_percent", Val::Float(0.0)),
            ("avg_instance_cpu_percent", Val::Float(0.0)),
            ("max_worker_percent", Val::Float(0.0)),
            ("avg_data_io_percent", Val::Float(0.0)),
            ("avg_log_write_percent", Val::Float(0.0)),
        ],
    )
}

pub fn page_wait(session: i64, wait_type: &str, address: &str) -> NativeRow {
    page_wait_rec(session, wait_type, address).into_native()
}

fn page_wait_rec(session: i64, wait_type: &str, address: &str) -> Rec {
    task_waits::no_task(&replace_rec(
        &activity_metadata(session),
        &[
            ("wait_type", Val::Text(wait_type.into())),
            ("wait_resource", Val::Text(address.into())),
            ("elapsed_ms", Val::Int(1)),
            ("wait_ms", Val::Int(1)),
            ("blocking_session_id", Val::Int(-5)),
            ("blocker_generation", Val::Null),
        ],
    ))
}

pub fn task_row(address: &str, context: i64) -> NativeRow {
    task_row_rec(address, context).into_native()
}

fn task_row_rec(address: &str, context: i64) -> Rec {
    replace_rec(
        &page_wait_rec(42, "CXCONSUMER", ""),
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

fn participant_rec(ordinal: usize, row: &Rec) -> Rec {
    let mut values = vec![
        ("ordinal", Val::Int(ordinal as i64)),
        ("observed_at", Val::Text("2020-01-01T06:00:00Z".into())),
        ("checked_plan_handle", Val::Text("CD".repeat(64))),
        ("checked_plan_hash", Val::Text("FEDCBA9876543210".into())),
    ];
    for (output, input) in [
        ("checked_session_id", "session_id"),
        ("checked_session_generation", "session_generation"),
        ("checked_request_id", "request_id"),
        ("checked_request_generation", "request_generation"),
        ("checked_sql_handle", "sql_handle"),
        ("checked_begin", "statement_start"),
        ("checked_end", "statement_end"),
        ("checked_database_id", "request_database_id"),
        ("checked_wait_type", "wait_type"),
        ("checked_wait_resource", "wait_resource"),
        ("checked_query_hash", "query_hash"),
    ] {
        values.push((output, native(row, input).clone()));
    }
    Rec::of(&values)
}

fn checked_task_rec(ordinal: usize, row: &Rec) -> Rec {
    let participant = participant_rec(ordinal, row);
    let mut fields = participant.columns().map(|(key, value)| (key, value.clone())).collect::<Vec<_>>();
    for (output, input) in [
        ("checked_task_address", "task_address"),
        ("checked_task_session_id", "task_session_id"),
        ("checked_task_request_id", "task_request_id"),
        ("checked_task_execution_context_id", "task_execution_context_id"),
        ("checked_task_wait_type", "task_wait_type"),
        ("checked_task_resource", "task_resource_description"),
    ] {
        fields.push((output, native(row, input).clone()));
    }
    Rec::of(&fields)
}

pub fn header(ordinal: usize, page: i64) -> NativeRow {
    header_rec(ordinal, page).into_native()
}

fn header_rec(ordinal: usize, page: i64) -> Rec {
    let mut values = fields::NATIVE_FIELDS.iter().map(|name| (*name, Val::Null)).collect::<Vec<_>>();
    values.extend([
        ("ordinal", Val::Int(ordinal as i64)),
        ("observed_at", Val::Text("2020-01-01T06:00:00Z".into())),
        ("target_database_id", Val::Int(7)),
        ("target_file_id", Val::Int(1)),
        ("target_page_id", Val::Int(page)),
        ("file_guid", Val::Text("native-file-guid".into())),
        ("file_create_lsn", Val::Text("0".into())),
        ("file_type", Val::Int(0)),
        ("file_state", Val::Int(0)),
        ("catalog_object_id", Val::Int(9007199)),
        ("schema_name", Val::Text("dbo".into())),
        ("object_name", Val::Text("orders".into())),
        ("object_created_without_offset", Val::Text("2019-02-01T04:00:00".into())),
        ("object_modified_without_offset", Val::Text("2019-03-01T04:00:00".into())),
        ("catalog_index_id", Val::Int(1)),
        ("index_name", Val::Text("PK_orders".into())),
        ("index_type", Val::Int(1)),
        ("catalog_partition_id", Val::Int(9007199254740993)),
        ("catalog_partition_number", Val::Null),
        ("catalog_hobt_id", Val::Int(9007199254740994)),
    ]);
    replace_rec(
        &Rec::of(&values),
        &[
            ("database_id", Val::Int(7)),
            ("file_id", Val::Int(1)),
            ("page_id", Val::Int(page)),
            ("page_header_version", Val::Int(1)),
            ("page_type", Val::Int(1)),
            ("page_level", Val::Int(0)),
            ("object_id", Val::Int(9007199)),
            ("index_id", Val::Int(1)),
            ("partition_id", Val::Int(9007199254740993)),
            ("alloc_unit_id", Val::Int(9007199254740995)),
            ("page_lsn", Val::Text("00000001:00000002:0003".into())),
            ("next_page_file_id", Val::Int(0)),
            ("next_page_page_id", Val::Int(0)),
        ],
    )
}

fn successful_rec_replies(rows: Vec<Rec>) -> Vec<Vec<Rec>> {
    let participants = rows.iter().enumerate().map(|(index, row)| participant_rec(index, row)).collect::<Vec<_>>();
    let addresses = rows
        .iter()
        .filter_map(|row| {
            if let Val::Text(resource) = native(row, "wait_resource") { PageAddress::parse(resource) } else { None }
        })
        .collect::<BTreeSet<_>>();
    let headers = addresses
        .iter()
        .enumerate()
        .map(|(ordinal, address)| header_rec(ordinal, i64::from(address.page)))
        .collect::<Vec<_>>();
    let texts = rows
        .iter()
        .map(|row| {
            let Val::Int(id) = native(row, "session_id") else { panic!() };
            details_rec(*id, "SELECT * FROM dbo.orders WHERE value=N'private-page-canary'")
        })
        .collect();
    vec![
        vec![context_rec()],
        rows,
        participants.clone(),
        vec![healthy_resources_rec()],
        headers.clone(),
        texts,
        vec![healthy_resources_rec()],
        headers,
        participants,
        vec![context_rec()],
    ]
}

fn wrap_azure_source(mut core: Vec<Vec<Rec>>) -> Vec<Reply> {
    let mut replies = Vec::with_capacity(core.len() + 2);
    replies.push(Ok(vec![platform_azure()]));
    for rows in core.drain(..) {
        replies.push(Ok(rows.into_iter().map(Rec::into_native).collect()));
    }
    replies.push(Ok(vec![context()]));
    replies
}

pub fn coordinator_replies(rows: Vec<NativeRow>) -> Vec<Reply> {
    wrap_azure_source(successful_rec_replies(rows.into_iter().map(Rec::from_native).collect()))
}

pub fn task_replies(rows: Vec<NativeRow>) -> Vec<Reply> {
    let rows = rows.into_iter().map(Rec::from_native).collect::<Vec<_>>();
    let checks = rows.iter().enumerate().map(|(index, row)| checked_task_rec(index, row)).collect::<Vec<_>>();
    let mut core = successful_rec_replies(rows);
    core[2] = checks.clone();
    core[4] = vec![header_rec(0, 4144)];
    core[7] = vec![header_rec(0, 4144)];
    core[5] = vec![details_rec(42, "SELECT * FROM dbo.orders WHERE value=N'private-task-canary'")];
    core[8] = checks;
    wrap_azure_source(core)
}

fn holder_point(task: &Rec, owners: &[Rec]) -> Vec<Rec> {
    let mut rows = vec![merge_rec(task, &checked_task_rec(0, task), &[("actor_user_process", Val::Bool(true))])];
    rows.extend(owners.iter().map(|owner| {
        merge_rec(
            owner,
            &participant_rec(1, owner),
            &[
                ("task_visibility", Val::Bool(true)),
                ("actor_user_process", Val::Bool(true)),
                ("holder_task_address", Val::Text("00000000AAAA0001".into())),
                ("holder_session_id", Val::Int(43)),
                ("holder_request_id", Val::Int(0)),
                ("holder_execution_context_id", Val::Int(0)),
            ],
        )
    }));
    rows
}

pub fn holder_task_row() -> NativeRow {
    replace_native(
        &task_row("0000000000000101", 1),
        &[("task_blocking_session_id", Val::Int(43)), ("task_blocking_execution_context_id", Val::Int(0))],
    )
}

pub fn holder_replies() -> Vec<Reply> {
    let task = Rec::from_native(holder_task_row());
    let owner = activity_metadata(43);
    let checks = vec![checked_task_rec(0, &task)];
    let mut core = successful_rec_replies(vec![task.clone()]);
    core[2] = checks.clone();
    core[4] = vec![header_rec(0, 4144)];
    core[7] = vec![header_rec(0, 4144)];
    core[5] = vec![details_rec(42, "SELECT * FROM dbo.orders WHERE value=N'private-task-canary'")];
    core[8] = checks;
    let healthy = core[3].clone();
    core[1] = holder_point(&task, std::slice::from_ref(&owner));
    core.extend([
        vec![details_rec(43, "INSERT dbo.orders(id) VALUES(7)")],
        healthy,
        vec![header_rec(0, 4144)],
        holder_point(&task, &[owner]),
        vec![context_rec()],
    ]);
    wrap_azure_source(core)
}

pub fn writer_replies() -> Vec<Reply> {
    const STATEMENT: &str = "INSERT INTO dbo.orders(id) VALUES (1)";
    let plan = format!(
        "<ShowPlanXML><BatchSequence><Batch><Statements><StmtSimple StatementText=\"{STATEMENT}\" StatementType=\"INSERT\"><QueryPlan><RelOp NodeId=\"1\" PhysicalOp=\"Clustered Index Insert\" LogicalOp=\"Insert\" EstimateRows=\"1\" EstimateRebinds=\"0\" EstimateRewinds=\"0\" EstimateCPU=\"0.001\" EstimateIO=\"0.01\" EstimatedTotalSubtreeCost=\"0.1\" Parallel=\"false\"><Update><Object Database=\"[shop]\" Schema=\"[dbo]\" Table=\"[orders]\" Index=\"[PK_orders]\"/></Update></RelOp></QueryPlan></StmtSimple></Statements></Batch></BatchSequence></ShowPlanXML>"
    );
    let wait = page_wait_rec(42, "PAGELATCH_EX", "7:1:4144");
    let writer = activity_metadata(43);
    let mut core = successful_rec_replies(vec![wait.clone()]);
    let healthy = core[3].clone();
    let payload = Rec::of(&[
        ("ordinal", Val::Int(0)),
        ("statement_bytes", Val::Int((STATEMENT.encode_utf16().count() * 2) as i64)),
        ("statement", Val::Text(STATEMENT.into())),
        ("plan_bytes", Val::Int((plan.encode_utf16().count() * 2) as i64)),
        ("plan", Val::Text(plan)),
        ("encrypted", Val::Bool(false)),
    ]);
    core.extend([
        vec![merge_rec(&writer, &participant_rec(0, &writer), &[]), merge_rec(&wait, &participant_rec(1, &wait), &[])],
        healthy.clone(),
        vec![payload],
        vec![participant_rec(0, &writer), participant_rec(1, &wait)],
        healthy,
        vec![header_rec(0, 4144)],
        vec![context_rec()],
    ]);
    wrap_azure_source(core)
}

pub fn activity_replies(rows: Vec<NativeRow>) -> Vec<Reply> {
    vec![Ok(vec![platform_azure()]), Ok(vec![context()]), Ok(rows), Ok(vec![context()])]
}

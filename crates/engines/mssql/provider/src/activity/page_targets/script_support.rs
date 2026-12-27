//! Scripted native page-target rows for Workspace binding conformance tests.
use super::{fields, rows::PageAddress, task_waits};
use crate::read::ReadError;
use crate::value::Val;
pub use culprit_mssql_knowledge::activity::reads::held::fixture::awaiting_command;
use culprit_mssql_knowledge::activity::reads::held::fixture::metadata as activity_metadata;
use culprit_mssql_knowledge::row::{NativeRow, replace as replace_native};
use std::collections::BTreeSet;

pub type Reply = std::result::Result<Vec<NativeRow>, ReadError>;

pub const TASK_CHECK_AFTER: usize = 9;
pub const HOLDER_FINAL_HEADER: usize = 13;

fn native<'a>(row: &'a NativeRow, name: &str) -> &'a Val {
    row.columns().find(|(key, _)| *key == name).map(|(_, value)| value).unwrap()
}

fn merge_rec(row: &NativeRow, extra: &NativeRow, additional: &[(&str, Val)]) -> NativeRow {
    let mut values = row.columns().map(|(name, value)| (name, value.clone())).collect::<Vec<_>>();
    for (name, value) in extra.columns().map(|(name, value)| (name, value.clone())).chain(additional.iter().cloned()) {
        if let Some((_, prior)) = values.iter_mut().find(|(key, _)| *key == name) {
            *prior = value;
        } else {
            values.push((name, value));
        }
    }
    NativeRow::of(&values)
}

pub fn platform_azure() -> NativeRow {
    crate::instance::test_support::azure_metadata()
}

pub fn context() -> NativeRow {
    let base = culprit_mssql_knowledge::activity::reads::held::database_context::fixture::row(5);
    let mut values = base.columns().map(|(key, value)| (key, value.clone())).collect::<Vec<_>>();
    values.extend([
        ("page_info_available", Val::Int(1)),
        ("page_permission", Val::Int(1)),
        ("task_visibility", Val::Bool(true)),
        ("waits_listed", Val::Bool(true)),
    ]);
    replace_native(&NativeRow::of(&values), &[("session_id", Val::Null)])
}

pub fn metadata(session: i64) -> NativeRow {
    activity_metadata(session)
}

pub use culprit_mssql_knowledge::activity::reads::held::fixture::details;

fn healthy_resources_rec() -> NativeRow {
    replace_native(
        &culprit_mssql_knowledge::resources::reads::history::fixture::latest_row("2020-01-01T05:59:59Z"),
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
    task_waits::no_task(&replace_native(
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
    replace_native(
        &page_wait(42, "CXCONSUMER", ""),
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

/// What SQL Server says about one request when the collector looks at it again.
pub fn participant(ordinal: usize, row: &NativeRow) -> NativeRow {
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
    NativeRow::of(&values)
}

fn checked_task_rec(ordinal: usize, row: &NativeRow) -> NativeRow {
    let participant = participant(ordinal, row);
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
        fields.push((output, native(row, input).clone()));
    }
    NativeRow::of(&fields)
}

pub fn header(ordinal: usize, page: i64) -> NativeRow {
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
    replace_native(
        &NativeRow::of(&values),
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

fn successful_rec_replies(rows: Vec<NativeRow>) -> Vec<Vec<NativeRow>> {
    let participants = rows.iter().enumerate().map(|(index, row)| participant(index, row)).collect::<Vec<_>>();
    let addresses = rows
        .iter()
        .filter_map(|row| {
            if let Val::Text(resource) = native(row, "wait_resource") { PageAddress::parse(resource) } else { None }
        })
        .collect::<BTreeSet<_>>();
    let headers = addresses
        .iter()
        .enumerate()
        .map(|(ordinal, address)| header(ordinal, i64::from(address.page)))
        .collect::<Vec<_>>();
    // Only a request with a statement has a text to read. All of these run the same one.
    let texts = rows.iter().any(|row| !matches!(native(row, "sql_handle"), Val::Null));
    let texts = texts.then(|| vec![details(0, "SELECT * FROM dbo.orders WHERE value=N'private-page-canary'")]);
    let mut replies = vec![vec![context()], rows, participants.clone(), vec![healthy_resources_rec()], headers.clone()];
    replies.extend(texts);
    replies.extend([vec![healthy_resources_rec()], headers, participants, vec![context()]]);
    replies
}

fn wrap_azure_source(mut core: Vec<Vec<NativeRow>>) -> Vec<Reply> {
    let mut replies = Vec::with_capacity(core.len() + 2);
    replies.push(Ok(vec![platform_azure()]));
    for rows in core.drain(..) {
        replies.push(Ok(rows));
    }
    replies.push(Ok(vec![context()]));
    replies
}

pub fn coordinator_replies(rows: Vec<NativeRow>) -> Vec<Reply> {
    wrap_azure_source(successful_rec_replies(rows))
}

pub fn task_replies(rows: Vec<NativeRow>) -> Vec<Reply> {
    let checks = rows.iter().enumerate().map(|(index, row)| checked_task_rec(index, row)).collect::<Vec<_>>();
    let mut core = successful_rec_replies(rows);
    core[2] = checks.clone();
    core[4] = vec![header(0, 4144)];
    core[7] = vec![header(0, 4144)];
    core[5] = vec![details(0, "SELECT * FROM dbo.orders WHERE value=N'private-task-canary'")];
    core[8] = checks;
    wrap_azure_source(core)
}

fn holder_point(task: &NativeRow, owners: &[NativeRow]) -> Vec<NativeRow> {
    let mut rows = vec![merge_rec(task, &checked_task_rec(0, task), &[("actor_user_process", Val::Bool(true))])];
    rows.extend(owners.iter().map(|owner| {
        merge_rec(
            owner,
            &participant(1, owner),
            &[
                ("task_visibility", Val::Bool(true)),
                ("waits_listed", Val::Bool(true)),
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
    holder_replies_of(holder_task_row(), activity_metadata(43))
}

/// The task that waits, and the request that the server names as the holder of its page.
pub fn holder_replies_of(task: NativeRow, owner: NativeRow) -> Vec<Reply> {
    let checks = vec![checked_task_rec(0, &task)];
    let mut core = successful_rec_replies(vec![task.clone()]);
    core[2] = checks.clone();
    core[4] = vec![header(0, 4144)];
    core[7] = vec![header(0, 4144)];
    core[5] = vec![details(0, "SELECT * FROM dbo.orders WHERE value=N'private-task-canary'")];
    core[8] = checks;
    let healthy = core[3].clone();
    core[1] = holder_point(&task, std::slice::from_ref(&owner));
    core.extend([
        vec![details(0, "INSERT dbo.orders(id) VALUES(7)")],
        healthy,
        vec![header(0, 4144)],
        holder_point(&task, &[owner]),
        vec![context()],
    ]);
    wrap_azure_source(core)
}

/// What a server answers when somebody asks which requests plan to write to a page. The last row is the request that
/// waits for the page, and the others may write. A row without a session stands for a request that has ended. The plan
/// of every other one inserts into the table of the page.
pub fn writer_checks(rows: &[NativeRow], database: &str) -> Vec<Vec<NativeRow>> {
    const STATEMENT: &str = "INSERT INTO dbo.orders(id) VALUES (1)";
    let plan = format!(
        "<ShowPlanXML><BatchSequence><Batch><Statements><StmtSimple StatementText=\"{STATEMENT}\" StatementType=\"INSERT\"><QueryPlan><RelOp NodeId=\"1\" PhysicalOp=\"Clustered Index Insert\" LogicalOp=\"Insert\" EstimateRows=\"1\" EstimateRebinds=\"0\" EstimateRewinds=\"0\" EstimateCPU=\"0.001\" EstimateIO=\"0.01\" EstimatedTotalSubtreeCost=\"0.1\" Parallel=\"false\"><Update><Object Database=\"[{database}]\" Schema=\"[dbo]\" Table=\"[orders]\" Index=\"[PK_orders]\"/></Update></RelOp></QueryPlan></StmtSimple></Statements></Batch></BatchSequence></ShowPlanXML>"
    );
    let is_there = |row: &&NativeRow| !matches!(native(row, "session_id"), Val::Null);
    let checks = rows.iter().enumerate().map(|(index, row)| participant(index, row)).collect::<Vec<_>>();
    let requests = rows.iter().zip(&checks).map(|(row, check)| merge_rec(row, check, &[])).collect();
    let (waiter, candidates) = rows.split_last().unwrap();
    if !is_there(&waiter) {
        // Nobody asks for a plan when nobody waits any more.
        return vec![requests];
    }
    let Val::Text(resource) = native(waiter, "wait_resource") else { panic!("{waiter:?}") };
    let page = PageAddress::parse(resource).unwrap().page;
    let payload = |ordinal: usize| {
        NativeRow::of(&[
            ("ordinal", Val::Int(ordinal as i64)),
            ("statement_bytes", Val::Int((STATEMENT.encode_utf16().count() * 2) as i64)),
            ("statement", Val::Text(STATEMENT.into())),
            ("plan_bytes", Val::Int((plan.encode_utf16().count() * 2) as i64)),
            ("plan", Val::Text(plan.clone())),
            ("statement_changing", Val::Bool(false)),
            ("plan_changing", Val::Bool(false)),
            ("encrypted", Val::Bool(false)),
        ])
    };
    let payloads = candidates.iter().enumerate().filter(|(_, row)| is_there(row)).map(|(ordinal, _)| payload(ordinal));
    vec![
        requests,
        vec![healthy_resources_rec()],
        payloads.collect(),
        checks,
        vec![healthy_resources_rec()],
        vec![header(0, i64::from(page))],
    ]
}

pub fn writer_replies() -> Vec<Reply> {
    let wait = page_wait(42, "PAGELATCH_EX", "7:1:4144");
    let mut core = successful_rec_replies(vec![wait.clone()]);
    core.extend(writer_checks(&[activity_metadata(43), wait], "shop"));
    core.push(vec![context()]);
    wrap_azure_source(core)
}

pub fn activity_replies(rows: Vec<NativeRow>) -> Vec<Reply> {
    vec![Ok(vec![platform_azure()]), Ok(vec![context()]), Ok(rows), Ok(vec![context()])]
}

use super::{MAX_PAGES, fields, rows::PageAddress, shared_tempdb::fixture::on_a_server, task_waits};
use crate::activity::reads::held::fixture::{details, metadata, of_procedure, procedure};
use crate::activity::reads::held::{ActivityReader, IdentityDetail, ReadOptions};
use crate::activity::reads::roster::fixture::poll;
use crate::catalog::reads::index_operations::fixture::layout_row;
use crate::catalog::reads::index_operations::targeted::fixture::point_row;
use crate::reads::{Answers, CUSTOMER_VALUE, refused};
use crate::row::{NativeRow, Val, replace};
use crate::session::ReadResult;
use crate::session::scripted::FakeRead;
use culprit_protocol::CollectionBudget;
use std::collections::BTreeSet;

/// The page that a task waits for while its request waits elsewhere, and what the task runs.
pub fn waiting_task(session: i64, address: &str) -> NativeRow {
    let task = task_waits::fixture::task_row(&format!("{session:016X}"), 1);
    let task: Vec<_> = task.columns().filter(|(name, _)| name.starts_with("task_")).collect();
    let task: Vec<_> = task.into_iter().map(|(name, value)| (name, value.clone())).collect();
    let own = [("task_session_id", Val::Int(session)), ("task_resource_description", Val::Text(address.into()))];
    replace(&replace(&page_wait(session, "CXCONSUMER", ""), &task), &own)
}

/// Everybody who waits for the pages of a database: one request for each of them, or a request and a task of another one that
/// wait for the same page.
pub fn recordings() -> Vec<Answers> {
    let requests =
        (1..=MAX_PAGES).map(|pages| waits_for(pages, |page| page_wait(42 + page, "PAGELATCH_EX", &here(page))));
    requests.chain([with_a_task()]).collect()
}

/// Both requests run a procedure. A login that may not see the tasks finds only the first one.
fn with_a_task() -> Answers {
    let waits = [page_wait(42, "PAGELATCH_EX", &here(0)), waiting_task(43, &here(0))];
    let waits = waits.map(|row| replace(&row, &[("sql_handle", procedure())])).to_vec();
    let mut answers = pages(1);
    for (parts, mut rows) in answers_about(waits) {
        if parts == CHECKED_REQUESTS {
            rows.truncate(1);
        }
        answers.push((parts, rows));
    }
    answers
}

/// The same after a poll that saw the requests. One of the servers refuses to show tasks. The last page is in a database that
/// only a poll of the whole server is about.
pub fn recordings_of_tasks() -> Vec<Answers> {
    let mut recordings: Vec<_> = recordings().into_iter().map(after_a_poll).collect();
    let mut refusing = recordings[0].clone();
    refusing.insert(0, (&["sys.dm_os_waiting_tasks", "LIKE 'PAGELATCH"], refused()));
    let elsewhere = after_a_poll(waits_elsewhere(on_a_server(&waiting_task(42, ELSEWHERE))));
    recordings.extend([refusing, super::shared_tempdb::fixture::recording_of_tasks(), elsewhere]);
    recordings
}

/// A read about a whole server also proves which tempdb it has.
pub fn after_a_poll(answers: Answers) -> Answers {
    let of_tempdb: Answers = vec![(&["tempdb_database_id"], vec![super::shared_tempdb::fixture::tempdb(None)])];
    [poll(waits_in(&answers)), answers, of_tempdb].concat()
}

/// The number of a database that the connection isn't in, and one of its pages.
pub const OTHER_DATABASE: i64 = 9;
pub const ELSEWHERE: &str = "9:1:500";

/// The answers about a page in a database whose catalog isn't at hand.
pub fn waits_elsewhere(wait: NativeRow) -> Answers {
    let mut answers: Answers = vec![
        (&["sys.dm_db_page_info("], vec![header_elsewhere()]),
        (&["OBJECT_SCHEMA_NAME("], vec![name_elsewhere(Some("orders"))]),
    ];
    answers.extend(answers_about(vec![wait]));
    answers
}

/// What the table of that page is called, if the login may see it.
pub fn name_elsewhere(table: Option<&str>) -> NativeRow {
    let text = |value: Option<&str>| value.map_or(Val::Null, |value| Val::Text(value.into()));
    NativeRow::of(&[
        ("database_id", Val::Int(OTHER_DATABASE)),
        ("object_id", Val::Int(9_007_199)),
        ("schema_name", text(table.map(|_| "sales"))),
        ("object_name", text(table)),
    ])
}

pub fn header_elsewhere() -> NativeRow {
    let nameless = super::sql::FROM_THE_CATALOG.map(|(name, _)| (name, Val::Null));
    let there = [("target_database_id", Val::Int(OTHER_DATABASE)), ("database_id", Val::Int(OTHER_DATABASE))];
    replace(&replace(&header(0, 500), &nameless), &there)
}

/// A poll saw one request wait for a page. A client sent the text of the first one, and the second one runs a procedure. The
/// page of the last one is in tempdb.
pub fn recordings_of_one_request() -> Vec<Answers> {
    let of = |handle: Val| {
        let answers = waits_for(1, |page| {
            replace(&page_wait(42, "PAGELATCH_EX", &here(page)), &[("sql_handle", handle.clone())])
        });
        [poll(waits_in(&answers)), answers].concat()
    };
    vec![of(Val::Text("AB".repeat(64))), of(procedure()), of_a_page_in_tempdb()]
}

/// Everybody shares tempdb, so its page is looked at alone.
fn of_a_page_in_tempdb() -> Answers {
    let header = super::shared_tempdb::fixture::tempdb_header(0);
    let mut answers: Answers = vec![(&["sys.dm_db_page_info("], vec![header])];
    answers.extend(answers_about(vec![page_wait(42, "PAGELATCH_EX", "2:1:4144")]));
    [poll(waits_in(&answers)), answers].concat()
}

fn here(page: i64) -> String {
    format!("7:1:{}", 4144 + page)
}

/// The proof of the owner names the view too, without this alias.
const WAITS: &[&str] = &["sys.dm_exec_requests r"];
/// The requests are checked with their tasks if one of them has some.
const CHECKED_REQUESTS: &[&str] = &["checked_session_id"];
const CHECKED_TASKS: &[&str] = &["checked_session_id", "checked_task_address"];

pub fn waits_in(answers: &Answers) -> Vec<NativeRow> {
    answers.iter().find(|(parts, _)| *parts == WAITS).unwrap().1.clone()
}

/// The answers for these waits, checked twice. All of them run one statement.
pub fn answers_about(waits: Vec<NativeRow>) -> Answers {
    let numbered = |build: fn(usize, &NativeRow) -> NativeRow| {
        waits.iter().enumerate().map(|(index, row)| build(index, row)).collect::<Vec<_>>()
    };
    let sql = format!("UPDATE dbo.orders SET customer='{CUSTOMER_VALUE}'");
    let is_procedure = *native(&waits[0], "sql_handle") == procedure();
    let text = if is_procedure { of_procedure(0, &sql) } else { details(0, &sql) };
    vec![
        (&["sys.dm_exec_sql_text("], vec![text]),
        (CHECKED_TASKS, task_waits::fixture::checks_of(&waits)),
        (CHECKED_REQUESTS, numbered(participant)),
        (WAITS, waits),
    ]
}

/// The answers about the first page if only this one waits for it.
pub fn recordings_of(wait: NativeRow) -> Answers {
    waits_for(1, |_| wait.clone())
}

fn waits_for(count: usize, wait: impl Fn(i64) -> NativeRow) -> Answers {
    [pages(count), answers_about((0..count as i64).map(wait).collect())].concat()
}

/// Each page is in its own partition, so each one takes a part of the statement about their index.
fn pages(count: usize) -> Answers {
    let every = |build: &dyn Fn(i64) -> NativeRow| (0..count as i64).map(build).collect::<Vec<_>>();
    let partition = |page| Val::Int(1 + page);
    let header = |page| replace(&header(page as usize, 4144 + page), &[("catalog_partition_number", partition(page))]);
    let point =
        |page| replace(&point_row(), &[("target_ordinal", Val::Int(page)), ("partition_number", partition(page))]);
    vec![
        (&["sys.dm_db_page_info("], every(&header)),
        (&["@operational_id"], vec![layout_row(true, &[])]),
        (&["sys.dm_db_index_operational_stats("], every(&point)),
    ]
}

pub const HEADER_BEFORE: usize = 4;

pub const HEADER_AFTER: usize = 7;

pub const CHECK_AFTER: usize = 8;

pub const SQL_TEXT: usize = 5;

pub const FINAL_CONTEXT: usize = 9;

pub fn reader(replies: Vec<ReadResult<Vec<NativeRow>>>) -> ActivityReader<FakeRead> {
    reader_with_identity(replies, IdentityDetail::AzureDatabase)
}

pub fn reader_with_native(io: FakeRead) -> ActivityReader<FakeRead> {
    ActivityReader::new(
        io,
        ReadOptions { budget: CollectionBudget::default(), identity: IdentityDetail::AzureDatabase },
        "fixture.invalid".into(),
        1433,
    )
}

pub fn reader_with_identity(
    replies: Vec<ReadResult<Vec<NativeRow>>>,
    identity: IdentityDetail,
) -> ActivityReader<FakeRead> {
    ActivityReader::new(
        FakeRead::new(replies),
        ReadOptions { budget: CollectionBudget::default(), identity },
        "fixture.invalid".into(),
        1433,
    )
}

pub fn context() -> NativeRow {
    page_context(5)
}

pub fn boxed_context() -> NativeRow {
    page_context(3)
}

pub fn page_context(edition: i64) -> NativeRow {
    let base = crate::activity::reads::held::database_context::fixture::row(edition);
    let mut values = base.columns().map(|(key, value)| (key, value.clone())).collect::<Vec<_>>();
    values.extend([
        ("page_info_available", Val::Int(1)),
        ("page_permission", Val::Int(1)),
        ("task_visibility", Val::Bool(true)),
        ("waits_listed", Val::Bool(true)),
    ]);
    replace(&NativeRow::of(&values), &[("session_id", Val::Null)])
}

pub fn page_wait(session: i64, wait_type: &str, address: &str) -> NativeRow {
    crate::activity::reads::held::page_targets::task_waits::no_task(&replace(
        &metadata(session),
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

pub fn native<'a>(row: &'a NativeRow, name: &str) -> &'a Val {
    row.columns().find(|(key, _)| *key == name).map(|(_, value)| value).unwrap()
}

pub fn healthy_resources() -> NativeRow {
    replace(
        &crate::resources::reads::history::fixture::latest_row("2020-01-01T05:59:59Z"),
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
    replace(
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

/// The same page for a login that may not see its object.
pub fn without_object(header: &NativeRow) -> NativeRow {
    let hidden =
        ["catalog_object_id", "catalog_index_id", "catalog_partition_id", "index_type", "schema_name", "object_name"];
    replace(header, &hidden.map(|name| (name, Val::Null)))
}

/// The same answers for a login that may not see the objects of pages.
pub fn without_objects(replies: Vec<ReadResult<Vec<NativeRow>>>) -> Vec<ReadResult<Vec<NativeRow>>> {
    let is_a_page = |row: &NativeRow| row.columns().any(|(name, _)| name == "catalog_object_id");
    let hide = |row: NativeRow| if is_a_page(&row) { without_object(&row) } else { row };
    replies.into_iter().map(|reply| reply.map(|rows| rows.into_iter().map(hide).collect())).collect()
}

/// What one look at a page reads, if its waiter can't be followed to it.
pub fn one_look(header: NativeRow) -> [ReadResult<Vec<NativeRow>>; 2] {
    [Ok(vec![healthy_resources()]), Ok(vec![header])]
}

pub fn successful_replies(rows: Vec<NativeRow>) -> Vec<ReadResult<Vec<NativeRow>>> {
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
    let texts = texts.then(|| Ok(vec![details(0, "SELECT * FROM dbo.orders WHERE value=N'private-page-canary'")]));
    let mut replies = vec![
        Ok(vec![context()]),
        Ok(rows),
        Ok(participants.clone()),
        Ok(vec![healthy_resources()]),
        Ok(headers.clone()),
    ];
    replies.extend(texts);
    replies.extend([Ok(vec![healthy_resources()]), Ok(headers), Ok(participants), Ok(vec![context()])]);
    replies
}

pub const LAYOUT: usize = 6;

pub const POINT: usize = 8;

pub fn replies(rows: Vec<NativeRow>) -> Vec<ReadResult<Vec<NativeRow>>> {
    let mut replies = successful_replies(rows);
    let headers = match &replies[HEADER_BEFORE] {
        Ok(headers) => {
            headers.iter().map(|row| replace(row, &[("catalog_partition_number", Val::Int(1))])).collect::<Vec<_>>()
        }
        Err(_) => panic!("successful header fixture"),
    };
    replies[HEADER_BEFORE] = Ok(headers.clone());
    replies[HEADER_AFTER] = Ok(headers);
    replies.insert(LAYOUT, Ok(vec![layout_row(true, &[])]));
    replies.insert(POINT, Ok(vec![point_row()]));
    replies
}

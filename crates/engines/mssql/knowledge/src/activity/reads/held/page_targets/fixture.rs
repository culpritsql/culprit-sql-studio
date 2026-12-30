use crate::activity::reads::held::fixture::{details, metadata};
use crate::activity::reads::held::page_targets::fields;
use crate::activity::reads::held::page_targets::rows::PageAddress;
use crate::activity::reads::held::{ActivityReader, IdentityDetail, ReadOptions};
use crate::catalog::reads::index_operations::fixture::layout_row;
use crate::catalog::reads::index_operations::targeted::fixture::point_row;
use crate::row::{NativeRow, Val, replace};
use crate::session::ReadResult;
use crate::session::scripted::FakeRead;
use culprit_protocol::CollectionBudget;
use std::collections::BTreeSet;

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

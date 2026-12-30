use super::{fields, workload_group};
use crate::activity::reads::held::fixture::{details, metadata, of_procedure, procedure};
use crate::activity::reads::held::{ActivityReader, IdentityDetail, ReadOptions};
use crate::activity::reads::roster::fixture::poll;
use crate::reads::{Answers, CUSTOMER_VALUE, on_version, recorded_version};
use crate::request_work::memory::capture::fixture::listed;
use crate::row::{NativeRow, Val, replace};
use crate::scan::areas::request_memory::bounded_budget;
use crate::session::ReadResult;
use crate::session::scripted::FakeRead;
use culprit_protocol::CollectionBudget;
use culprit_protocol::SourceShutdown;

pub fn context() -> NativeRow {
    crate::activity::reads::held::database_context::fixture::row(5)
}

pub fn columns() -> Vec<NativeRow> {
    fields::columns()
}

/// The same as an answer. None if this statement doesn't ask which columns the server has.
pub fn asked_columns(sql: &str) -> Option<Vec<NativeRow>> {
    let asks = |shared_scope, workload_groups| sql == fields::inventory_sql(shared_scope, workload_groups);
    let asks_for_it = asks(false, false) || asks(true, false) || asks(true, true);
    asks_for_it.then(columns)
}

pub fn row() -> NativeRow {
    let mut values = metadata(42).columns().map(|(key, value)| (key.to_owned(), value.clone())).collect::<Vec<_>>();
    for (name, value) in [
        ("grant_session_id", Val::Int(42)),
        ("grant_request_id", Val::Int(0)),
        ("grant_requested_without_offset", Val::Text("2020-01-01T07:58:01".into())),
        ("grant_granted_without_offset", Val::Text("2020-01-01T07:58:01.003".into())),
        ("grant_observed_without_offset", Val::Text("2020-01-01T08:00:00".into())),
        ("grant_sql_handle", Val::Text("AB".repeat(64))),
        ("grant_plan_handle", Val::Text("CD".repeat(64))),
        ("request_plan_handle", Val::Text("CD".repeat(64))),
        ("grant_pool_id", Val::Int(2)),
        ("grant_group_id", Val::Int(7)),
        ("request_group_id", Val::Int(7)),
        ("grant_semaphore_id", Val::Int(0)),
        ("grant_requested_memory_kb", Val::Int(9_007_199_254_740_993)),
        ("grant_required_memory_kb", Val::Int(64)),
        ("grant_granted_memory_kb", Val::Int(65_536)),
        ("grant_used_memory_kb", Val::Int(0)),
        ("grant_max_used_memory_kb", Val::Int(8192)),
        ("grant_ideal_memory_kb", Val::Null),
        ("grant_wait_time_ms", Val::Null),
        ("grant_timeout_sec", Val::Int(25)),
        ("grant_dop", Val::Int(1)),
        ("grant_reserved_worker_count", Val::Int(1)),
        ("grant_used_worker_count", Val::Int(1)),
        ("grant_max_used_worker_count", Val::Int(1)),
        ("grant_queue_id", Val::Null),
        ("grant_wait_order", Val::Null),
        ("grant_is_next_candidate", Val::Null),
        ("grant_is_small", Val::Int(0)),
        ("grant_query_cost", Val::Float(1.25)),
        ("resource_pool_id", Val::Null),
        ("resource_resource_semaphore_id", Val::Null),
        ("resource_available_memory_kb", Val::Null),
        ("resource_granted_memory_kb", Val::Null),
        ("resource_grantee_count", Val::Null),
        ("resource_waiter_count", Val::Null),
    ] {
        values.push((name.into(), value));
    }
    NativeRow::of(&values.iter().map(|(key, value)| (key.as_str(), value.clone())).collect::<Vec<_>>())
}

/// Servers of every age, and logins that see less of them. Each shows one queue that the read describes as a whole, and one
/// with more requests than that.
pub fn recordings() -> Vec<Answers> {
    let without = |columns: Vec<NativeRow>, part: &str| -> Vec<NativeRow> {
        columns.into_iter().filter(|column| !column.string("name").contains(part)).collect()
    };
    let oldest = without(columns(), "worker_count");
    let inventories = [
        (None, columns()),
        (Some(16), without(columns(), "resource.")),
        (Some(11), without(oldest.clone(), "resource.")),
        (Some(11), oldest),
        (Some(17), workload_group::fixture::columns(false)),
        (Some(17), workload_group::fixture::columns(true)),
    ];
    let described = bounded_budget(&CollectionBudget::default()).max_snapshot_rows as usize;
    let mut recordings = Vec::new();
    for (version, columns) in inventories {
        for requests in [1, described + 1] {
            recordings.push(version.map(on_version).into_iter().chain(queue_of(requests, &columns, false)).collect());
        }
    }
    for version in [None, Some(11)] {
        recordings.push(version.map(on_version).into_iter().chain(queue_of(1, &columns(), true)).collect());
    }
    recordings
}

/// The same after a poll that saw the request wait. Its query costs more, or nobody could tell the two reads apart.
pub fn recordings_of_one_request() -> Vec<Answers> {
    let mut recordings = recordings();
    for answers in &mut recordings {
        for (_, waits) in answers.iter_mut().filter(|(parts, _)| [QUEUE, OF_THIS_SESSION].contains(parts)) {
            *waits = waits.iter().map(|row| replace(row, &[("grant_query_cost", Val::Float(2.5))])).collect();
        }
        let waits = answers.iter().find(|(parts, _)| *parts == QUEUE).unwrap().1[..1].to_vec();
        let begins = usize::from(recorded_version(answers).is_some());
        answers.splice(begins..begins, poll(waits));
    }
    recordings
}

const QUEUE: &[&str] = &["FROM sys.dm_exec_query_memory_grants"];
const OF_THIS_SESSION: &[&str] = &["CHARINDEX(CONCAT(',',mg.session_id"];

fn queue_of(requests: usize, columns: &[NativeRow], in_procedure: bool) -> Answers {
    let sql = format!("SELECT * FROM dbo.orders WHERE customer='{CUSTOMER_VALUE}'");
    let mut waits = replace(
        &workload_group::fixture::row(),
        &[("wait_type", Val::Text("RESOURCE_SEMAPHORE".into())), ("blocking_session_id", Val::Int(0))],
    );
    let mut text = details(0, &sql);
    if in_procedure {
        waits = replace(&waits, &["sql_handle", "grant_sql_handle"].map(|name| (name, procedure())));
        text = of_procedure(0, &sql);
    }
    vec![
        (&["sys.dm_exec_sql_text("], vec![text]),
        (OF_THIS_SESSION, vec![waits.clone()]),
        (&["mg.resource_semaphore_id AS semaphore_id"], vec![listed(42, None, true)]),
        (QUEUE, vec![waits; requests]),
        (&["sys.dm_exec_query_memory_grants"], columns.to_vec()),
    ]
}

pub fn reader(replies: Vec<ReadResult<Vec<NativeRow>>>) -> ActivityReader<FakeRead> {
    reader_with_identity(replies, IdentityDetail::Endpoint)
}

pub fn reader_with_identity(
    replies: Vec<ReadResult<Vec<NativeRow>>>,
    identity: IdentityDetail,
) -> ActivityReader<FakeRead> {
    reader_with_options(FakeRead::new(replies), ReadOptions { budget: CollectionBudget::default(), identity })
}

pub fn reader_with_options(io: FakeRead, options: ReadOptions) -> ActivityReader<FakeRead> {
    ActivityReader::new(io, options, "fixture.invalid".into(), 1433)
}

pub fn successful() -> ActivityReader<FakeRead> {
    reader(vec![
        Ok(vec![crate::plan_cache::reads::grants::fixture::platform()]),
        Ok(vec![context()]),
        Ok(columns()),
        Ok(vec![row()]),
        Ok(vec![details(0, "SELECT * FROM dbo.orders WHERE id=42")]),
        Ok(vec![context()]),
    ])
}

pub fn set_shutdown(reader: &mut ActivityReader<FakeRead>, shutdown: SourceShutdown) {
    reader.fixture_session_mut().shutdown = shutdown;
}

pub fn closed(reader: &ActivityReader<FakeRead>) -> u32 {
    reader.session().closed
}

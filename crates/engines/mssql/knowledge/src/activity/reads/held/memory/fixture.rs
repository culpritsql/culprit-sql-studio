use crate::activity::reads::held::fixture::{details, metadata};
use crate::activity::reads::held::memory::fields;
use crate::activity::reads::held::{ActivityReader, IdentityDetail, ReadOptions};
use crate::row::{NativeRow, Val};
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

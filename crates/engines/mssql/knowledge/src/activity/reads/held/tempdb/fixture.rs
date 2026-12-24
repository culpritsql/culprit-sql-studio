use crate::activity::reads::held::fixture::{details, metadata};
use crate::activity::reads::held::page_targets::fixture::participant;
use crate::activity::reads::held::{ActivityReader, IdentityDetail, ReadOptions};
use crate::row::{NativeRow, Val, replace};
use crate::session::ReadResult;
use crate::session::scripted::FakeRead;
use culprit_protocol::CollectionBudget;

pub fn context() -> NativeRow {
    let base = crate::activity::reads::held::fixture::authority(&metadata(42));
    let mut values = base.columns().map(|(key, value)| (key, value.clone())).collect::<Vec<_>>();
    values.push(("task_space_permission", Val::Int(1)));
    replace(&NativeRow::of(&values), &[("session_id", Val::Null)])
}

pub fn task(execution: i64) -> NativeRow {
    let base = metadata(42);
    let mut values = base.columns().map(|(key, value)| (key, value.clone())).collect::<Vec<_>>();
    values.extend([
        ("task_session_id", Val::Int(42)),
        ("task_request_id", Val::Int(0)),
        ("task_execution_context_id", Val::Int(execution)),
        ("task_database_id", Val::Int(2)),
        ("user_allocated_pages", Val::Int(i64::MAX)),
        ("user_deallocated_pages", Val::Int(0)),
        ("internal_allocated_pages", Val::Null),
        ("internal_deallocated_pages", Val::Int(9007199254740993)),
    ]);
    NativeRow::of(&values)
}

pub fn reader(replies: Vec<ReadResult<Vec<NativeRow>>>) -> ActivityReader<FakeRead> {
    ActivityReader::new(
        FakeRead::new(replies),
        ReadOptions {
            budget: crate::scan::areas::task_space::bounded_budget(&CollectionBudget::default()),
            identity: IdentityDetail::AzureDatabase,
        },
        "fixture.invalid".into(),
        1433,
    )
}

pub fn replies(tasks: Vec<NativeRow>) -> Vec<ReadResult<Vec<NativeRow>>> {
    let check = participant(0, &task(0));
    vec![
        Ok(vec![context()]),
        Ok(tasks),
        Ok(vec![check.clone()]),
        Ok(vec![details(42, "SELECT value FROM dbo.orders WHERE id=42")]),
        Ok(vec![check]),
        Ok(vec![context()]),
    ]
}

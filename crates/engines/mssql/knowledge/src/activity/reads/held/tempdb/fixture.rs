use super::MAX_NATIVE_ROWS;
use crate::activity::reads::held::fixture::of_procedure;
use crate::activity::reads::held::fixture::{details, metadata, procedure};
use crate::activity::reads::held::page_targets::fixture::participant;
use crate::activity::reads::held::{ActivityReader, IdentityDetail, ReadOptions};
use crate::reads::{Answers, CUSTOMER_VALUE};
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

/// What the server answers if no task fits.
pub fn no_task() -> NativeRow {
    replace(&task(0), &[("task_session_id", Val::Null)])
}

/// Two tasks of one request, which runs a statement of its client first and one of a procedure then. The third answer is cut,
/// so the task that holds much is asked for on its own.
pub fn recordings() -> Vec<Answers> {
    let sql = format!("SELECT '{CUSTOMER_VALUE}'");
    let answers = |handle: Val, text| {
        let task = |execution| replace(&task(execution), &[("sql_handle", handle.clone())]);
        vec![
            (&["checked_session_id"] as &[_], vec![participant(0, &task(0))]),
            (&["sys.dm_exec_sql_text("], vec![text]),
            (&["sys.dm_db_task_space_usage"], vec![task(0), task(1)]),
        ]
    };
    let handle = Val::Text("AB".repeat(64));
    let of_a_client = answers(handle.clone(), details(0, &sql));
    let mut cut = of_a_client.clone();
    cut.pop();
    // It holds 1 GB, so it opens an incident.
    let holds_much = [
        ("sql_handle", handle),
        ("user_allocated_pages", Val::Int(131_072)),
        ("internal_allocated_pages", Val::Int(9_007_199_254_740_993)),
    ];
    cut.push((&["sys.dm_db_task_space_usage", ">=@P2"], vec![replace(&task(500), &holds_much)]));
    cut.push((&["sys.dm_db_task_space_usage"], (0..=MAX_NATIVE_ROWS as i64).map(task).collect()));
    vec![of_a_client, answers(procedure(), of_procedure(0, &sql)), cut]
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
        Ok(vec![details(0, "SELECT value FROM dbo.orders WHERE id=42")]),
        Ok(vec![check]),
        Ok(vec![context()]),
    ]
}

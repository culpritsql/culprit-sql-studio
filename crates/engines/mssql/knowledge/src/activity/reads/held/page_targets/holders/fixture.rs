use crate::activity::reads::held::fixture::{PROCEDURE, details, metadata, of_procedure, procedure, running};
use crate::activity::reads::held::page_targets::fixture::{context, header, participant, recordings_of};
use crate::activity::reads::roster::fixture::poll;
use crate::reads::{Answers, CUSTOMER_VALUE};
use crate::row::{NativeRow, Val, replace};
use crate::session::ReadResult;

/// The one who holds the page runs another statement than the task that waits for it.
const HOLDER: &str = "CCDD";

/// A client sent the text of the first holder, and the other one runs a procedure.
pub fn recordings() -> Vec<Answers> {
    let sql = format!("INSERT dbo.orders(customer) VALUES('{CUSTOMER_VALUE}')");
    let of = |holder: NativeRow, parts: &'static [&'static str], text| {
        let task = task_row();
        let mut answers = poll(vec![task.clone(), holder.clone()]);
        answers.extend([
            (&["holder_task_address"] as &[_], point(&task, &[holder])),
            (&["@tasks.nodes("], point(&task, &[])),
            (parts, vec![text]),
        ]);
        answers.extend(recordings_of(task));
        answers
    };
    let in_procedure = replace(&metadata(43), &[("sql_handle", procedure())]);
    vec![
        of(running(&metadata(43), HOLDER), &["sys.dm_exec_sql_text(", HOLDER], details(0, &sql)),
        of(in_procedure, &["sys.dm_exec_sql_text(", PROCEDURE], of_procedure(0, &sql)),
    ]
}

pub fn task_row() -> NativeRow {
    replace(
        &crate::activity::reads::held::page_targets::task_waits::fixture::task_row("0000000000000101", 1),
        &[("task_blocking_session_id", Val::Int(43)), ("task_blocking_execution_context_id", Val::Int(0))],
    )
}

pub fn merge(row: &NativeRow, extra: &NativeRow, additional: &[(&str, Val)]) -> NativeRow {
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

pub fn point(task: &NativeRow, owners: &[NativeRow]) -> Vec<NativeRow> {
    let mut rows = vec![merge(
        task,
        &crate::activity::reads::held::page_targets::task_waits::fixture::checked(0, task),
        &[("actor_user_process", Val::Bool(true))],
    )];
    rows.extend(owners.iter().map(|owner| {
        merge(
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

pub fn replies() -> Vec<ReadResult<Vec<NativeRow>>> {
    replies_of(task_row(), metadata(43))
}

/// The task that waits, and the request that the server names as the holder of its page.
pub fn replies_of(task: NativeRow, owner: NativeRow) -> Vec<ReadResult<Vec<NativeRow>>> {
    let mut replies = crate::activity::reads::held::page_targets::task_waits::fixture::replies(vec![task.clone()]);
    let healthy = replies[3].as_ref().unwrap().clone();
    replies[1] = Ok(point(&task, std::slice::from_ref(&owner)));
    replies.extend([
        Ok(vec![details(0, "INSERT dbo.orders(id) VALUES(7)")]),
        Ok(healthy),
        Ok(vec![header(0, 4144)]),
        Ok(point(&task, &[owner])),
        Ok(vec![context()]),
    ]);
    replies
}

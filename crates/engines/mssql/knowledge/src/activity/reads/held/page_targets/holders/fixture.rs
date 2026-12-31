use crate::activity::reads::held::fixture::{PROCEDURE, details, metadata, of_procedure, procedure, running};
use crate::activity::reads::held::page_targets::fixture::{
    ELSEWHERE, context, header, participant, recordings_of, waiting_task, waits_elsewhere,
};
use crate::activity::reads::held::page_targets::shared_tempdb::{self, fixture::on_a_server};
use crate::activity::reads::roster::fixture::poll;
use crate::reads::{Answers, CUSTOMER_VALUE};
use crate::row::{NativeRow, Val, replace};
use crate::session::ReadResult;

/// The one who holds the page runs another statement than the task that waits for it.
const HOLDER: &str = "CCDD";

/// A client sent the text of the first holder, and the second one runs a procedure. The page of the third one is in tempdb,
/// and the last one is in a database that only a poll of the whole server is about.
pub fn recordings() -> Vec<Answers> {
    let sql = format!("INSERT dbo.orders(customer) VALUES('{CUSTOMER_VALUE}')");
    let of = |task: NativeRow, holder: NativeRow, page: Answers| {
        let is_procedure = holder.get("sql_handle") == Some(&procedure());
        let text: Answers = match is_procedure {
            true => vec![(&["sys.dm_exec_sql_text(", PROCEDURE], vec![of_procedure(0, &sql)])],
            false => vec![(&["sys.dm_exec_sql_text(", HOLDER], vec![details(0, &sql)])],
        };
        let mut answers = poll(vec![task.clone(), holder.clone()]);
        answers.push((&["holder_task_address"], point(&task, &[holder])));
        answers.extend(text.into_iter().chain(page));
        answers.push((&["tempdb_database_id"], vec![shared_tempdb::fixture::tempdb(None)]));
        answers
    };
    let holder = running(&metadata(43), HOLDER);
    let in_procedure = replace(&metadata(43), &[("sql_handle", procedure())]);
    let in_tempdb = blocked(&waiting_task(42, "2:1:4144"));
    let elsewhere = on_a_server(&blocked(&waiting_task(42, ELSEWHERE)));
    vec![
        of(task_row(), holder.clone(), recordings_of(task_row())),
        of(task_row(), in_procedure, recordings_of(task_row())),
        of(in_tempdb.clone(), holder.clone(), shared_tempdb::fixture::of_a_task(in_tempdb)),
        of(elsewhere.clone(), on_a_server(&holder), waits_elsewhere(elsewhere)),
    ]
}

pub fn task_row() -> NativeRow {
    blocked(&crate::activity::reads::held::page_targets::task_waits::fixture::task_row("0000000000000101", 1))
}

/// SQL Server names session 43 as the one that holds the page.
pub fn blocked(task: &NativeRow) -> NativeRow {
    replace(task, &[("task_blocking_session_id", Val::Int(43)), ("task_blocking_execution_context_id", Val::Int(0))])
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

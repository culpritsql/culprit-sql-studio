//! What an Azure SQL database answers to a whole provider about its pages. Knowledge has the answers to its own questions,
//! and the provider asks for the platform before them and for the database once more after them.
use crate::read::ReadError;
use crate::value::Val;
use culprit_mssql_knowledge::activity::reads::held::page_targets::{
    fixture::{CHECK_AFTER, healthy_resources, native, successful_replies},
    holders, task_waits,
    writers::fixture::{STATEMENT, metadata_point, payload, write_plan},
};
use culprit_mssql_knowledge::row::{NativeRow, replace};

pub use culprit_mssql_knowledge::activity::reads::held::fixture::{awaiting_command, metadata};
pub use culprit_mssql_knowledge::activity::reads::held::page_targets::{
    fixture::{context, header, page_wait, participant},
    holders::fixture::task_row as holder_task_row,
    task_waits::fixture::{buffer_resource, task_row},
};

pub type Reply = std::result::Result<Vec<NativeRow>, ReadError>;

pub const TASK_CHECK_AFTER: usize = CHECK_AFTER + 1;
pub const HOLDER_FINAL_HEADER: usize = 13;

fn of_a_provider(knowledge: Vec<Reply>) -> Vec<Reply> {
    let mut replies = vec![Ok(vec![crate::instance::test_support::azure_metadata()])];
    replies.extend(knowledge);
    replies.push(Ok(vec![context()]));
    replies
}

pub fn coordinator_replies(rows: Vec<NativeRow>) -> Vec<Reply> {
    of_a_provider(successful_replies(rows))
}

pub fn task_replies(rows: Vec<NativeRow>) -> Vec<Reply> {
    of_a_provider(task_waits::fixture::replies(rows))
}

pub fn holder_replies() -> Vec<Reply> {
    of_a_provider(holders::fixture::replies())
}

/// The task that waits, and the request that the server names as the holder of its page.
pub fn holder_replies_of(task: NativeRow, owner: NativeRow) -> Vec<Reply> {
    of_a_provider(holders::fixture::replies_of(task, owner))
}

/// What a server answers when somebody asks which requests plan to write to a page. The last row is the request that
/// waits for the page, and the others may write. A row without a session stands for a request that has ended. The plan
/// of every other one inserts into the table of the page.
pub fn writer_checks(rows: &[NativeRow], database: &str) -> Vec<Vec<NativeRow>> {
    let is_there = |row: &&NativeRow| !matches!(native(row, "session_id"), Val::Null);
    let requests = rows.iter().enumerate().map(|(index, row)| metadata_point(index, row)).collect();
    let (waiter, candidates) = rows.split_last().unwrap();
    if !is_there(&waiter) {
        // Nobody asks for a plan when nobody waits any more.
        return vec![requests];
    }
    let Val::Text(resource) = native(waiter, "wait_resource") else { panic!("{waiter:?}") };
    let page = super::rows::PageAddress::parse(resource).unwrap().page;
    let plan = write_plan().replace("[shop]", &format!("[{database}]"));
    let writes = |at: usize| replace(&payload(STATEMENT, &plan), &[("ordinal", Val::Int(at as i64))]);
    let payloads = candidates.iter().enumerate().filter(|(_, row)| is_there(row)).map(|(at, _)| writes(at));
    vec![
        requests,
        vec![healthy_resources()],
        payloads.collect(),
        rows.iter().enumerate().map(|(index, row)| participant(index, row)).collect(),
        vec![healthy_resources()],
        vec![header(0, i64::from(page))],
    ]
}

pub fn activity_replies(rows: Vec<NativeRow>) -> Vec<Reply> {
    of_a_provider(vec![Ok(vec![context()]), Ok(rows)])
}

pub fn writer_replies() -> Vec<Reply> {
    let wait = page_wait(42, "PAGELATCH_EX", "7:1:4144");
    let mut replies = successful_replies(vec![wait.clone()]);
    replies.extend(writer_checks(&[metadata(43), wait], "shop").into_iter().map(Ok));
    replies.push(Ok(vec![context()]));
    of_a_provider(replies)
}

//! A parallel request whose worker waits for a page that another request holds.

use super::investigation_case::{Case, GENERAL, GENERAL_ANSWER, NEIGHBOR, Told, columns};
use super::scripted_server::{AZURE, Answers, Owner, Reply, Right, Script, Server, Wait, native, text, with};
use chrono::{DateTime, TimeDelta, Utc};
use culprit_model::ErrorCode;
use culprit_mssql::row::{NativeRow, Val};
use culprit_mssql::sql_parameter::SqlParameter;
use culprit_mssql_provider::native_test_support::scripted::{activity_metadata, page_targets, refusal};

/// The request whose workers do the work while it waits for them.
const COORDINATOR: i64 = 42;
/// The request that holds the page.
const HOLDER: i64 = 43;
const TASKS: &str = "mssql.page-wait-tasks";
const HOLDERS: &str = "mssql.focused-page-task-holders";

/// The text of a statement belongs to one request, so its row has to name the same one as the others.
fn of_these_requests(replies: Vec<Reply>, requests: &[&NativeRow]) -> Vec<Reply> {
    let value =
        |row: &NativeRow, name: &str| row.columns().find(|(column, _)| *column == name).map(|(_, value)| value.clone());
    let named = |row: NativeRow| {
        let session = value(&row, "session_id");
        let request = requests.iter().find(|request| session.is_some() && value(request, "session_id") == session);
        match (request, value(&row, "payload")) {
            (Some(request), Some(_)) => {
                with(&row, &[("request_generation", value(request, "request_generation").unwrap())])
            }
            _ => row,
        }
    };
    replies.into_iter().map(|reply| reply.map(|rows| rows.into_iter().map(named).collect())).collect()
}

fn waiting_task(server: &Server, now: DateTime<Utc>, waited_ms: i64) -> Option<NativeRow> {
    let task = with(&page_targets::holder_task_row(), &[("task_wait_duration_ms", Val::Int(waited_ms))]);
    server.found(COORDINATOR, now).map(|request| with(&task, &columns(&request)))
}

fn tasks(server: &Server, _: &[SqlParameter], now: DateTime<Utc>) -> Vec<Reply> {
    let task = waiting_task(server, now, 4_000).unwrap();
    of_these_requests(page_targets::task_replies(vec![task.clone()]), &[&task]).into_iter().skip(2).collect()
}

fn holders(server: &Server, _: &[SqlParameter], now: DateTime<Utc>) -> Vec<Reply> {
    let task = waiting_task(server, now, 6_000).unwrap();
    let began = text(native(now - TimeDelta::seconds(9)));
    let holder = with(
        &server.row(&activity_metadata(HOLDER), now),
        &[("request_generation", began.clone()), ("transaction_start", began), ("elapsed_ms", Val::Int(9_000))],
    );
    let replies = page_targets::holder_replies_of(task.clone(), holder.clone());
    of_these_requests(replies, &[&task, &holder]).into_iter().skip(2).collect()
}

const SCRIPTS: [Script; 2] = [
    Script {
        recipe: TASKS,
        asks: |_, sql| sql.contains("sys.dm_os_waiting_tasks") && !sql.contains("holder_task_address"),
        answers: tasks,
    },
    Script { recipe: HOLDERS, asks: |_, sql| sql.contains("holder_task_address"), answers: holders },
];

const LONG_RUNNING: &str = "Long-running request";
const TASK_WAIT: &str = "A parallel query waited for a page in memory";
/// What the history of the long-running request says about its tasks.
const ONE_WAITED: &str =
    "When the follow-up looked, one of this query's tasks waited for a page, in memory or from disk.";
const NONE_WAITED: &str =
    "none of this query's tasks waited for a page, in memory or from disk. The query may have ended";
const PARTLY_SEEN: &str =
    "The follow-up didn't see all tasks of this query, so it can't say how many waited for a page.";
const WAITED: &str = "A task of session 42 waited 4.0 s for page 7:1:4144 in memory (PAGELATCH_EX).";

/// A request whose workers wait for a page while it waits for them.
fn case() -> Case {
    let trigger = Wait {
        session: COORDINATOR,
        kind: "CXCONSUMER",
        page: "",
        ms: 65_000,
        has_statement: true,
        owner: Owner::Nobody,
    };
    let holder = vec![
        WAITED,
        "A task of session 42 had waited 6.0 s for page 7:1:4144 (PAGELATCH_EX) when SQL Server named session 43 as the \
         one that held it. SQL Server doesn't say since when it held the page.",
        "This does not establish the statement that acquired the latch or its share of the wait.",
        "INSERT dbo.orders(id) VALUES(?)",
        "app_user",
    ];
    Case {
        edition: AZURE,
        trigger,
        ends_after: None,
        scripts: SCRIPTS.to_vec(),
        plan: None,
        lacks: None,
        names_right: None,
        stops_after: None,
        asked: vec![TASKS, HOLDERS, GENERAL, GENERAL],
        statements: 41,
        told: vec![
            Told { title: LONG_RUNNING, session: COORDINATOR, says: vec![GENERAL_ANSWER], said: vec![ONE_WAITED] },
            Told { title: LONG_RUNNING, session: NEIGHBOR, says: vec![GENERAL_ANSWER], said: vec![] },
            Told { title: TASK_WAIT, session: COORDINATOR, says: holder, said: vec![] },
        ],
    }
}

#[tokio::test(start_paused = true)]
async fn a_parallel_request_gets_its_general_answer_its_tasks_and_the_holder_of_their_page() {
    let asked = case().holds().await;
    let at = |question| asked.iter().find(|(recipe, _)| *recipe == question).unwrap().1;
    let until_holder = at(HOLDERS) - at(TASKS);
    assert!(until_holder > TimeDelta::zero() && until_holder < TimeDelta::seconds(15), "{asked:?}");
}

/// The process ends when it has the tasks. The next one still asks who held their page, and asks nothing twice.
#[tokio::test(start_paused = true)]
async fn a_restart_between_the_tasks_and_the_holder_of_their_page_loses_nothing() {
    Case { stops_after: Some(TASKS), ..case() }.holds().await;
}

/// The one read that needs the right ends, and its answer names it. Everything else arrives.
#[tokio::test(start_paused = true)]
async fn a_login_that_may_not_see_tasks_still_gets_every_general_answer() {
    let shows_none: Answers = |_, _, _| vec![Ok(vec![page_targets::context()])];
    let refuses: Answers = |_, _, _| vec![Err(refusal(ErrorCode::PermissionDenied, 300))];
    // After a refusal the requests are asked for without their tasks.
    for (answers, statements) in [(shows_none, 15), (refuses, 16)] {
        let mut denied = case();
        denied.lacks = Some(Right::SeeTasks);
        denied.names_right = Some("VIEW SERVER STATE");
        denied.scripts[0].answers = answers;
        denied.asked = vec![TASKS, GENERAL, GENERAL];
        denied.statements = statements;
        denied.told.pop();
        denied.told[0].said = vec!["VIEW SERVER STATE"];
        denied.holds().await;
    }
}

/// The documentation can ask for more than the server does. The tasks and the holder that it shows are the same facts.
#[tokio::test(start_paused = true)]
async fn a_server_that_shows_tasks_without_the_documented_right_is_believed() {
    let mut shown = Case { lacks: Some(Right::SeeTasks), ..case() };
    shown.told[0].said = vec![PARTLY_SEEN];
    shown.holds().await;
}

/// The question was asked and has its answer, also when that answer is that no task waited.
#[tokio::test(start_paused = true)]
async fn a_parallel_request_without_a_waiting_task_says_so() {
    let mut calm = case();
    calm.scripts[0].answers = |_, _, _| vec![Ok(vec![page_targets::context()])];
    calm.asked = vec![TASKS, GENERAL, GENERAL];
    calm.statements = 17;
    calm.told.pop();
    calm.told[0].said = vec![NONE_WAITED];
    calm.holds().await;
}

/// The wait of the task is a fact without its page, and it names the right that the next question needs.
#[tokio::test(start_paused = true)]
async fn a_login_that_may_not_see_pages_still_learns_that_a_task_waited() {
    let mut denied = case();
    denied.lacks = Some(Right::SeePages);
    denied.scripts[0].answers = |server, _, now| vec![Ok(vec![waiting_task(server, now, 4_000).unwrap()])];
    denied.asked = vec![TASKS, GENERAL, GENERAL];
    denied.statements = 17;
    denied.told[2].says = vec![WAITED, "VIEW DATABASE STATE"];
    denied.holds().await;
}

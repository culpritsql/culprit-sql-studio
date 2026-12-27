//! One bounded native census. TOP bounds returned rows, not native enumeration/cost. No per-request DMV scan.
//! https://learn.microsoft.com/sql/relational-databases/system-dynamic-management-objects/sys-dm-os-workers-transact-sql
//! https://learn.microsoft.com/sql/relational-databases/system-dynamic-management-objects/sys-dm-os-tasks-transact-sql
//! A server that runs out of workers often has hundreds of sessions behind one lock. So the waits come from what the
//! workers and requests say, and from the list of waiting tasks only if [`waiting_tasks`] may ask for it.
use super::super::page_server_reads::Availability;
use super::super::{IdentityDetail, sql};
use crate::activity::waiting_tasks;

const TASK_COLUMNS: &str = r#"CONVERT(varchar(16),task.task_address,2) AS worker_task_address,
 task.task_state AS worker_task_state,task.scheduler_id AS worker_scheduler_id,node.parent_node_id AS worker_node_id,node.work_queue_count AS worker_scheduler_queue_count,
 task.session_id AS worker_session_id,task.request_id AS worker_request_id,task.exec_context_id AS worker_execution_context_id,
 CONVERT(varchar(16),task.worker_address,2) AS assigned_worker_address,
 CONVERT(varchar(16),worker.task_address,2) AS worker_current_task_address,
 worker.worker_created_ms_ticks,worker.task_bound_ms_ticks,worker.state AS worker_state,worker.is_preemptive"#;
const EMPTY_TASK_COLUMNS: &str = r#"CAST(NULL AS varchar(16)) AS worker_task_address,CAST(NULL AS nvarchar(60)) AS worker_task_state,
 CAST(NULL AS int) AS worker_scheduler_id,CAST(NULL AS int) AS worker_node_id,CAST(NULL AS bigint) AS worker_scheduler_queue_count,
 CAST(NULL AS smallint) AS worker_session_id,CAST(NULL AS int) AS worker_request_id,CAST(NULL AS int) AS worker_execution_context_id,
 CAST(NULL AS varchar(16)) AS assigned_worker_address,CAST(NULL AS varchar(16)) AS worker_current_task_address,
 CAST(NULL AS bigint) AS worker_created_ms_ticks,CAST(NULL AS bigint) AS task_bound_ms_ticks,
 CAST(NULL AS nvarchar(60)) AS worker_state,CAST(NULL AS bit) AS is_preemptive"#;
const WAIT_COLUMNS: &str = r#"CASE WHEN waiter.wait_type IS NOT NULL THEN CONVERT(varchar(16),task.task_address,2) END AS worker_waiting_task_address,
 task.session_id AS worker_wait_session_id,task.exec_context_id AS worker_wait_execution_context_id,
 task.request_id AS worker_wait_request_id,task.scheduler_id AS worker_wait_scheduler_id,node.parent_node_id AS worker_wait_node_id,waiter.wait_type AS worker_wait_type,waiter.wait_duration_ms AS worker_wait_ms,
 CONVERT(varchar(16),waiter.blocking_task_address,2) AS worker_blocking_task_address,
 waiter.blocking_session_id AS worker_blocking_session_id,waiter.blocking_exec_context_id AS worker_blocking_execution_context_id"#;
const REQUEST_JOIN: &str = r#"LEFT JOIN sys.dm_exec_requests r ON r.session_id=task.session_id AND r.request_id=task.request_id
 LEFT JOIN sys.dm_exec_sessions s ON s.session_id=r.session_id AND s.is_user_process=1
 LEFT JOIN sys.dm_exec_sessions b ON b.session_id=r.blocking_session_id"#;

/// What each table of the batch keeps of a task.
const TASK: &str = "task_address,task_state,scheduler_id,session_id,request_id,exec_context_id,worker_address";
const TASK_TYPES: &str = "task_address varbinary(8),task_state nvarchar(60),scheduler_id int,session_id smallint,request_id int,exec_context_id int,
 worker_address varbinary(8)";

/// The tasks that the read has chosen, in their order, and as kind 2 once more those that wait for a worker. The checks
/// of their requests come from here too, so they need nothing from the reader.
fn chosen_table() -> String {
    format!(
        "DECLARE @chosen table(place int IDENTITY PRIMARY KEY,kind tinyint,{TASK_TYPES},wait_duration_ms bigint,INDEX by_request(session_id,request_id));
"
    )
}
const CHOSEN_REQUESTS: &str =
    "SELECT DISTINCT session_id,request_id FROM @chosen WHERE session_id IS NOT NULL AND request_id IS NOT NULL";

/// Who has the workers and who waits for one, as one batch with three results. Without a free worker each statement would
/// wait for one of its own.
///
/// 1. What the chosen requests run, before the tasks are looked at.
/// 2. The tasks, with their workers, waits and requests.
/// 3. What the same requests run now.
///
/// SQL Server compiles the batch as a whole. So it names only columns that the oldest version with this read has.
pub fn answer(identity: IdentityDetail, availability: Availability) -> String {
    let check = super::super::participants::check_in_a_batch(CHOSEN_REQUESTS);
    format!(
        "{chosen}DECLARE @began datetime2=@at;
{check}SET @at=@began;
{tasks};
{check}",
        chosen = choose("session_id IS NULL OR session_id<>@@SPID", &of_everybody()),
        tasks = chosen_tasks(identity, availability),
    )
}

/// The tasks of one request.
pub fn of_request(identity: IdentityDetail, availability: Availability) -> String {
    format!("{}{}", choose("session_id=@P4", &of_the_request()), chosen_tasks(identity, availability))
}

/// `chosen` puts the tasks into their table, and `listed` says whose waits the server is asked for.
fn choose(listed: &str, chosen: &str) -> String {
    // SQL Server decides itself whether it shows its workers. The documented right only tells whether an answer has them
    // all, and a successful filtered request join never proves actor absence or full visibility.
    let permission = super::super::visibility::SERVER_STATE;
    format!(
        "{clock}DECLARE /* culprit */ @worker_visibility bit={permission};
{declared}{listed}{table}{chosen}",
        clock = sql::FRAME_CLOCK,
        declared = waiting_tasks::DECLARED,
        listed = waiting_tasks::list(listed),
        table = chosen_table(),
    )
}

/// A server that runs out of workers has more tasks than one read may return. The requests with the most tasks come first,
/// and tasks without a session last. Those that wait for a worker are listed once more, the longest wait first.
///
/// Such a server is often short of query memory too, because requests keep their workers while they queue for it. A sort
/// needs some, so with one this question would wait in the same queue. Instead each table keeps its rows in the order of its
/// index, and the next statement reads them in that order.
fn of_everybody() -> String {
    format!(
        // SQL Server also sorts what it inserts, unless it expects few rows.
        "DECLARE @every bigint=9223372036854775807;
DECLARE @tasks table({TASK_TYPES},INDEX by_request CLUSTERED(session_id,request_id,exec_context_id));
DECLARE @requests table(no_session bit,tasks int,session_id smallint,request_id int,
 INDEX most_tasks_first UNIQUE CLUSTERED(no_session,tasks DESC,session_id DESC,request_id));
DECLARE @queue table({TASK_TYPES},wait_duration_ms bigint,INDEX longest_first CLUSTERED(wait_duration_ms DESC));
INSERT /* culprit */ @tasks({TASK}) SELECT TOP(@every) {TASK}
 FROM sys.dm_os_tasks WHERE session_id IS NULL OR session_id<>@@SPID OPTION(MAXDOP 1,OPTIMIZE FOR(@every=1));
INSERT /* culprit */ @requests(no_session,tasks,session_id,request_id)
 SELECT TOP(@every) CASE WHEN session_id IS NULL THEN 1 ELSE 0 END,COUNT(*),session_id,request_id
 FROM @tasks GROUP BY session_id,request_id OPTION(MAXDOP 1,ORDER GROUP,OPTIMIZE FOR(@every=1));
INSERT /* culprit */ @chosen(kind,{TASK}) SELECT TOP(@P2) 1,{of_task}
 FROM @requests r JOIN @tasks t ON EXISTS(SELECT r.session_id,r.request_id INTERSECT SELECT t.session_id,t.request_id)
 ORDER BY r.no_session,r.tasks DESC,r.session_id DESC,r.request_id,t.exec_context_id OPTION(MAXDOP 1,LOOP JOIN,FORCE ORDER);
INSERT /* culprit */ @queue({TASK},wait_duration_ms) SELECT TOP(@every) {of_task},w.wait_duration_ms
 FROM @tasks t LEFT JOIN @waiting w ON w.task_address=t.task_address AND w.{for_a_worker}
 WHERE {without_worker} OPTION(MAXDOP 1,LOOP JOIN,OPTIMIZE FOR(@every=1));
INSERT /* culprit */ @chosen(kind,{TASK},wait_duration_ms) SELECT TOP(@P3) 2,{TASK},wait_duration_ms
 FROM @queue ORDER BY wait_duration_ms DESC OPTION(MAXDOP 1);
",
        of_task = TASK.split(',').map(|column| format!("t.{column}")).collect::<Vec<_>>().join(","),
        for_a_worker = waiting_tasks::FOR_A_WORKER,
        without_worker = waiting_tasks::without_worker("t"),
    )
}

/// One request needs no order. Tasks that wait for a worker and have no session belong to the shared question only, because
/// nobody can bind them to one request afterwards.
fn of_the_request() -> String {
    format!(
        "INSERT /* culprit */ @chosen(kind,{TASK}) SELECT TOP(@P2) 1,{TASK}
 FROM sys.dm_os_tasks WHERE session_id=@P4 AND request_id=@P5 OPTION(MAXDOP 1);
"
    )
}

fn chosen_tasks(identity: IdentityDetail, availability: Availability) -> String {
    let requests = format!(
        r#"{},CASE WHEN r.request_id IS NULL THEN 1 ELSE 0 END AS no_current_request,
 CASE WHEN r.database_id=DB_ID() THEN 1 ELSE 5 END AS scope_basis"#,
        sql::request_columns(availability)
    );
    let of_task = waiting_tasks::of_task();
    let rows = format!(
        r#"SELECT 1 AS worker_row_kind,{TASK_COLUMNS},{WAIT_COLUMNS},{requests}
 FROM (SELECT * FROM @chosen WHERE kind=1) task
 LEFT JOIN sys.dm_os_workers worker ON worker.worker_address=task.worker_address
 LEFT JOIN sys.dm_os_schedulers node ON node.scheduler_id=task.scheduler_id
 CROSS JOIN sys.dm_os_sys_info clock
 {REQUEST_JOIN}
 {of_task}
 UNION ALL
 SELECT 2 AS worker_row_kind,{EMPTY_TASK_COLUMNS},{WAIT_COLUMNS},{requests}
 FROM (SELECT * FROM @chosen WHERE kind=2) task
 LEFT JOIN sys.dm_os_schedulers node ON node.scheduler_id=task.scheduler_id
 {REQUEST_JOIN}
 CROSS APPLY (SELECT N'THREADPOOL' AS wait_type,task.wait_duration_ms,CAST(NULL AS varbinary(8)) AS blocking_task_address,
       CAST(NULL AS smallint) AS blocking_session_id,CAST(NULL AS int) AS blocking_exec_context_id) waiter"#
    );
    sql::request_frame_select_with_context(&rows, identity, "@worker_visibility AS worker_visibility,")
}

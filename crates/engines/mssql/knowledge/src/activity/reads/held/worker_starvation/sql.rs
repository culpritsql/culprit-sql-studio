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

#[derive(Clone, Copy)]
pub enum WorkerSelection {
    Shared,
    Request,
}
pub fn observation(identity: IdentityDetail, availability: Availability) -> String {
    observation_for(identity, availability, WorkerSelection::Shared)
}
pub fn observation_for(identity: IdentityDetail, availability: Availability, selection: WorkerSelection) -> String {
    let (task_filter, task_order, wait_filter, listed) = match selection {
        // A server that runs out of workers has more tasks than one read may return. The requests with the most tasks
        // come first, and tasks without a session last. The ones of them that wait are in the second list.
        WorkerSelection::Shared => (
            "",
            "
       ORDER BY CASE WHEN session_id IS NULL THEN 1 ELSE 0 END,COUNT(*) OVER(PARTITION BY session_id,request_id) DESC,
        session_id DESC,request_id,exec_context_id",
            "",
            "session_id IS NULL OR session_id<>@@SPID",
        ),
        // A selected point reuses the same task/worker/wait joins. The separate sessionless THREADPOOL
        // roster belongs to the shared question only; it cannot be rebound to a selected request.
        WorkerSelection::Request => (" AND session_id=@P4 AND request_id=@P5", "", " AND 1=0", "session_id=@P4"),
    };
    let requests = format!(
        r#"{},CASE WHEN r.request_id IS NULL THEN 1 ELSE 0 END AS no_current_request,
 CASE WHEN r.database_id=DB_ID() THEN 1 ELSE 5 END AS scope_basis,
 CAST(NULL AS bigint) AS transaction_id,CAST(NULL AS varchar(40)) AS transaction_start"#,
        sql::request_columns(availability)
    );
    let of_task = waiting_tasks::of_task();
    let for_a_worker = waiting_tasks::FOR_A_WORKER;
    let without_worker = waiting_tasks::without_worker("t");
    let rows = format!(
        r#"SELECT 1 AS worker_row_kind,{TASK_COLUMNS},{WAIT_COLUMNS},{requests}
 FROM (SELECT TOP(@P2) task_address,task_state,scheduler_id,session_id,request_id,exec_context_id,worker_address
       FROM sys.dm_os_tasks WHERE (session_id IS NULL OR session_id<>@@SPID){task_filter}{task_order}) task
 LEFT JOIN sys.dm_os_workers worker ON worker.worker_address=task.worker_address
 LEFT JOIN sys.dm_os_schedulers node ON node.scheduler_id=task.scheduler_id
 CROSS JOIN sys.dm_os_sys_info clock
 {REQUEST_JOIN}
 {of_task}
 UNION ALL
 SELECT 2 AS worker_row_kind,{EMPTY_TASK_COLUMNS},{WAIT_COLUMNS},{requests}
 FROM (SELECT TOP(@P3) t.task_address,t.session_id,t.request_id,t.exec_context_id,t.scheduler_id,w.wait_duration_ms
       FROM sys.dm_os_tasks t LEFT JOIN @waiting w ON w.task_address=t.task_address AND w.{for_a_worker}
       WHERE {without_worker} AND (t.session_id IS NULL OR t.session_id<>@@SPID){wait_filter}
       ORDER BY w.wait_duration_ms DESC) task
 LEFT JOIN sys.dm_os_schedulers node ON node.scheduler_id=task.scheduler_id
 {REQUEST_JOIN}
 CROSS APPLY (SELECT N'THREADPOOL' AS wait_type,task.wait_duration_ms,CAST(NULL AS varbinary(8)) AS blocking_task_address,
       CAST(NULL AS smallint) AS blocking_session_id,CAST(NULL AS int) AS blocking_exec_context_id) waiter"#
    );
    // SQL Server decides itself whether it shows its workers. The documented right only tells whether an answer has them
    // all, and a successful filtered request join never proves actor absence or full visibility.
    let permission = super::super::visibility::SERVER_STATE;
    let select = sql::request_frame_select_with_context(
        &rows,
        identity,
        sql::QueryPolicy::SerialMetadata,
        "@worker_visibility AS worker_visibility,",
    );
    format!(
        "{clock}DECLARE /* culprit */ @worker_visibility bit={permission};\n{declared}{listed}{select}",
        clock = sql::FRAME_CLOCK,
        declared = waiting_tasks::DECLARED,
        listed = waiting_tasks::list(listed),
    )
}

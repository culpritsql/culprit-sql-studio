//! One bounded native census. TOP bounds returned rows, not native enumeration/cost. No per-request DMV scan.
//! https://learn.microsoft.com/sql/relational-databases/system-dynamic-management-objects/sys-dm-os-workers-transact-sql
//! https://learn.microsoft.com/sql/relational-databases/system-dynamic-management-objects/sys-dm-os-tasks-transact-sql
//! https://learn.microsoft.com/sql/relational-databases/system-dynamic-management-objects/sys-dm-os-waiting-tasks-transact-sql
use super::super::page_server_reads::Availability;
use super::super::{IdentityDetail, sql};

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
const WAIT_COLUMNS: &str = r#"CONVERT(varchar(16),waiter.waiting_task_address,2) AS worker_waiting_task_address,
 waiter.session_id AS worker_wait_session_id,waiter.exec_context_id AS worker_wait_execution_context_id,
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
    let (task_filter, task_order, wait_filter) = match selection {
        // A server that runs out of workers has more tasks than one read may return. The requests with the most tasks
        // come first, and tasks without a session last. The ones of them that wait are in the second list.
        WorkerSelection::Shared => (
            "",
            "
       ORDER BY CASE WHEN session_id IS NULL THEN 1 ELSE 0 END,COUNT(*) OVER(PARTITION BY session_id,request_id) DESC,
        session_id DESC,request_id,exec_context_id",
            "",
        ),
        // A selected point reuses the same task/worker/wait joins. The separate sessionless THREADPOOL
        // roster belongs to the shared question only; it cannot be rebound to a selected request.
        WorkerSelection::Request => (" AND session_id=@P4 AND request_id=@P5", "", " AND 1=0"),
    };
    let requests = format!(
        r#"{},CASE WHEN r.request_id IS NULL THEN 1 ELSE 0 END AS no_current_request,
 CASE WHEN r.database_id=DB_ID() THEN 1 ELSE 5 END AS scope_basis,
 CAST(NULL AS bigint) AS transaction_id,CAST(NULL AS varchar(40)) AS transaction_start"#,
        sql::request_columns(availability)
    );
    let rows = format!(
        r#"SELECT 1 AS worker_row_kind,{TASK_COLUMNS},{WAIT_COLUMNS},{requests}
 FROM (SELECT TOP(@P2) task_address,task_state,scheduler_id,session_id,request_id,exec_context_id,worker_address
       FROM sys.dm_os_tasks WHERE (session_id IS NULL OR session_id<>@@SPID){task_filter}{task_order}) task
 LEFT JOIN sys.dm_os_workers worker ON worker.worker_address=task.worker_address
 LEFT JOIN sys.dm_os_schedulers node ON node.scheduler_id=task.scheduler_id
 OUTER APPLY (SELECT TOP(1) w.waiting_task_address,w.session_id,w.exec_context_id,w.wait_type,w.wait_duration_ms,
       w.blocking_task_address,w.blocking_session_id,w.blocking_exec_context_id
       FROM sys.dm_os_waiting_tasks w WHERE w.waiting_task_address=task.task_address
       AND (w.session_id=task.session_id OR w.session_id IS NULL AND task.session_id IS NULL)
       AND (w.exec_context_id=task.exec_context_id OR w.exec_context_id IS NULL AND task.exec_context_id IS NULL)) waiter
 {REQUEST_JOIN}
 UNION ALL
 SELECT 2 AS worker_row_kind,{EMPTY_TASK_COLUMNS},{WAIT_COLUMNS},{requests}
 FROM (SELECT TOP(@P3) waiting_task_address,session_id,exec_context_id,wait_type,wait_duration_ms,
       blocking_task_address,blocking_session_id,blocking_exec_context_id
       FROM sys.dm_os_waiting_tasks WHERE wait_type=N'THREADPOOL'
          AND (session_id IS NULL OR session_id<>@@SPID){wait_filter}
       ORDER BY wait_duration_ms DESC) waiter
 LEFT JOIN sys.dm_os_tasks task ON task.task_address=waiter.waiting_task_address
   AND (task.session_id=waiter.session_id OR task.session_id IS NULL AND waiter.session_id IS NULL)
   AND (task.exec_context_id=waiter.exec_context_id OR task.exec_context_id IS NULL AND waiter.exec_context_id IS NULL)
 LEFT JOIN sys.dm_os_schedulers node ON node.scheduler_id=task.scheduler_id
 {REQUEST_JOIN}"#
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
    format!("{}DECLARE /* culprit */ @worker_visibility bit={permission};\n{select}", sql::FRAME_CLOCK)
}

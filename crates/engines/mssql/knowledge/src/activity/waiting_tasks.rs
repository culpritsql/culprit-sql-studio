//! Which tasks wait, for what, since when, and for whom.
//!
//! `sys.dm_os_waiting_tasks` says all of it in one row. But SQL Server looks up who blocks each task before a filter or
//! a join applies, and once more for each time that a statement names the view. If the sessions behind one lock double,
//! this takes about eight times the processor time: 36 ms for 300 of them, 0.2 s for 600. So this file is the only one
//! that reads the view, once per statement and only while few tasks wait for locks. A test keeps it that way.
//!
//! Nearly everything is also said elsewhere, and costs little there:
//! - A worker names the wait of its task and since when.
//! - A request names its own wait, the page or lock that it waits for, and one session that blocks it.
//! - `sys.dm_tran_locks` names every lock that somebody waits for, and who holds it.
//! - A task without a worker waits for one.
//!
//! Only the view says how long a task has waited for a worker, for which page a parallel task waits, and which task
//! holds that page. An answer that lacks this because many tasks wait for locks says so.
#[cfg(test)]
mod tests;

/// The view takes about 25 ms of processor time for this many tasks behind one lock.
pub const MAX_LOCK_WAITERS: u32 = 256;

/// Of `sys.dm_os_workers worker`: its task waits. A worker without a task is idle, and it still names its last wait.
pub const WAITS: &str = "worker.task_address IS NOT NULL AND worker.state=N'SUSPENDED'";

/// Since when, with `sys.dm_os_sys_info clock`. The clock is read apart from the workers, so a wait can begin after it.
pub const WAITED_MS: &str = "CASE WHEN worker.wait_started_ms_ticks BETWEEN 1 AND clock.ms_ticks
 THEN clock.ms_ticks-worker.wait_started_ms_ticks WHEN worker.wait_started_ms_ticks IS NOT NULL THEN 0 END";

pub const FOR_A_WORKER: &str = "wait_type=N'THREADPOOL'";
pub const FOR_A_PAGE: &str = "(wait_type LIKE N'PAGELATCH[_]%' OR wait_type LIKE N'PAGEIOLATCH[_]%')";

/// Declares `@waiting`, empty, and `@waits_listed`, which says whether [`list`] asked the view.
pub const DECLARED: &str = "DECLARE @waits_listed bit=0;
DECLARE @waiting table(task_address varbinary(8),session_id smallint,exec_context_id int,wait_type nvarchar(60),
 wait_duration_ms bigint,resource_address varbinary(8),resource_description nvarchar(3072),blocking_task_address varbinary(8),
 blocking_session_id smallint,blocking_exec_context_id int);
";

/// Puts the waiting tasks that `wanted` chooses into `@waiting`, unless many tasks wait for locks.
pub fn list(wanted: &str) -> String {
    format!(
        "IF(SELECT COUNT(*) FROM sys.dm_os_workers worker WHERE {WAITS} AND worker.last_wait_type LIKE N'LCK[_]%')<={MAX_LOCK_WAITERS}
BEGIN
 INSERT @waiting SELECT waiting_task_address,session_id,exec_context_id,wait_type,wait_duration_ms,resource_address,
  resource_description,blocking_task_address,blocking_session_id,blocking_exec_context_id
  FROM sys.dm_os_waiting_tasks WHERE {wanted} OPTION(MAXDOP 1);
 SET @waits_listed=1;
END;
"
    )
}

/// Declares `@waits_listed` for a statement that reads the view with [`only_if_listed`].
pub const UNLISTED: &str = "DECLARE @waits_listed bit=0;\n";

/// Sets `@waits_listed` unless many tasks wait for locks.
pub fn list_them() -> String {
    format!(
        "IF(SELECT COUNT(*) FROM sys.dm_os_workers worker WHERE {WAITS} AND worker.last_wait_type LIKE N'LCK[_]%')<={MAX_LOCK_WAITERS} SET @waits_listed=1;\n"
    )
}

/// The waiting tasks that `wanted` chooses, with the names of `@waiting`. A table needs pages of tempdb, and those can be what
/// everybody waits for. So a question about pages reads the view itself, as its first relation.
pub fn relation(wanted: &str) -> String {
    format!(
        "(SELECT waiting_task_address AS task_address,session_id,exec_context_id,wait_type,wait_duration_ms,resource_address,
  resource_description,blocking_task_address,blocking_session_id,blocking_exec_context_id
  FROM sys.dm_os_waiting_tasks WHERE {wanted})"
    )
}

/// Nobody, for a statement that needs the same columns while the view isn't asked.
pub fn nobody() -> String {
    const COLUMNS: [(&str, &str); 10] = [
        ("task_address", "varbinary(8)"),
        ("session_id", "smallint"),
        ("exec_context_id", "int"),
        ("wait_type", "nvarchar(60)"),
        ("wait_duration_ms", "bigint"),
        ("resource_address", "varbinary(8)"),
        ("resource_description", "nvarchar(3072)"),
        ("blocking_task_address", "varbinary(8)"),
        ("blocking_session_id", "smallint"),
        ("blocking_exec_context_id", "int"),
    ];
    let columns = COLUMNS.map(|(name, kind)| format!("CAST(NULL AS {kind}) AS {name}")).join(",");
    format!("(SELECT {columns} WHERE 1=0)")
}

/// The statement with [`relation`], or another one that doesn't read the view.
pub fn only_if_listed(listed: &str, otherwise: &str) -> String {
    format!("IF @waits_listed=1\nBEGIN\n{listed}\nEND\nELSE\nBEGIN\n{otherwise}\nEND")
}

/// The request `r` that the waiting task `w` belongs to. The view doesn't name it. Mostly the session says it, and
/// `sys.dm_os_tasks`, which lists every task of the server for each look, is only read for one with several requests.
///
/// Compared with `=`, its rows would first go into an index in tempdb, and no documented hint forbids that one. The reads that
/// use this have to answer without a page there.
pub const OF_REQUEST: &str = "r.session_id=w.session_id AND r.request_id=CASE WHEN r.task_address=w.task_address
  OR NOT EXISTS(SELECT 1 FROM sys.dm_exec_requests other WHERE other.session_id=r.session_id AND other.request_id<>r.request_id)
  THEN r.request_id ELSE (SELECT TOP(1) task.request_id FROM sys.dm_os_tasks task
   WHERE CONVERT(bigint,task.task_address)^CONVERT(bigint,w.task_address)=0 AND task.session_id^w.session_id=0
    AND task.exec_context_id^w.exec_context_id=0) END";

/// Of the `sys.dm_os_tasks` with this name: nobody runs it yet.
pub fn without_worker(task: &str) -> String {
    format!("{task}.worker_address IS NULL AND {task}.task_state=N'PENDING'")
}

/// One row, `waiter`, that says for what a `task` waits. It needs the `worker` of the task, the `clock` and the request
/// `r` that the task belongs to.
///
/// The view comes first, because it also names the task that is in the way. A request speaks only for its own task:
/// another one of its tasks can wait for something else. Nothing here sorts, so it answers without memory for the query.
pub fn of_task() -> String {
    let without_worker = without_worker("task");
    format!(
        "OUTER APPLY(SELECT TOP(1) w.* FROM @waiting w WHERE w.task_address=task.task_address) listed
 CROSS APPLY(SELECT CASE WHEN listed.task_address IS NOT NULL THEN 'view'
  WHEN r.task_address=task.task_address AND r.wait_type IS NOT NULL THEN 'request'
  WHEN {WAITS} THEN 'worker' WHEN {without_worker} THEN 'none' END AS place) said
 CROSS APPLY(SELECT
  CASE said.place WHEN 'view' THEN listed.wait_type WHEN 'request' THEN r.wait_type WHEN 'worker' THEN worker.last_wait_type
   WHEN 'none' THEN N'THREADPOOL' END AS wait_type,
  CASE said.place WHEN 'view' THEN listed.wait_duration_ms WHEN 'request' THEN r.wait_time WHEN 'worker' THEN {WAITED_MS}
   END AS wait_duration_ms,
  CASE said.place WHEN 'view' THEN listed.blocking_session_id WHEN 'request' THEN NULLIF(r.blocking_session_id,0)
   END AS blocking_session_id,listed.blocking_task_address,listed.blocking_exec_context_id) waiter"
    )
}

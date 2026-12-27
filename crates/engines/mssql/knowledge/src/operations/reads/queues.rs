//! Current queue reads preserve counting units and native request-level database attribution.
use crate::activity::waiting_tasks;
use crate::operations::queues::{QueueKind, QueueSample};
use crate::row::{count, invalid_data, optional_count};
use crate::session::{ReadError, SqlServerSession};
use crate::sql_parameter::SqlParameter;
use culprit_model::{MeasurementScope, Result};

const MIN_WORKER_WAIT_MS: u32 = 100;
const MIN_COMPILATION_WAIT_MS: u32 = 1000;
macro_rules! queue_sql {
    ($wait:literal, $others:literal, $relations:literal, $predicate:literal) => {
        concat!(
            "SELECT COUNT_BIG(CASE WHEN r.database_id=DB_ID() THEN 1 END) AS confirmed_count,
 COUNT_BIG(CASE WHEN NULLIF(r.database_id,0) IS NULL THEN 1 END) AS unattributed_count,
 MAX(CASE WHEN r.database_id=DB_ID() THEN ",
            $wait,
            " END) AS longest_wait_ms,
 MAX(CASE WHEN NULLIF(r.database_id,0) IS NULL THEN ",
            $wait,
            " END) AS unattributed_longest_wait_ms
 FROM ",
            $relations,
            "
 WHERE ",
            $predicate,
            "
 AND ",
            $others,
            " AND ISNULL(s.program_name,N'')<>N'culprit'
 AND (r.database_id=DB_ID() OR NULLIF(r.database_id,0) IS NULL)
 OPTION(MAXDOP 1)"
        )
    };
}
pub const MEMORY: &str = queue_sql!(
    "g.wait_time_ms",
    "g.session_id > 0 AND g.session_id <> @@SPID",
    "sys.dm_exec_query_memory_grants g
 LEFT JOIN sys.dm_exec_sessions s ON s.session_id=g.session_id
 LEFT JOIN sys.dm_exec_requests r ON r.session_id=g.session_id AND r.request_id=g.request_id",
    "g.grant_time IS NULL"
);
const PENDING: &str = queue_sql!(
    "p.wait_ms",
    "(p.wait_ms IS NULL OR p.wait_ms>=@P1)",
    "@pending p
 LEFT JOIN sys.dm_exec_sessions s ON s.session_id=p.session_id
 LEFT JOIN sys.dm_exec_requests r ON r.session_id=p.session_id AND r.request_id=p.request_id",
    "(p.session_id IS NULL OR p.session_id > 0 AND p.session_id <> @@SPID)"
);
/// The tasks that have waited for a worker for some time. A request exists only once it has a worker, and the task of a new
/// connection can lack even the session.
///
/// Most of the time no task lacks a worker, and nothing else is asked then. Only the list of waiting tasks says for how long
/// one has waited. If SQL Server isn't asked for it, the tasks count that still wait after a second look, and nobody knows
/// since when.
/// https://learn.microsoft.com/sql/relational-databases/system-dynamic-management-views/sys-dm-os-waiting-tasks-transact-sql
pub fn workers() -> String {
    let declared = waiting_tasks::DECLARED;
    let listed = waiting_tasks::list(waiting_tasks::FOR_A_WORKER);
    let without_worker = waiting_tasks::without_worker("t");
    format!(
        "DECLARE /* culprit */ @pending table(task_address varbinary(8),session_id smallint,request_id int,wait_ms bigint);
{declared}INSERT @pending SELECT t.task_address,t.session_id,t.request_id,NULL FROM sys.dm_os_tasks t WHERE {without_worker};
IF EXISTS(SELECT 1 FROM @pending)
BEGIN
 {listed}
 IF @waits_listed=1
 BEGIN
  DELETE @pending;
  INSERT @pending SELECT w.task_address,w.session_id,t.request_id,w.wait_duration_ms FROM @waiting w
   LEFT JOIN sys.dm_os_tasks t ON t.task_address=w.task_address AND t.session_id=w.session_id;
 END
 ELSE
 BEGIN
  WAITFOR DELAY '00:00:00.{MIN_WORKER_WAIT_MS:03}';
  DELETE p FROM @pending p WHERE NOT EXISTS(
   SELECT 1 FROM sys.dm_os_tasks t WHERE t.task_address=p.task_address AND {without_worker});
 END;
END;
{PENDING}"
    )
}
pub const COMPILATION: &str = queue_sql!(
    "r.wait_time",
    "r.session_id > 0 AND r.session_id <> @@SPID",
    "sys.dm_exec_requests r LEFT JOIN sys.dm_exec_sessions s ON s.session_id=r.session_id",
    "r.wait_type=N'RESOURCE_SEMAPHORE_QUERY_COMPILE' AND r.wait_time>=@P1"
);

pub const KINDS: [QueueKind; 3] = [QueueKind::MemoryGrants, QueueKind::WorkerTasks, QueueKind::CompilationRequests];
pub fn source(kind: QueueKind) -> &'static culprit_model::Source {
    match kind {
        QueueKind::MemoryGrants => &crate::sources::PENDING_GRANTS,
        QueueKind::WorkerTasks => &crate::sources::WORKER_QUEUE,
        QueueKind::CompilationRequests => &crate::sources::COMPILATION_QUEUE,
    }
}
pub fn minimum_wait_ms(kind: QueueKind) -> u32 {
    match kind {
        QueueKind::MemoryGrants => 0,
        QueueKind::WorkerTasks => MIN_WORKER_WAIT_MS,
        QueueKind::CompilationRequests => MIN_COMPILATION_WAIT_MS,
    }
}
pub async fn read<R: SqlServerSession>(reader: &mut R, kind: QueueKind) -> Result<QueueSample> {
    let (sql, parameters) = match kind {
        QueueKind::MemoryGrants => (MEMORY.to_owned(), vec![]),
        QueueKind::WorkerTasks => (workers(), vec![SqlParameter::Integer(i64::from(MIN_WORKER_WAIT_MS))]),
        QueueKind::CompilationRequests => {
            (COMPILATION.to_owned(), vec![SqlParameter::Integer(i64::from(MIN_COMPILATION_WAIT_MS))])
        }
    };
    let rows = reader.query(&sql, parameters, 2).await.map_err(ReadError::into_error)?;
    let [row] = rows.as_slice() else {
        return Err(invalid_data());
    };
    let sample = QueueSample {
        kind,
        count: count(row, "confirmed_count")?,
        scope: MeasurementScope::Database,
        unattributed_count: count(row, "unattributed_count")?,
        unattributed_longest_wait_ms: optional_count(row, "unattributed_longest_wait_ms")?,
        longest_wait_ms: optional_count(row, "longest_wait_ms")?,
        minimum_wait_ms: minimum_wait_ms(kind),
    };
    if !sample.is_valid() {
        return Err(invalid_data());
    }
    Ok(sample)
}

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;
#[cfg(test)]
mod tests;

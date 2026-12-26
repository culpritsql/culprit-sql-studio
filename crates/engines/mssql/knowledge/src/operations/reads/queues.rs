//! Current queue reads preserve counting units and native request-level database attribution.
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
/// A request exists only once it has a worker, and the task of a new connection can lack even the session. If no worker is
/// free, this view is the only one that shows who waits.
/// https://learn.microsoft.com/sql/relational-databases/system-dynamic-management-views/sys-dm-os-waiting-tasks-transact-sql
pub const WORKERS: &str = queue_sql!(
    "w.wait_duration_ms",
    "(w.session_id IS NULL OR w.session_id > 0 AND w.session_id <> @@SPID)",
    "sys.dm_os_waiting_tasks w
 LEFT JOIN sys.dm_exec_sessions s ON s.session_id=w.session_id
 LEFT JOIN sys.dm_os_tasks t ON t.task_address=w.waiting_task_address AND t.session_id=w.session_id
 LEFT JOIN sys.dm_exec_requests r ON r.session_id=t.session_id AND r.request_id=t.request_id",
    "w.wait_type=N'THREADPOOL' AND w.wait_duration_ms>=@P1"
);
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
        QueueKind::MemoryGrants => (MEMORY, vec![]),
        QueueKind::WorkerTasks => (WORKERS, vec![SqlParameter::Integer(i64::from(MIN_WORKER_WAIT_MS))]),
        QueueKind::CompilationRequests => {
            (COMPILATION, vec![SqlParameter::Integer(i64::from(MIN_COMPILATION_WAIT_MS))])
        }
    };
    let rows = reader.query(sql, parameters, 2).await.map_err(ReadError::into_error)?;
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

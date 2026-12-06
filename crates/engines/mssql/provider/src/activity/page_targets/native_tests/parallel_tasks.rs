//! Observe native workers for the original requests while the fixture holds their lock gates.
use super::fixture::{Fixture, invalid};
use crate::{
    conn::{MsClient, map_error},
    read::integer,
    sql_time::native_time_matches,
    test_support::owned_case,
    value::Rec,
};
use culprit_model::{NativeActivityIdentity, Result};
use culprit_protocol::CollectionStop;
use culprit_read::cancellation::CollectionCancellation;
use std::time::Duration;

const READINESS_TIMEOUT: Duration = Duration::from_secs(5);
const POLL_INTERVAL: Duration = Duration::from_millis(50);

pub(super) async fn wait_for_parallel_tasks(
    fixture: &Fixture,
    parallel: &NativeActivityIdentity,
    waiter: Option<&NativeActivityIdentity>,
    cancellation: &CollectionCancellation,
) -> Result<()> {
    let deadline = tokio::time::Instant::now() + READINESS_TIMEOUT;
    let mut observer = tokio::time::timeout_at(
        deadline,
        owned_case::until_cancelled(cancellation, fixture.client("parallel-task-oracle")),
    )
    .await
    .map_err(|_| CollectionStop::TimedOut.error())??;
    let probe = format!(
        "WITH owned AS (
            SELECT /* culprit fixture */ s.session_id, r.request_id
            FROM sys.dm_exec_sessions AS s JOIN sys.dm_exec_requests AS r ON r.session_id=s.session_id
            WHERE r.database_id=DB_ID() AND ((s.session_id=@P1 AND {}) OR (s.session_id=@P3 AND {}))
        )
        SELECT
            COUNT(DISTINCT CASE WHEN t.session_id=@P1 AND t.exec_context_id>0 THEN t.worker_address END) AS parallel_workers,
            COUNT(DISTINCT CASE WHEN t.session_id=@P1 AND t.exec_context_id>0 AND w.wait_type LIKE N'LCK[_]M[_]%' THEN t.worker_address END) AS locked_workers,
            COUNT(DISTINCT CASE WHEN t.session_id=@P3 AND w.wait_type LIKE N'LCK[_]M[_]%' THEN t.worker_address END) AS locked_waiter,
            (SELECT COUNT(DISTINCT p.thread_id) FROM sys.dm_exec_query_profiles p
             JOIN owned AS o ON o.session_id=p.session_id AND o.request_id=p.request_id
             WHERE p.session_id=@P1 AND p.thread_id>0) AS profile_threads
        FROM owned AS o JOIN sys.dm_os_tasks AS t ON t.session_id=o.session_id AND t.request_id=o.request_id
        JOIN sys.dm_os_workers AS worker ON worker.worker_address=t.worker_address AND worker.task_address=t.task_address
        LEFT JOIN sys.dm_os_waiting_tasks AS w ON w.waiting_task_address=t.task_address AND w.session_id=t.session_id AND w.exec_context_id=t.exec_context_id
        OPTION(MAXDOP 1)",
        native_time_matches("s.login_time", "@P2"), native_time_matches("s.login_time", "@P4"),
    );
    let mut counts = TaskCounts::default();
    let observed = tokio::time::timeout_at(
        deadline,
        owned_case::until_cancelled(cancellation, async {
            loop {
                counts = read_counts(&mut observer, &probe, parallel, waiter).await?;
                if counts.parallel >= 2
                    && counts.locked >= 2
                    && counts.profile_threads >= 2
                    && (waiter.is_none() || counts.waiter > 0)
                {
                    return Ok(());
                }
                tokio::time::sleep(POLL_INTERVAL).await;
            }
        }),
    )
    .await;
    let retired = owned_case::retire(observer).await;
    observed.map_err(|_| invalid(&format!("owned worker tasks did not stabilize ({counts:?})")))??;
    retired
}

#[derive(Default, Debug)]
struct TaskCounts {
    parallel: i64,
    locked: i64,
    waiter: i64,
    profile_threads: i64,
}

async fn read_counts(
    client: &mut MsClient,
    sql: &str,
    parallel: &NativeActivityIdentity,
    waiter: Option<&NativeActivityIdentity>,
) -> Result<TaskCounts> {
    let session_id = |actor: &NativeActivityIdentity| {
        actor.id.parse::<i32>().map_err(|_| invalid("invalid worker fixture session id"))
    };
    let mut query = tiberius::Query::new(sql);
    query.bind(session_id(parallel)?);
    query.bind(parallel.generation.as_str());
    query.bind(waiter.map(session_id).transpose()?);
    query.bind(waiter.map(|actor| actor.generation.as_str()));
    let rows = query.query(client).await.map_err(map_error)?.into_first_result().await.map_err(map_error)?;
    let [row] = rows.as_slice() else {
        return Err(invalid("worker readiness returned no counts"));
    };
    let row = Rec::from_row(row);
    Ok(TaskCounts {
        parallel: integer(&row, "parallel_workers")?,
        locked: integer(&row, "locked_workers")?,
        waiter: integer(&row, "locked_waiter")?,
        profile_threads: integer(&row, "profile_threads")?,
    })
}

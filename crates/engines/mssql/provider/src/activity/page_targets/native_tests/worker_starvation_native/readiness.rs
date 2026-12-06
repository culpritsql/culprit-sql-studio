//! Establish both named requests on their own workers before the burst competes for admission.
use super::{Fixture, invalid};
use crate::{
    conn::{MsClient, map_error},
    read::integer,
    test_support::owned_case,
    value::Rec,
};
use culprit_model::{NativeActivityIdentity, Result};
use culprit_protocol::CollectionStop;
use culprit_read::cancellation::CollectionCancellation;
use std::time::Duration;

const READINESS_TIMEOUT: Duration = Duration::from_secs(5);
const POLL_INTERVAL: Duration = Duration::from_millis(25);

pub(super) async fn wait_for_holders(
    fixture: &Fixture,
    waiter: &NativeActivityIdentity,
    parallel: &NativeActivityIdentity,
    cancellation: &CollectionCancellation,
) -> Result<()> {
    let deadline = tokio::time::Instant::now() + READINESS_TIMEOUT;
    let mut observer = tokio::time::timeout_at(
        deadline,
        owned_case::until_cancelled(cancellation, fixture.client("mssql-worker-readiness")),
    )
    .await
    .map_err(|_| CollectionStop::TimedOut.error())??;
    let sql = format!("SELECT /* culprit */
        COUNT(DISTINCT CASE WHEN s.session_id=@P1 AND w.wait_type LIKE N'LCK[_]%' THEN t.worker_address END) AS locked_waiter,
        COUNT(DISTINCT CASE WHEN s.session_id=@P3 AND t.exec_context_id>0 AND w.wait_type LIKE N'LCK[_]%' THEN t.worker_address END) AS locked_parallel
        FROM sys.dm_exec_sessions AS s
        JOIN sys.dm_exec_requests AS r ON r.session_id=s.session_id AND r.database_id=DB_ID()
        JOIN sys.dm_os_tasks AS t ON t.session_id=r.session_id AND t.request_id=r.request_id
        JOIN sys.dm_os_workers AS worker ON worker.worker_address=t.worker_address AND worker.task_address=t.task_address
        JOIN sys.dm_os_waiting_tasks AS w ON w.waiting_task_address=t.task_address AND w.session_id=t.session_id AND w.exec_context_id=t.exec_context_id
        WHERE (s.session_id=@P1 AND {}) OR (s.session_id=@P3 AND {}) OPTION(MAXDOP 1)",
        crate::sql_time::native_time_matches("s.login_time","@P2"),
        crate::sql_time::native_time_matches("s.login_time","@P4"));
    let mut counts = (0, 0);
    let observed = tokio::time::timeout_at(
        deadline,
        owned_case::until_cancelled(cancellation, async {
            loop {
                counts = worker_counts(&mut observer, &sql, waiter, parallel).await?;
                if counts.0 >= 1 && counts.1 >= 1 {
                    return Ok(());
                }
                tokio::time::sleep(POLL_INTERVAL).await;
            }
        }),
    )
    .await;
    let retired = owned_case::retire(observer).await;
    observed.map_err(|_| {
        invalid(&format!("named workers did not reach their lock gates (waiter {}, parallel {})", counts.0, counts.1))
    })??;
    retired
}

async fn worker_counts(
    client: &mut MsClient,
    sql: &str,
    waiter: &NativeActivityIdentity,
    parallel: &NativeActivityIdentity,
) -> Result<(i64, i64)> {
    let mut query = tiberius::Query::new(sql);
    for actor in [waiter, parallel] {
        query.bind(actor.id.parse::<i32>().map_err(|_| invalid("invalid worker fixture session id"))?);
        query.bind(actor.generation.as_str());
    }
    let rows = query.query(client).await.map_err(map_error)?.into_first_result().await.map_err(map_error)?;
    let [row] = rows.as_slice() else {
        return Err(invalid("worker readiness returned no counts"));
    };
    let row = Rec::from_row(row);
    Ok((integer(&row, "locked_waiter")?, integer(&row, "locked_parallel")?))
}

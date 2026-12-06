//! Wait for the owned request to hold genuine native parallel workers before the collector observes it.
use super::fixture::{Fixture, invalid};
use crate::{
    conn::map_error,
    read::{integer, text},
    test_support::owned_case,
};
use culprit_model::{NativeActivityIdentity, Result};
use culprit_read::cancellation::CollectionCancellation;
use std::time::Duration;

pub(super) async fn wait_for_parallel_tasks(
    fixture: &Fixture,
    actor: &NativeActivityIdentity,
    cancellation: &CollectionCancellation,
) -> Result<()> {
    let mut observer = fixture.client("parallel-task-oracle").await?;
    let spid: i64 = actor.id.parse().map_err(|_| invalid("invalid parallel actor spid"))?;
    let probe = format!(
            "SELECT /* culprit fixture */
                CONVERT(bigint, (SELECT COUNT(*) FROM sys.dm_os_tasks t WHERE t.session_id={spid} AND t.exec_context_id>0 AND t.worker_address IS NOT NULL)) AS parallel_workers,
                CONVERT(bigint, (SELECT COUNT(*) FROM sys.dm_os_waiting_tasks w WHERE w.session_id={spid} AND w.exec_context_id>0 AND w.wait_type LIKE N'LCK_M_%')) AS locked_workers,
                CONVERT(bigint, (SELECT COUNT(*) FROM sys.dm_exec_query_profiles p WHERE p.session_id={spid} AND p.thread_id>0)) AS profile_threads,
                CONVERT(bigint, (SELECT COUNT(*) FROM sys.dm_os_tasks t WHERE t.session_id={spid})) AS all_tasks,
                CONVERT(bigint, (SELECT COUNT(*) FROM sys.dm_os_schedulers WHERE status=N'VISIBLE ONLINE')) AS online_schedulers,
                ISNULL((SELECT TOP(1) NULLIF(r.wait_type, N'') FROM sys.dm_exec_requests r WHERE r.session_id={spid}), N'NONE') AS req_wait"
        );
    let outcome = async {
        let mut last = String::new();
        for _ in 0..80 {
            owned_case::require_active(cancellation)?;
            let rows = crate::conn::query(&mut observer, &probe).await.map_err(map_error)?;
            let [row] = rows.as_slice() else { return Err(invalid("parallel oracle returned no row")) };
            let pw = integer(row, "parallel_workers")?;
            let lw = integer(row, "locked_workers")?;
            let pt = integer(row, "profile_threads")?;
            if pw >= 2 && lw >= 2 && pt >= 2 {
                return Ok(());
            }
            last = format!(
                "pw={pw}, lw={lw}, pt={pt}, all_tasks={}, schedulers={}, req_wait={}",
                integer(row, "all_tasks")?,
                integer(row, "online_schedulers")?,
                text(row, "req_wait")?
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        Err(invalid(&format!("parallel operator tasks did not stabilize ({last})")))
    }
    .await;
    let retired = owned_case::retire(observer).await;
    outcome?;
    retired
}

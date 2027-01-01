//! Nonce-owned SQL Server `ASYNC_NETWORK_IO` fixture: one single-request sort stream paused after its first row
//! retains both a positive execution memory grant and a shared lock while blocking a collateral DDL waiter;
//! draining the original stream unblocks the waiter and retires all actors cleanly.
use super::{
    fixture::{self, Fixture, actors, invalid},
    serial_input_profile::SourceEndpoint,
    workload::CompletedWorker,
};
use crate::{
    conn::{MsClient, map_error},
    read::{integer, text},
    test_support::owned_case,
};
use culprit_model::{NativeActivityIdentity, Result};
use culprit_protocol::CollectionStop;
use culprit_read::stopped_client::row_bytes;
use futures_util::{FutureExt, TryStreamExt, future::LocalBoxFuture};
use std::{panic::AssertUnwindSafe, time::Duration};
use tokio::{sync::oneshot, task::JoinHandle, time::Instant};
use tokio_util::sync::CancellationToken;

pub const OUTPUT_APPLICATION: &str = "mssql-output-retention-owner";
pub const OUTPUT_WAITER_APPLICATION: &str = "mssql-output-collateral-waiter";
pub const OUTPUT_STREAM_ROWS: u32 = 10_000;
/// Two polls that show a client that has stopped lie almost a minute apart.
const CASE_TIMEOUT: Duration = Duration::from_secs(150);
fn paused_stream_sql() -> String {
    format!(
        "SET NOCOUNT ON;SET LOCK_TIMEOUT 20000;BEGIN TRANSACTION;SELECT s.id,REPLICATE(CAST(CHAR(65+(s.id%26)) AS varchar(max)),{payload}) AS payload FROM dbo.page_fixture_select AS s WITH(HOLDLOCK,TABLOCK) CROSS JOIN dbo.page_fixture_select AS x ORDER BY CHECKSUM(s.id*97+x.id*31) DESC,s.id DESC,x.id DESC OPTION(MAXDOP 1,MIN_GRANT_PERCENT=25)",
        payload = row_bytes(OUTPUT_STREAM_ROWS)
    )
}
const COLLATERAL_WAITER_SQL: &str = "SET NOCOUNT ON;SET LOCK_TIMEOUT 20000;BEGIN TRANSACTION;ALTER TABLE dbo.page_fixture_select ADD output_retention_col int NULL;ROLLBACK TRANSACTION;SELECT CONVERT(bigint,1) AS completed";

struct PausedOutputActor {
    release: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<Result<u32>>>,
}

pub struct OutputRetentionFixture<'a> {
    fixture: &'a mut Fixture,
    paused: Option<PausedOutputActor>,
    blocked_since: Option<Instant>,
}

impl OutputRetentionFixture<'_> {
    pub fn endpoint(&self) -> Result<SourceEndpoint> {
        SourceEndpoint::from_fixture(self.fixture)
    }

    /// Returns once the client has stopped taking rows. The result first fills the buffers on its way to the client. While
    /// that goes on, no wait lasts for a second.
    pub async fn start(&mut self, cancellation: &CancellationToken) -> Result<NativeActivityIdentity> {
        owned_case::require_active(cancellation)?;
        self.fixture.require_idle_workload()?;
        let (mut output_client, output_identity) = self.connect_actor(OUTPUT_APPLICATION, cancellation).await?;

        let (first_tx, first_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        let task_cancel = cancellation.clone();
        let task = tokio::spawn(async move {
            let outcome = AssertUnwindSafe(async {
                owned_case::require_active(&task_cancel)?;
                let mut stream = output_client.simple_query(paused_stream_sql()).await.map_err(map_error)?;
                let mut rows = 0u32;
                while let Some(item) = stream.try_next().await.map_err(map_error)? {
                    if matches!(item, tiberius::QueryItem::Row(_)) {
                        rows += 1;
                        break;
                    }
                }
                let _ = first_tx.send(rows);
                release_rx.await.map_err(|_| CollectionStop::CancellationUnconfirmed.error())?;
                while let Some(item) = stream.try_next().await.map_err(map_error)? {
                    if matches!(item, tiberius::QueryItem::Row(_)) {
                        rows += 1;
                    }
                }
                drop(stream);
                fixture::execute(&mut output_client, "IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION").await?;
                if rows != OUTPUT_STREAM_ROWS {
                    return Err(invalid("owned output stream did not drain exact expected row count"));
                }
                Ok::<u32, culprit_model::Error>(rows)
            })
            .catch_unwind()
            .await;
            let retired = owned_case::retire(output_client).await;
            let rows = match outcome {
                Ok(res) => res?,
                Err(panic) => std::panic::resume_unwind(panic),
            };
            retired?;
            Ok(rows)
        });
        self.paused = Some(PausedOutputActor { release: Some(release_tx), task: Some(task) });

        let first_rows = tokio::time::timeout(Duration::from_secs(10), first_rx)
            .await
            .map_err(|_| invalid("owned output actor did not produce its first row within bound"))?
            .map_err(|_| invalid("owned output actor exited before producing its first row"))?;
        if first_rows != 1 {
            return Err(invalid("owned output actor first item was not a data row"));
        }
        let output = session_number(&output_identity)?;
        let stopped = format!(
            "SELECT 1 FROM sys.dm_exec_requests r JOIN sys.dm_exec_query_memory_grants mg ON mg.session_id=r.session_id AND mg.request_id=r.request_id WHERE r.session_id={output} AND r.wait_type=N'ASYNC_NETWORK_IO' AND r.wait_time>=1000 AND mg.granted_memory_kb>0"
        );
        self.wait_for_native_state(&output_identity, &stopped, cancellation).await?;
        Ok(output_identity)
    }

    /// Returns once somebody has waited for `lasts_ms` for the lock that the stopped request holds.
    pub async fn block_somebody(
        &mut self,
        output: &NativeActivityIdentity,
        lasts_ms: u64,
        cancellation: &CancellationToken,
    ) -> Result<NativeActivityIdentity> {
        let (waiter_client, waiter_identity) = self.connect_actor(OUTPUT_WAITER_APPLICATION, cancellation).await?;
        self.blocked_since = Some(Instant::now());
        actors::start(
            &mut self.fixture.workers,
            vec![(waiter_client, 0u8, COLLATERAL_WAITER_SQL.into())],
            |pattern, row| Ok(CompletedWorker { pattern, inserts: actors::completion_count(row, "completed")? }),
        )
        .await?;

        let (holder, waiter) = (session_number(output)?, session_number(&waiter_identity)?);
        let blocked = format!(
            "SELECT 1 FROM sys.dm_exec_requests w WHERE w.session_id={waiter} AND w.blocking_session_id={holder} AND w.wait_time>={lasts_ms}"
        );
        self.wait_for_native_state(output, &blocked, cancellation).await?;
        Ok(waiter_identity)
    }

    async fn connect_actor(
        &self,
        application: &str,
        cancellation: &CancellationToken,
    ) -> Result<(MsClient, NativeActivityIdentity)> {
        owned_case::require_active(cancellation)?;
        let mut client = self.fixture.client(application).await?;
        let res = async {
            let rows = crate::conn::query(
                &mut client,
                "SELECT /* culprit fixture */ CONVERT(varchar(16),s.session_id) AS session_id,CONVERT(varchar(40),CAST(s.login_time AS datetime2),126) AS login_time FROM sys.dm_exec_sessions s WHERE s.session_id=@@SPID",
            )
            .await
            .map_err(map_error)?;
            let [row] = rows.as_slice() else { return Err(invalid("owned output actor session missing")) };
            let id = NativeActivityIdentity {
                id: text(row, "session_id")?,
                generation: crate::sql_time::native_time(&text(row, "login_time")?)?,
            };
            if !id.is_valid() {
                return Err(invalid("owned output actor session malformed"));
            }
            Ok(id)
        }
        .await;
        match res {
            Ok(id) => Ok((client, id)),
            Err(err) => {
                let _ = owned_case::retire(client).await;
                Err(err)
            }
        }
    }

    /// `reached` has a row once the state is there. The message says what the server showed of the stopped request instead.
    async fn wait_for_native_state(
        &self,
        output: &NativeActivityIdentity,
        reached: &str,
        cancellation: &CancellationToken,
    ) -> Result<()> {
        let mut observer = self.fixture.client("mssql-output-retention-oracle").await?;
        let output = session_number(output)?;
        let probe_sql = format!(
            "SELECT /* culprit fixture */
                CONVERT(bigint, CASE WHEN EXISTS({reached}) THEN 1 ELSE 0 END) AS reached,
                CONVERT(bigint, ISNULL((SELECT TOP(1) r.wait_time FROM sys.dm_exec_requests r WHERE r.session_id={output}), 0)) AS out_waited_ms,
                ISNULL((SELECT TOP(1) NULLIF(r.wait_type, N'') FROM sys.dm_exec_requests r WHERE r.session_id={output}), N'NONE') AS out_wait,
                CONVERT(bigint, ISNULL((SELECT TOP(1) mg.granted_memory_kb FROM sys.dm_exec_query_memory_grants mg WHERE mg.session_id={output}), 0)) AS out_grant,
                CONVERT(bigint, ISNULL((SELECT COUNT(*) FROM sys.dm_exec_requests w WHERE w.blocking_session_id={output}), 0)) AS out_blocks"
        );
        let outcome = async {
            let mut last = String::new();
            for _ in 0..200 {
                owned_case::require_active(cancellation)?;
                let rows = crate::conn::query(&mut observer, &probe_sql).await.map_err(map_error)?;
                let [row] = rows.as_slice() else { return Err(invalid("oracle returned no row")) };
                if integer(row, "reached")? == 1 {
                    return Ok(());
                }
                last = format!(
                    "out_wait={}, out_waited_ms={}, out_grant={}, out_blocks={}",
                    text(row, "out_wait")?,
                    integer(row, "out_waited_ms")?,
                    integer(row, "out_grant")?,
                    integer(row, "out_blocks")?
                );
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(invalid(&format!("the state of the stopped request was not observed ({last})")))
        }
        .await;
        let retired = owned_case::retire(observer).await;
        outcome?;
        retired
    }

    pub async fn drain_and_finish(&mut self, cancellation: &CancellationToken) -> Result<u32> {
        owned_case::require_active(cancellation)?;
        let mut paused = self.paused.take().ok_or_else(|| invalid("owned output actor missing"))?;
        if let Some(release) = paused.release.take() {
            let _ = release.send(());
        }
        let task = paused.task.take().ok_or_else(|| invalid("owned output actor task missing"))?;
        let released = Instant::now();
        let drained = tokio::time::timeout(Duration::from_secs(15), task)
            .await
            .map_err(|_| CollectionStop::CancellationUnconfirmed.error())?
            .map_err(|_| CollectionStop::CancellationUnconfirmed.error())??;
        let (gave_all, blocked_since) = (released.elapsed(), self.blocked_since);
        let completed = self.fixture.finish_workload().await.inspect_err(|error| {
            let waited = blocked_since.map(|since| since.elapsed());
            eprintln!("{COLLATERAL_WAITER_SQL}\nfailed {waited:?} after its start with {error}. The stopped request gave the rest of its rows in {gave_all:?}");
        })?;
        if completed.len() != 1 || completed[0].inserts != 1 {
            return Err(invalid("collateral DDL waiter did not complete after output drain"));
        }
        Ok(drained)
    }
}

fn session_number(session: &NativeActivityIdentity) -> Result<i64> {
    session.id.parse().map_err(|_| invalid("owned output actor session is no number"))
}

impl Drop for OutputRetentionFixture<'_> {
    fn drop(&mut self) {
        if let Some(mut paused) = self.paused.take()
            && let Some(task) = paused.task.take()
        {
            task.abort();
        }
    }
}

pub async fn run_output_retention_case(
    test: impl for<'a> FnOnce(OutputRetentionFixture<'a>, CancellationToken) -> LocalBoxFuture<'a, Result<()>>
    + Send
    + 'static,
) {
    Box::pin(fixture::run(move |fixture| {
        Box::pin(async move {
            let cancellation = CancellationToken::new();
            let body =
                test(OutputRetentionFixture { fixture, paused: None, blocked_since: None }, cancellation.clone());
            let (expired, result) =
                owned_case::finish_case(tokio::time::Instant::now() + CASE_TIMEOUT, &cancellation, body).await;
            result?;
            if expired {
                return Err(CollectionStop::TimedOut.error());
            }
            Ok(())
        })
    }))
    .await;
}

pub fn save_output_retention_receipt(value: &serde_json::Value) -> Result<()> {
    crate::test_support::save_cost_receipt(
        &crate::test_support::receipt_directory(),
        "mssql-output-retention-native",
        value,
    )
}

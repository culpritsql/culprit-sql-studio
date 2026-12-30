//! Nonce-owned SQL Server 2022 worker-starvation & diagnostic-worker availability fixture:
//! Opens every actor and diagnostic session before tightening the worker cap. The warm diagnostic probe
//! must be starved during the burst. The burst goes on until the test ends it, so its capture always finds a
//! queue. That capture, the surviving holders and the final recovery distinguish the scheduler queue from
//! same-request evidence about the holders.
use super::{
    fixture::{self, Fixture, actors, invalid},
    serial_input_profile::SourceEndpoint,
    workload::CompletedWorker,
};
use crate::{
    conn::{MsClient, map_error},
    read::text,
    test_support::owned_case,
};
use culprit_model::{NativeActivityIdentity, Result};
use culprit_protocol::CollectionStop;
use futures_util::future::LocalBoxFuture;
use std::time::Duration;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

pub const WORKER_LOCK_WAITER_APP: &str = "mssql-worker-lock-waiter";
pub const WORKER_PARALLEL_APP: &str = "mssql-worker-parallel-contributor";
const CASE_TIMEOUT: Duration = Duration::from_secs(90);
const ACTOR_SETTLEMENT_TIMEOUT: Duration = Duration::from_secs(10);
const STARVED_WORKER_LIMIT: u32 = 128;
const SUSTAINED_EXTRA_ACTORS: usize = 4;
// SQL Server divides its workers among one scheduler for each CPU it sees, and a session stays with its scheduler. So
// there are half as many requests again as workers. Which scheduler a session gets is up to the server, and one that got
// few keeps a free worker for the probe. Then sessions of the reserve join until requests queue at every scheduler.
const STAGGERED_WAVES: usize = 8;
const ACTORS_PER_WAVE: usize = 24;
const MAX_CONCURRENT_ACTOR_LOGINS: usize = 4;
const FIRST_WAVE_LOCK_TIMEOUT_MS: u32 = 400;
const WAVE_INTERVAL_MS: u32 = 50;
const RESERVE_ACTORS: usize = 96;
const ACTORS_PER_ADDITION: usize = 8;
/// The requests of a wave end one after the other, so a shorter queue can be empty again for a moment.
const QUEUED_AT_EACH_SCHEDULER: i64 = 4;
const SATURATION_TIMEOUT: Duration = Duration::from_secs(10);
const SATURATION_POLL: Duration = Duration::from_millis(100);

const SEED_PARALLEL_TABLE: &str = "CREATE TABLE dbo.culprit_worker_items(
    id int NOT NULL CONSTRAINT PK_culprit_worker_items PRIMARY KEY CLUSTERED,
    grp int NOT NULL,
    payload char(512) NOT NULL DEFAULT 'w'
);
ALTER TABLE dbo.culprit_worker_items SET (LOCK_ESCALATION = DISABLE);
WITH d AS (SELECT v FROM (VALUES(0),(1),(2),(3),(4),(5),(6),(7),(8),(9)) x(v)),
seq AS (SELECT p.v*1000 + a.v*100 + b.v*10 + c.v AS id
        FROM (VALUES(0),(1),(2),(3)) p(v) CROSS JOIN d a CROSS JOIN d b CROSS JOIN d c)
INSERT dbo.culprit_worker_items(id, grp)
SELECT id, CASE WHEN id % 16 = 15 THEN 1 ELSE 0 END FROM seq;
UPDATE STATISTICS dbo.culprit_worker_items WITH FULLSCAN;
CHECKPOINT;";

const GATE_SQL: &str = "SET LOCK_TIMEOUT 2000;BEGIN TRANSACTION;
    UPDATE dbo.page_fixture_select WITH(ROWLOCK) SET id = -1 WHERE id = 0;
    UPDATE dbo.culprit_worker_items WITH(ROWLOCK) SET payload = 'b' WHERE grp = 1;";

const LOCK_WAITER_SQL: &str = "SET NOCOUNT ON;SET LOCK_TIMEOUT 60000;
    SELECT CONVERT(bigint, COUNT_BIG(*)) AS completed FROM dbo.page_fixture_select WITH(READCOMMITTEDLOCK) WHERE id = 0";

const PARALLEL_CONTRIBUTOR_SQL: &str = "SET NOCOUNT ON;SET LOCK_TIMEOUT 60000;
    SELECT CONVERT(bigint, COUNT_BIG(*)) AS completed FROM dbo.culprit_worker_items WITH(READCOMMITTEDLOCK)
    WHERE grp = 0 HAVING COUNT_BIG(*) >= 0 OPTION(MAXDOP 2, USE HINT('ENABLE_PARALLEL_PLAN_PREFERENCE'))";

fn burst_sql(lock_timeout_ms: u32) -> String {
    format!(
        "SET NOCOUNT ON;SET LOCK_TIMEOUT {lock_timeout_ms};
        BEGIN TRY
            SELECT COUNT_BIG(*) AS completed FROM dbo.page_fixture_select WITH(READCOMMITTEDLOCK) WHERE id = 0;
        END TRY
        BEGIN CATCH
            SELECT CONVERT(bigint, ERROR_NUMBER()) AS completed;
        END CATCH"
    )
}

pub struct WorkerStarvationFixture<'a> {
    fixture: &'a mut Fixture,
    burst: JoinSet<Result<()>>,
    burst_over: CancellationToken,
    sustained: JoinSet<Result<()>>,
    worker_limit_changed: bool,
}

impl WorkerStarvationFixture<'_> {
    pub fn endpoint(&self) -> Result<SourceEndpoint> {
        SourceEndpoint::from_fixture(self.fixture)
    }

    pub async fn initialize_tables(&mut self, cancellation: &CancellationToken) -> Result<()> {
        owned_case::require_active(cancellation)?;
        let mut setup = self.fixture.client("mssql-worker-starvation-setup").await?;
        let res = fixture::execute(&mut setup, SEED_PARALLEL_TABLE).await;
        let retired = owned_case::retire(setup).await;
        res?;
        retired
    }

    /// Keep a separate source pool for the saturated worker probe.
    pub fn probe_endpoints(&self) -> Result<(SourceEndpoint, SourceEndpoint)> {
        self.fixture.require_idle_workload()?;
        Ok((
            self.endpoint()?,
            SourceEndpoint::from_pool(self.fixture.isolated_pool("culprit-starved-probe"), self.fixture.port),
        ))
    }

    /// Leaves the burst running for the caller's capture of the scheduler queue, until `drain_burst`.
    pub async fn start_actors(
        &mut self,
        cancellation: &CancellationToken,
    ) -> Result<(NativeActivityIdentity, NativeActivityIdentity)> {
        owned_case::require_active(cancellation)?;
        // Pre-connect all actor sessions before setting max worker threads = 128.
        let (waiter_client, waiter_id) = self
            .open_actor(WORKER_LOCK_WAITER_APP, cancellation)
            .await
            .inspect_err(phase_failure("connect named waiter"))?;
        let (mut parallel_client, parallel_id) = self
            .open_actor(WORKER_PARALLEL_APP, cancellation)
            .await
            .inspect_err(phase_failure("connect named parallel actor"))?;
        let mut sustained_clients = Vec::with_capacity(SUSTAINED_EXTRA_ACTORS);
        for idx in 0..SUSTAINED_EXTRA_ACTORS {
            owned_case::require_active(cancellation)?;
            sustained_clients.push(
                self.fixture
                    .client(&format!("mssql-worker-sustained-{idx}"))
                    .await
                    .inspect_err(phase_failure("connect sustained actors"))?,
            );
        }
        let mut wave_clients = Vec::with_capacity(STAGGERED_WAVES * ACTORS_PER_WAVE + RESERVE_ACTORS);
        for wave in 0..STAGGERED_WAVES + RESERVE_ACTORS / ACTORS_PER_WAVE {
            owned_case::require_active(cancellation)?;
            // Requests end at different times, so a worker is often free for the capture while others still queue.
            let timeout_ms = FIRST_WAVE_LOCK_TIMEOUT_MS + (wave % STAGGERED_WAVES) as u32 * WAVE_INTERVAL_MS;
            let names = (0..ACTORS_PER_WAVE).map(|slot| format!("mssql-worker-wave-{wave}-{slot}")).collect::<Vec<_>>();
            for batch in names.chunks(MAX_CONCURRENT_ACTOR_LOGINS) {
                owned_case::require_active(cancellation)?;
                let clients = futures_util::future::try_join_all(batch.iter().map(|app| self.fixture.client(app)))
                    .await
                    .inspect_err(|error| {
                        eprintln!(
                            "owned worker starvation actor connect failed in wave {wave} after {} burst logins ({:?})",
                            wave_clients.len(),
                            error.code
                        );
                    })?;
                wave_clients.extend(clients.into_iter().map(|client| (client, timeout_ms)));
            }
        }

        let reserve = wave_clients.split_off(STAGGERED_WAVES * ACTORS_PER_WAVE);
        let observer = self.fixture.client("mssql-worker-queue-oracle").await?;

        // Compile the actual scan on its own session before the gate can block a compilation-time read.
        owned_case::until_cancelled(cancellation, fixture::execute(&mut parallel_client, PARALLEL_CONTRIBUTOR_SQL))
            .await
            .inspect_err(phase_failure("warm named parallel scan"))?;
        self.fixture.start_holder_gate_with_statement(GATE_SQL).await.inspect_err(phase_failure("hold native gate"))?;

        owned_case::require_active(cancellation)?;
        actors::start(
            &mut self.fixture.workers,
            vec![(waiter_client, 1u8, LOCK_WAITER_SQL.into()), (parallel_client, 2u8, PARALLEL_CONTRIBUTOR_SQL.into())],
            |pattern, row| Ok(CompletedWorker { pattern, inserts: actors::completion_count(row, "completed")? }),
        )
        .await
        .inspect_err(phase_failure("start named worker actors"))?;
        super::parallel_tasks::wait_for_parallel_tasks(self.fixture, &parallel_id, Some(&waiter_id), cancellation)
            .await
            .inspect_err(phase_failure("wait for named worker actors"))?;

        owned_case::require_active(cancellation)?;
        self.worker_limit_changed = true;
        self.set_max_workers(STARVED_WORKER_LIMIT).await.inspect_err(phase_failure("lower worker cap"))?;

        for client in sustained_clients {
            self.sustained.spawn(run_actor(client, LOCK_WAITER_SQL.into(), None));
        }
        self.join_burst(wave_clients);
        self.fill_every_scheduler(observer, reserve, cancellation).await?;

        owned_case::require_active(cancellation)?;
        Ok((waiter_id, parallel_id))
    }

    fn join_burst(&mut self, clients: impl IntoIterator<Item = (MsClient, u32)>) {
        for (client, timeout_ms) in clients {
            self.burst.spawn(run_actor(client, burst_sql(timeout_ms), Some(self.burst_over.clone())));
        }
    }

    /// Returns once requests queue at every scheduler, so that no session finds a free worker.
    async fn fill_every_scheduler(
        &mut self,
        mut observer: MsClient,
        mut reserve: Vec<(MsClient, u32)>,
        cancellation: &CancellationToken,
    ) -> Result<()> {
        let deadline = tokio::time::Instant::now() + SATURATION_TIMEOUT;
        let outcome = loop {
            owned_case::require_active(cancellation)?;
            let free = match schedulers_with_room(&mut observer).await {
                Ok(free) if free.is_empty() => break Ok(()),
                Ok(free) => free,
                Err(error) => break Err(error),
            };
            if tokio::time::Instant::now() > deadline {
                break Err(invalid(&format!(
                    "a scheduler still has room, with {} sessions left in the reserve: {free:?}",
                    reserve.len()
                )));
            }
            self.join_burst(reserve.split_off(reserve.len().saturating_sub(ACTORS_PER_ADDITION)));
            tokio::time::sleep(SATURATION_POLL).await;
        };
        let mut unused = Ok(());
        for (client, _) in reserve {
            unused = unused.and(owned_case::retire(client).await);
        }
        outcome.and(owned_case::retire(observer).await).and(unused)
    }

    /// The workers and the queued requests of each scheduler, to show why a probe still found a free worker.
    pub async fn scheduler_loads(&self) -> Result<Vec<String>> {
        self.lines(&scheduler_loads_sql(0)).await
    }

    /// How many tasks wait, and for what.
    pub async fn waiting_tasks(&self) -> Result<Vec<String>> {
        self.lines(
            "SELECT /* culprit fixture */ CONCAT(COUNT(*),' ',CASE WHEN GROUPING(wait_type)=1 THEN N'in all' ELSE COALESCE(wait_type,N'without a name') END) AS line
             FROM sys.dm_os_waiting_tasks GROUP BY ROLLUP(wait_type) ORDER BY COUNT(*) DESC",
        )
        .await
    }

    async fn lines(&self, sql: &str) -> Result<Vec<String>> {
        let mut client = self.fixture.client("mssql-worker-shortage-numbers").await?;
        let rows = crate::conn::query(&mut client, sql).await.map_err(map_error);
        owned_case::retire(client).await?;
        rows?.iter().map(|row| text(row, "line")).collect()
    }

    /// Ends the burst and waits for its actors while the sustained actors remain blocked on the gate.
    pub async fn drain_burst(&mut self, cancellation: &CancellationToken) -> Result<()> {
        owned_case::require_active(cancellation)?;
        self.burst_over.cancel();
        settle_actors(&mut self.burst, false).await
    }

    pub async fn finish_all(&mut self, cancellation: &CancellationToken) -> Result<()> {
        owned_case::require_active(cancellation)?;
        self.fixture.release_holder_gate().await?;
        settle_actors(&mut self.burst, false).await?;
        settle_actors(&mut self.sustained, false).await?;
        let completed = self.fixture.finish_workload().await?;
        if completed.len() != 2 {
            return Err(invalid("named worker actors did not both finish cleanly"));
        }
        self.restore_worker_limit().await
    }

    async fn restore_worker_limit(&mut self) -> Result<()> {
        if self.worker_limit_changed {
            self.set_max_workers(0).await?;
            self.worker_limit_changed = false;
        }
        Ok(())
    }

    async fn cleanup(&mut self) -> Result<()> {
        let burst = settle_actors(&mut self.burst, true).await;
        let sustained = settle_actors(&mut self.sustained, true).await;
        let worker_limit = self.restore_worker_limit().await;
        burst.and(sustained).and(worker_limit)
    }

    async fn set_max_workers(&mut self, value: u32) -> Result<()> {
        self.fixture
            .execute(&format!(
                "EXEC sys.sp_configure N'show advanced options', 1; RECONFIGURE WITH OVERRIDE;
                 EXEC sys.sp_configure N'max worker threads', {value}; RECONFIGURE WITH OVERRIDE;"
            ))
            .await
    }

    async fn open_actor(
        &self,
        application: &str,
        cancellation: &CancellationToken,
    ) -> Result<(MsClient, NativeActivityIdentity)> {
        owned_case::require_active(cancellation)?;
        let mut client = self.fixture.client(application).await?;
        let res: Result<NativeActivityIdentity> = async {
            let rows = crate::conn::query(
                &mut client,
                "SELECT /* culprit fixture */ CONVERT(varchar(16),s.session_id) AS session_id,CONVERT(varchar(40),CAST(s.login_time AS datetime2),126) AS login_time FROM sys.dm_exec_sessions s WHERE s.session_id=@@SPID",
            )
            .await
            .map_err(map_error)?;
            let [row] = rows.as_slice() else { return Err(invalid("worker actor session missing")) };
            let id = NativeActivityIdentity {
                id: text(row, "session_id")?,
                generation: crate::sql_time::native_time(&text(row, "login_time")?)?,
            };
            if !id.is_valid() {
                return Err(invalid("worker actor identity invalid"));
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
}

/// The schedulers at which at least so many requests don't queue. With 0, all of them.
fn scheduler_loads_sql(queued: i64) -> String {
    format!(
        "SELECT /* culprit fixture */ CONCAT(scheduler_id,': ',current_workers_count,' workers, ',active_workers_count,' active, ',work_queue_count,' queued') AS line
         FROM sys.dm_os_schedulers WHERE status='VISIBLE ONLINE' AND ({queued}=0 OR work_queue_count<{queued}) ORDER BY scheduler_id"
    )
}

async fn schedulers_with_room(observer: &mut MsClient) -> Result<Vec<String>> {
    let rows = crate::conn::query(observer, &scheduler_loads_sql(QUEUED_AT_EACH_SCHEDULER)).await.map_err(map_error)?;
    rows.iter().map(|row| text(row, "line")).collect()
}

fn phase_failure(phase: &str) -> impl FnOnce(&culprit_model::Error) + '_ {
    move |error| eprintln!("owned worker starvation {phase} failed ({:?})", error.code)
}

/// Sends one request. With `until`, sends it again until then: each one queues for a worker anew.
async fn run_actor(mut client: MsClient, sql: String, until: Option<CancellationToken>) -> Result<()> {
    let mut result = fixture::execute(&mut client, &sql).await;
    while result.is_ok() && until.as_ref().is_some_and(|until| !until.is_cancelled()) {
        result = fixture::execute(&mut client, &sql).await;
    }
    let retirement = owned_case::retire(client).await;
    result.and(retirement)
}

async fn settle_actors(actors: &mut JoinSet<Result<()>>, abort: bool) -> Result<()> {
    if abort {
        actors.abort_all();
    }
    tokio::time::timeout(ACTOR_SETTLEMENT_TIMEOUT, async {
        let mut result = Ok(());
        while let Some(outcome) = actors.join_next().await {
            let settled = match outcome {
                Err(error) if abort && error.is_cancelled() => Ok(()),
                Err(_) => Err(invalid("owned worker starvation actor failed")),
                Ok(retired) => retired,
            };
            result = result.and(settled);
        }
        result
    })
    .await
    .map_err(|_| CollectionStop::CancellationUnconfirmed.error())?
}

pub async fn run_worker_starvation_case(
    test: impl for<'a, 'f> FnOnce(&'a mut WorkerStarvationFixture<'f>, CancellationToken) -> LocalBoxFuture<'a, Result<()>>
    + Send
    + 'static,
) {
    Box::pin(fixture::run(move |fixture| {
        Box::pin(async move {
            let cancellation = CancellationToken::new();
            let owner = WorkerStarvationFixture {
                fixture,
                burst: JoinSet::new(),
                burst_over: CancellationToken::new(),
                sustained: JoinSet::new(),
                worker_limit_changed: false,
            };
            let body_cancellation = cancellation.clone();
            let body = owned_case::run_owned_body(owner, move |owner| test(owner, body_cancellation));
            let (expired, (mut owner, result)) =
                owned_case::finish_case(tokio::time::Instant::now() + CASE_TIMEOUT, &cancellation, body).await;
            let cleanup = owner.cleanup().await;
            if let Err(error) = &cleanup {
                eprintln!("owned worker starvation cleanup failed ({:?})", error.code);
            }
            match result {
                Err(panic) => std::panic::resume_unwind(panic),
                Ok(result) => result?,
            }
            if expired {
                return Err(CollectionStop::TimedOut.error());
            }
            cleanup
        })
    }))
    .await;
}

pub fn save_worker_starvation_receipt(value: &serde_json::Value) -> Result<()> {
    crate::test_support::save_cost_receipt(
        &crate::test_support::receipt_directory(),
        "mssql-worker-starvation-native",
        value,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_worker_failure_is_reported_after_every_actor_is_joined() {
        let mut actors = JoinSet::new();
        actors.spawn(async { Err(invalid("synthetic retirement failure")) });
        actors.spawn(async { Ok(()) });

        assert_eq!(settle_actors(&mut actors, false).await.unwrap_err().message, "synthetic retirement failure");
        assert!(actors.is_empty());
    }

    #[tokio::test]
    async fn fixture_cleanup_aborts_and_joins_unsettled_actors() {
        let mut actors = JoinSet::new();
        actors.spawn(std::future::pending());

        settle_actors(&mut actors, true).await.unwrap();
        assert!(actors.is_empty());
    }
}

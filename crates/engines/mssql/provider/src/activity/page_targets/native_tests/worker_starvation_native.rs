//! Nonce-owned SQL Server 2022 worker-starvation & diagnostic-worker availability fixture:
//! Opens every actor and diagnostic session before tightening the worker cap. The warm diagnostic probe
//! must be starved during the burst. Captures spanning the burst, the surviving holders and the final
//! recovery distinguish the scheduler queue from same-request evidence about the holders.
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
use culprit_core::{Result, telemetry::*};
use culprit_read::cancellation::CollectionCancellation;
use futures_util::future::LocalBoxFuture;
use std::time::Duration;
use tokio::task::JoinSet;

pub const WORKER_LOCK_WAITER_APP: &str = "mssql-worker-lock-waiter";
pub const WORKER_PARALLEL_APP: &str = "mssql-worker-parallel-contributor";
const CASE_TIMEOUT: Duration = Duration::from_secs(90);
const ACTOR_SETTLEMENT_TIMEOUT: Duration = Duration::from_secs(10);
const STARVED_WORKER_LIMIT: u32 = 128;
const SUSTAINED_EXTRA_ACTORS: usize = 4;
// Drive actual scheduler pressure with parallel requests while keeping the burst below the fixture's
// simultaneous login envelope. The installed acceptance still requires a positive native work queue.
const STAGGERED_WAVES: usize = 6;
const ACTORS_PER_WAVE: usize = 18;
const MAX_CONCURRENT_ACTOR_LOGINS: usize = 4;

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

const LOCK_WAITER_SQL: &str = "SET NOCOUNT ON;SET LOCK_TIMEOUT 25000;
    SELECT CONVERT(bigint, COUNT_BIG(*)) AS completed FROM dbo.page_fixture_select WITH(READCOMMITTEDLOCK) WHERE id = 0";

const PARALLEL_LOCKED_SCAN: &str = "SELECT CONVERT(bigint, COUNT_BIG(*)) AS completed
    FROM dbo.culprit_worker_items WITH(READCOMMITTEDLOCK)
    WHERE grp = 0 HAVING COUNT_BIG(*) >= 0 OPTION(MAXDOP 2, USE HINT('ENABLE_PARALLEL_PLAN_PREFERENCE'));";

fn parallel_contributor_sql() -> String {
    format!("SET NOCOUNT ON;SET LOCK_TIMEOUT 25000; {PARALLEL_LOCKED_SCAN}")
}

fn burst_sql(lock_timeout_ms: u32) -> String {
    format!(
        "SET NOCOUNT ON;SET LOCK_TIMEOUT {lock_timeout_ms};
        BEGIN TRY
            {PARALLEL_LOCKED_SCAN}
        END TRY
        BEGIN CATCH
            SELECT CONVERT(bigint, ERROR_NUMBER()) AS completed;
        END CATCH"
    )
}

#[derive(Debug, Clone)]
pub struct StarvationBurstStart {
    pub instance: SharedResourceIdentity,
    pub waiter_id: NativeActivityIdentity,
    pub parallel_id: NativeActivityIdentity,
    pub warm_open_queries: u32,
    pub starved_probe_status: CollectionStatus,
    pub starved_probe_shutdown: SourceShutdown,
}

pub struct WorkerStarvationFixture<'a> {
    fixture: &'a mut Fixture,
    burst: JoinSet<Result<()>>,
    sustained: JoinSet<Result<()>>,
    worker_limit_changed: bool,
}

impl WorkerStarvationFixture<'_> {
    pub fn endpoint(&self) -> Result<SourceEndpoint> {
        SourceEndpoint::from_fixture(self.fixture)
    }

    pub fn capture_provider(&self) -> Result<crate::MssqlProvider> {
        let pool = self.fixture.pool.as_ref().ok_or_else(|| invalid("owned source pool absent"))?;
        Ok(crate::MssqlProvider {
            endpoint_host: "127.0.0.1".into(),
            endpoint_port: self.fixture.port,
            environment: culprit_model::Environment::Development,
            pool: pool.clone(),
        })
    }

    pub async fn initialize_tables(&mut self, cancellation: &CollectionCancellation) -> Result<()> {
        owned_case::require_active(cancellation)?;
        let mut setup = self.fixture.client("mssql-worker-starvation-setup").await?;
        let res = fixture::execute(&mut setup, SEED_PARALLEL_TABLE).await;
        let retired = owned_case::retire(setup).await;
        res?;
        retired
    }

    /// Leaves the staggered burst in flight for the caller's original scheduler-queue capture.
    pub async fn start_starvation_episode(
        &mut self,
        cancellation: &CollectionCancellation,
    ) -> Result<StarvationBurstStart> {
        owned_case::require_active(cancellation)?;
        self.fixture.require_idle_workload()?;

        // Warm both the main endpoint pool and the isolated starved-probe pool BEFORE tightening max worker threads.
        let main_endpoint = self.endpoint()?;
        let warm_req = CollectionRequest {
            subject: CollectionSubject::Database,
            selection: CollectionSelection::plain_activity(),
            budget: CollectionBudget {
                max_queries: 10,
                statement_timeout_ms: 2_000,
                total_timeout_ms: 4_000,
                ..CollectionBudget::default()
            },
        };
        let main_warm = main_endpoint.open(&warm_req).inspect_err(phase_failure("open main warm reader"))?;
        let (warm_desc, _) = warm_activity(main_warm).await.inspect_err(phase_failure("warm main reader"))?;
        let SourcePartition::InstanceLocal { member: Some(instance), .. } = warm_desc.partition else {
            return Err(invalid("MSSQL Activity warm capture lacked native InstanceLocal member"));
        };

        let isolated_pool = self.fixture.isolated_pool("culprit-starved-probe");
        let warm_src =
            crate::telemetry::source(isolated_pool.clone(), &warm_req, "127.0.0.1".into(), self.fixture.port)
                .inspect_err(phase_failure("open isolated warm reader"))?;
        let (_, warm_open_queries) =
            warm_activity(warm_src).await.inspect_err(phase_failure("warm isolated reader"))?;

        // Pre-connect all actor sessions before setting max worker threads = 128.
        let (waiter_client, waiter_id) = self
            .open_actor(WORKER_LOCK_WAITER_APP, cancellation)
            .await
            .inspect_err(phase_failure("connect named waiter"))?;
        let (parallel_client, parallel_id) = self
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
        let mut wave_clients = Vec::with_capacity(STAGGERED_WAVES * ACTORS_PER_WAVE);
        for wave in 0..STAGGERED_WAVES {
            owned_case::require_active(cancellation)?;
            let timeout_ms = 750 + (wave as u32) * 350;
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

        self.fixture.start_holder_gate_with_statement(GATE_SQL).await.inspect_err(phase_failure("hold native gate"))?;

        owned_case::require_active(cancellation)?;
        self.worker_limit_changed = true;
        self.set_max_workers(STARVED_WORKER_LIMIT).await.inspect_err(phase_failure("lower worker cap"))?;

        actors::start(
            &mut self.fixture.workers,
            vec![(waiter_client, 1u8, LOCK_WAITER_SQL.into()), (parallel_client, 2u8, parallel_contributor_sql())],
            |pattern, row| Ok(CompletedWorker { pattern, inserts: actors::completion_count(row, "completed")? }),
        )
        .await
        .inspect_err(phase_failure("start named worker actors"))?;
        // Give the named parallel actor a head start on the serial burst.
        tokio::time::sleep(Duration::from_millis(120)).await;

        owned_case::require_active(cancellation)?;
        for client in sustained_clients {
            self.sustained.spawn(run_actor(client, LOCK_WAITER_SQL.into()));
        }
        for (client, timeout_ms) in wave_clients {
            self.burst.spawn(run_actor(client, burst_sql(timeout_ms)));
        }

        // Give the burst time to queue before the earliest lock timeout releases its workers.
        tokio::time::sleep(Duration::from_millis(140)).await;

        owned_case::require_active(cancellation)?;
        let starved_req = CollectionRequest {
            subject: CollectionSubject::Database,
            selection: CollectionSelection::plain_activity(),
            budget: CollectionBudget {
                max_queries: 10,
                statement_timeout_ms: 250,
                total_timeout_ms: 380,
                ..CollectionBudget::default()
            },
        };
        let mut starved_src =
            crate::telemetry::source(isolated_pool.clone(), &starved_req, "127.0.0.1".into(), self.fixture.port)
                .inspect_err(phase_failure("open starved reader"))?;
        let starved_probe_status = match starved_src.describe().await {
            Ok(_) => CollectionStatus::Complete,
            Err(err) => CollectionStatus::Incomplete(CollectionStop::from_error(&err)),
        };
        let starved_probe_shutdown = starved_src.close().await;
        drop(isolated_pool);

        Ok(StarvationBurstStart {
            instance,
            waiter_id,
            parallel_id,
            warm_open_queries,
            starved_probe_status,
            starved_probe_shutdown,
        })
    }

    /// Waits for the burst actors to retire while the sustained actors remain blocked on the gate.
    pub async fn drain_staggered_burst_waves(&mut self, cancellation: &CollectionCancellation) -> Result<()> {
        owned_case::require_active(cancellation)?;
        settle_actors(&mut self.burst, false).await
    }

    pub async fn finish_all(&mut self, cancellation: &CollectionCancellation) -> Result<()> {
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
        cancellation: &CollectionCancellation,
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

fn phase_failure(phase: &str) -> impl FnOnce(&culprit_model::Error) + '_ {
    move |error| eprintln!("owned worker starvation {phase} failed ({:?})", error.code)
}

async fn warm_activity(mut source: Box<dyn TelemetrySource>) -> Result<(CollectionDescription, u32)> {
    let result = async {
        let description = source.describe().await?;
        source.read_page(TelemetryStream::ActivityObservations, None).await?;
        if source.finish().await? != SourceCompletion::Verified {
            return Err(invalid("owned worker starvation warm observation was not verified"));
        }
        Ok((description, source.query_count()))
    }
    .await;
    let shutdown = source.close().await;
    if shutdown != SourceShutdown::Quiescent {
        return result.and(Err(CollectionStop::CancellationUnconfirmed.error()));
    }
    result
}

async fn run_actor(mut client: MsClient, sql: String) -> Result<()> {
    let result = fixture::execute(&mut client, &sql).await;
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
    test: impl for<'a, 'f> FnOnce(
        &'a mut WorkerStarvationFixture<'f>,
        CollectionCancellation,
    ) -> LocalBoxFuture<'a, Result<()>>
    + Send
    + 'static,
) {
    Box::pin(fixture::run(move |fixture| {
        Box::pin(async move {
            let cancellation = CollectionCancellation::default();
            let owner = WorkerStarvationFixture {
                fixture,
                burst: JoinSet::new(),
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

pub fn save_worker_starvation_receipt(value: &serde_json::Value) -> Result<()> {
    crate::test_support::save_cost_receipt(
        &crate::test_support::receipt_directory(),
        "mssql-worker-starvation-native",
        value,
    )
}

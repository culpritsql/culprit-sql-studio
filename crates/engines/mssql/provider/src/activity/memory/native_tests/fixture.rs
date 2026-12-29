//! One disposable database and three original workload actors at most. Source failures never start replacements.
use super::BODY_TIMEOUT;
use super::CASE_TIMEOUT;
use super::CONTROL_TIMEOUT;
use super::Case;
use super::MAX_FIXTURE_MEMORY_KIB;
use super::MAX_FIXTURE_REQUESTS;
use super::MAX_NATIVE_OBSERVATIONS;
#[cfg(test)]
use super::OBSERVATION_INTERVAL;
use super::SETTLEMENT_TIMEOUT;
use super::SETUP_TIMEOUT;
use super::actors::FixtureRequest;
#[cfg(test)]
use super::observations::{self, NativePoint};
use super::profile::ResourceProfile;
use crate::relational_inputs::native_tests::scalar::SettledScalarActor;
use crate::{
    conn::{MsClient, Pool, SessionKind, map_error},
    read::invalid_data,
    test_support::{
        OwnedSourceFixture,
        owned_case::{finish_case, run_owned_body, until_cancelled},
        receipt_directory, save_cost_receipt, verify_owned_source,
    },
};
use culprit_model::{Error, NativeActivityIdentity, Result};
use culprit_protocol::{CollectionStop, SourceShutdown};
use futures_util::{FutureExt, future::LocalBoxFuture};
use std::{collections::BTreeMap, panic::AssertUnwindSafe, path::PathBuf, sync::Arc};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

// The table, finite population, ordering and grant hints are unchanged from the existing reservation fixture.
const SEED: &str = "CREATE TABLE dbo.request_memory_fixture(id int NOT NULL PRIMARY KEY,payload varchar(2000) NOT NULL);INSERT dbo.request_memory_fixture SELECT TOP(10000) ROW_NUMBER() OVER(ORDER BY a.object_id,b.object_id),REPLICATE('x',2000) FROM sys.all_objects a CROSS JOIN sys.all_objects b";
// Locking SO_RCVBUF before connect disables Linux tcp_moderate_rcvbuf loopback autotuning so the 20-MB
// held result stream hits TCP ZeroWindow after ~32 KiB and pins SQL Server in ASYNC_NETWORK_IO.
const ACTOR_RECV_BUFFER_BYTES: u32 = 32 * 1024;

enum AdministrativePurpose {
    Setup,
    Teardown,
}

pub(crate) struct Fixture {
    pub cancellation: CancellationToken,
    pub directory: PathBuf,
    admitted: Option<OwnedSourceFixture>,
    admin: Option<MsClient>,
    database: Option<String>,
    observer: Option<Arc<Pool>>,
    actor_pools: Vec<Pool>,
    additional_actors: usize,
    scalar_actor: Option<NativeActivityIdentity>,
    profile: Option<ResourceProfile>,
    requests: Vec<FixtureRequest>,
    demands: BTreeMap<NativeActivityIdentity, u64>,
    control_unconfirmed: bool,
    actor_start_unconfirmed: bool,
    observations: usize,
    completed_observations: usize,
    completed_source_queries: u32,
    original_holder_drained: bool,
    unexercised_reason: Option<&'static str>,
}

impl Fixture {
    fn new(case: Case) -> Self {
        let directory = receipt_directory().join(case.name());
        let builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        let builder = {
            use std::os::unix::fs::DirBuilderExt;
            let mut builder = builder;
            builder.mode(0o700);
            builder
        };
        builder.create(&directory).expect("a fresh private child for this exact fixture case");
        Self::unstarted(directory)
    }

    fn unstarted(directory: PathBuf) -> Self {
        Self {
            cancellation: CancellationToken::new(),
            directory,
            admitted: None,
            admin: None,
            database: None,
            observer: None,
            actor_pools: vec![],
            additional_actors: 0,
            scalar_actor: None,
            profile: None,
            requests: vec![],
            demands: BTreeMap::new(),
            control_unconfirmed: false,
            actor_start_unconfirmed: false,
            observations: 0,
            completed_observations: 0,
            completed_source_queries: 0,
            original_holder_drained: false,
            unexercised_reason: None,
        }
    }

    async fn setup(&mut self, case: Case) -> Result<()> {
        self.control_unconfirmed = true;
        let admitted = until_cancelled(&self.cancellation, Box::pin(OwnedSourceFixture::open("culprit"))).await?;
        self.admitted = Some(admitted);
        let admitted = self.admitted.as_ref().ok_or_else(invalid_data)?;
        let admin = tokio::time::timeout(
            CONTROL_TIMEOUT,
            until_cancelled(
                &self.cancellation,
                Box::pin(async {
                    let mut admin = crate::test_support::connect(
                        &admitted.pool.fixture_config("master", "grant-fixture-admin"),
                        SessionKind::User,
                    )
                    .await?;
                    // The FULL native baseline nonce is verified on this same held actor before any derived DDL.
                    verify_owned_source(&mut admin).await?;
                    Ok(admin)
                }),
            ),
        )
        .await
        .map_err(|_| CollectionStop::CancellationUnconfirmed.error())??;
        // No administrative actor is reused after a dropped/failed command below.
        self.admin = Some(admin);
        self.control_unconfirmed = false;
        let database = format!(
            "{}_{}_{}_{}",
            admitted.database,
            case.name(),
            std::process::id(),
            chrono::Utc::now().timestamp_millis()
        );
        if database.len() > 128 {
            return Err(invalid_data());
        }
        self.database = Some(database.clone());
        self.admin_batch(&format!("CREATE DATABASE [{database}]"), AdministrativePurpose::Setup).await?;
        self.admin_batch(&format!("USE [{database}];{SEED};USE [master]"), AdministrativePurpose::Setup).await?;
        self.profile = Some(ResourceProfile::new(&database, case.pool_memory())?);
        self.install_profile().await?;
        save_cost_receipt(
            &self.directory,
            "resource-profile-installed",
            &self.profile.as_ref().ok_or_else(invalid_data)?.snapshot(),
        )?;
        let admitted = self.admitted.as_ref().ok_or_else(invalid_data)?;
        for index in 0..MAX_FIXTURE_REQUESTS {
            let route = self.profile.as_ref().ok_or_else(invalid_data)?.route(index)?;
            self.actor_pools.push(
                Pool::new(admitted.pool.fixture_config(&database, &route.application), None)
                    .with_recv_buffer_bytes(ACTOR_RECV_BUFFER_BYTES),
            );
        }
        self.observer = Some(Arc::new(Pool::new(admitted.pool.fixture_config(&database, "culprit"), None)));
        Ok(())
    }

    async fn install_profile(&mut self) -> Result<()> {
        let mut admin = self.admin.take().ok_or_else(|| CollectionStop::CancellationUnconfirmed.error())?;
        self.control_unconfirmed = true;
        let profile = self.profile.as_mut().ok_or_else(invalid_data)?;
        let result = tokio::time::timeout(
            CONTROL_TIMEOUT,
            until_cancelled(&self.cancellation, Box::pin(profile.install(&mut admin))),
        )
        .await
        .map_err(|_| CollectionStop::CancellationUnconfirmed.error())
        .and_then(|result| result);
        self.finish_admin(admin, result)
    }

    async fn remove_profile(&mut self) -> Result<()> {
        let mut admin = self.admin.take().ok_or_else(|| CollectionStop::CancellationUnconfirmed.error())?;
        self.control_unconfirmed = true;
        let profile = self.profile.as_mut().ok_or_else(invalid_data)?;
        let result = tokio::time::timeout(CONTROL_TIMEOUT, Box::pin(profile.remove(&mut admin)))
            .await
            .map_err(|_| CollectionStop::CancellationUnconfirmed.error())
            .and_then(|result| result);
        self.finish_admin(admin, result)
    }

    fn finish_admin(&mut self, admin: MsClient, result: Result<()>) -> Result<()> {
        match result {
            Ok(()) => {
                self.admin = Some(admin);
                self.control_unconfirmed = false;
                Ok(())
            }
            Err(error) => {
                self.control_unconfirmed = true;
                drop(admin);
                Err(error)
            }
        }
    }

    async fn admin_batch(&mut self, sql: &str, purpose: AdministrativePurpose) -> Result<()> {
        let mut admin = self.admin.take().ok_or_else(|| CollectionStop::CancellationUnconfirmed.error())?;
        self.control_unconfirmed = true;
        let sql = format!("/* culprit */ {sql}");
        let command = async {
            admin.simple_query(&sql).await.map_err(map_error)?.into_results().await.map_err(map_error)?;
            Ok(())
        };
        let result = match purpose {
            AdministrativePurpose::Setup => {
                tokio::time::timeout(CONTROL_TIMEOUT, until_cancelled(&self.cancellation, command)).await
            }
            AdministrativePurpose::Teardown => tokio::time::timeout(CONTROL_TIMEOUT, command).await,
        };
        self.finish_admin(
            admin,
            result.map_err(|_| CollectionStop::CancellationUnconfirmed.error()).and_then(|result| result),
        )
    }

    pub fn session(&self, index: usize) -> Result<&NativeActivityIdentity> {
        self.requests.get(index).map(|actor| &actor.session).ok_or_else(invalid_data)
    }

    #[cfg(test)]
    pub fn request_count(&self) -> usize {
        self.requests.len()
    }

    pub fn outputs_are_held(&self) -> bool {
        self.requests.iter().all(FixtureRequest::output_is_held)
    }

    #[cfg(test)]
    pub fn source_pool(&self) -> Result<Arc<Pool>> {
        self.observer.clone().ok_or_else(invalid_data)
    }

    pub fn control_started(&mut self) -> Result<()> {
        if self.cancellation.is_cancelled() {
            return Err(CollectionStop::Cancelled.error());
        }
        if self.control_unconfirmed {
            return Err(CollectionStop::CancellationUnconfirmed.error());
        }
        self.control_unconfirmed = true;
        Ok(())
    }

    pub fn control_completed(&mut self) {
        self.control_unconfirmed = false;
    }

    #[cfg(test)]
    pub fn can_observe(&self) -> bool {
        self.observations < MAX_NATIVE_OBSERVATIONS && !self.cancellation.is_cancelled()
    }

    #[cfg(test)]
    pub fn observation_stop(&mut self) -> Error {
        if self.cancellation.is_cancelled() {
            CollectionStop::Cancelled.error()
        } else {
            self.unexercised("required native state was not established within twelve source observations")
        }
    }

    pub async fn start_actor(&mut self) -> Result<()> {
        if self.cancellation.is_cancelled() {
            return Err(CollectionStop::Cancelled.error());
        }
        if self.requests.len() + self.additional_actors >= MAX_FIXTURE_REQUESTS {
            return Err(self.unexercised("no native waiting peer was observed with the three admitted fixture actors"));
        }
        self.require_next_demand()?;
        let index = self.requests.len();
        let pool = self.actor_pools.get(index).ok_or_else(invalid_data)?;
        let route = self.profile.as_ref().ok_or_else(invalid_data)?.route(index)?;
        self.actor_start_unconfirmed = true;
        let actor = FixtureRequest::start(pool, &route, &self.cancellation).await?;
        self.requests.push(actor);
        self.actor_start_unconfirmed = false;
        Ok(())
    }

    /// The existing actor/profile/teardown owner also retains one scalar episode actor. Its original
    /// response must settle and its client close before control_completed reopens owned DDL cleanup.
    pub fn begin_scalar_actor(&mut self) -> Result<()> {
        if self.requests.len() + self.additional_actors >= MAX_FIXTURE_REQUESTS {
            return Err(invalid_data());
        }
        self.control_started()?;
        self.additional_actors += 1;
        Ok(())
    }

    pub fn register_scalar_actor(&mut self, actor: NativeActivityIdentity) -> Result<()> {
        if !self.control_unconfirmed || self.additional_actors != 1 || self.scalar_actor.is_some() {
            return Err(invalid_data());
        }
        self.scalar_actor = Some(actor);
        Ok(())
    }

    pub fn settle_scalar_actor(&mut self, retired: SettledScalarActor) -> Result<()> {
        let database = self.database.as_deref().ok_or_else(invalid_data)?;
        let actor = self.scalar_actor.as_ref().ok_or_else(invalid_data)?;
        if !self.control_unconfirmed || !retired.matches(database, actor) {
            return Err(invalid_data());
        }
        self.control_completed();
        Ok(())
    }

    pub fn original_context(&self) -> Result<(&OwnedSourceFixture, &str)> {
        Ok((self.admitted.as_ref().ok_or_else(invalid_data)?, self.database.as_deref().ok_or_else(invalid_data)?))
    }

    pub fn scalar_application(&self) -> Result<String> {
        Ok(self.profile.as_ref().ok_or_else(invalid_data)?.route(MAX_FIXTURE_REQUESTS - 1)?.application)
    }

    pub async fn verify_scalar_route(&self, client: &mut MsClient) -> Result<NativeActivityIdentity> {
        let route = self.profile.as_ref().ok_or_else(invalid_data)?.route(MAX_FIXTURE_REQUESTS - 1)?;
        tokio::time::timeout(CONTROL_TIMEOUT, super::actors::verify_route(client, &route, &self.cancellation))
            .await
            .map_err(|_| CollectionStop::CancellationUnconfirmed.error())?
            .map(|(session, _)| session)
    }

    pub fn require_next_demand(&mut self) -> Result<()> {
        if let Some(previous) = self.requests.last() {
            let demand = self.demands.get(&previous.session).ok_or_else(invalid_data)?;
            let current = self
                .demands
                .values()
                .try_fold(0u64, |total, value| total.checked_add(*value))
                .ok_or_else(invalid_data)?;
            if !current.checked_add(*demand).is_some_and(|next| next <= MAX_FIXTURE_MEMORY_KIB) {
                return Err(self.unexercised(
                    "next or observed native reservation exceeds the unchanged two-GiB fixture allowance",
                ));
            }
        }
        Ok(())
    }

    #[cfg(feature = "native-test-support")]
    pub fn record_observed_request_demand(&mut self, session: NativeActivityIdentity, demand: u64) -> Result<()> {
        let current = self
            .demands
            .values()
            .try_fold(0u64, |total, amount| total.checked_add(*amount))
            .ok_or_else(invalid_data)?;
        if demand == 0 || !current.checked_add(demand).is_some_and(|next| next <= MAX_FIXTURE_MEMORY_KIB) {
            return Err(
                self.unexercised("observed owned request demand exceeds the unchanged two-GiB fixture allowance")
            );
        }
        self.demands.insert(session, demand);
        Ok(())
    }

    pub fn unexercised(&mut self, reason: &'static str) -> Error {
        self.unexercised_reason = Some(reason);
        Error::invalid(format!("owned grant fixture control unexercised: {reason}"))
    }

    #[cfg(test)]
    pub(super) async fn observe(&mut self) -> Result<NativePoint> {
        if !self.can_observe() {
            return Err(self.observation_stop());
        }
        self.observations += 1;
        let point = observations::capture(
            self.source_pool()?,
            self.admitted.as_ref().ok_or_else(invalid_data)?.port,
            self.admitted.as_ref().ok_or_else(invalid_data)?.password().expose_secret(),
            self.database.as_deref().ok_or_else(invalid_data)?,
            &self.cancellation,
            &self.directory,
            self.observations,
        )
        .await?;
        self.completed_observations += 1;
        self.completed_source_queries = self
            .completed_source_queries
            .checked_add(point.queries)
            .ok_or_else(|| CollectionStop::QueryLimit.error())?;
        self.record_demands(&point)?;
        Ok(point)
    }

    #[cfg(test)]
    fn record_demands(&mut self, point: &NativePoint) -> Result<()> {
        let mut granted = 0u64;
        for actor in &self.requests {
            let Some(row) = point.actor(&actor.session)? else {
                continue;
            };
            let requested = row.requested_kibibytes.ok_or_else(invalid_data)?.get();
            self.demands
                .entry(actor.session.clone())
                .and_modify(|value| *value = (*value).max(requested))
                .or_insert(requested);
            if let Some(value) = row.granted_kibibytes {
                granted = granted.checked_add(value.get()).ok_or_else(invalid_data)?;
            }
        }
        let requested =
            self.demands.values().try_fold(0u64, |total, value| total.checked_add(*value)).ok_or_else(invalid_data)?;
        if requested > MAX_FIXTURE_MEMORY_KIB || granted > MAX_FIXTURE_MEMORY_KIB {
            return Err(
                self.unexercised("next or observed native reservation exceeds the unchanged two-GiB fixture allowance")
            );
        }
        Ok(())
    }

    #[cfg(test)]
    pub async fn pause(&self) -> Result<()> {
        until_cancelled(&self.cancellation, async {
            tokio::time::sleep(OBSERVATION_INTERVAL).await;
            Ok(())
        })
        .await
    }

    /// Until the server can't send any more of the holder's rows, because nobody reads them. Until then they only fill the
    /// buffers of the network, and a holder whose rows all fit there would be done and give its memory back.
    pub async fn await_held_output(&mut self) -> Result<()> {
        let cancellation = self.cancellation.clone();
        let holder = self.requests.first_mut().ok_or_else(invalid_data)?;
        holder.await_first_row(&cancellation).await?;
        let session = holder.session.id.parse::<i16>().map_err(|_| invalid_data())?;
        let request = format!("SELECT 1 FROM sys.dm_exec_requests WHERE session_id={session}");
        let sql = format!(
            "WHILE NOT EXISTS({request} AND wait_type='ASYNC_NETWORK_IO' AND wait_time>=200) BEGIN \
             IF NOT EXISTS({request}) THROW 50000,'The network took every row of the holder.',1; \
             WAITFOR DELAY '00:00:00.020' END"
        );
        self.watch_actors(&sql).await
    }

    /// Until the server has this session in its queue for memory. On a busy machine that can take longer than any pause.
    pub async fn await_queued_grant(&mut self, session: &NativeActivityIdentity) -> Result<()> {
        let session = session.id.parse::<i16>().map_err(|_| invalid_data())?;
        let sql = format!(
            "WHILE NOT EXISTS(SELECT 1 FROM sys.dm_exec_query_memory_grants \
             WHERE session_id={session} AND grant_time IS NULL AND wait_time_ms>0) WAITFOR DELAY '00:00:00.020'"
        );
        self.watch_actors(&sql).await
    }

    /// The actors are still at work meanwhile, and whether they ended stays as open as before.
    async fn watch_actors(&mut self, sql: &str) -> Result<()> {
        let unconfirmed = self.control_unconfirmed;
        self.admin_batch(sql, AdministrativePurpose::Setup).await?;
        self.control_unconfirmed = unconfirmed;
        Ok(())
    }

    pub async fn drain_original_holder(&mut self) -> Result<u32> {
        // This retires the SAME original response and is permitted after cancellation. It starts no SQL
        // and never turns cancellation into accepted intervention evidence.
        if !self.outputs_are_held() || self.original_holder_drained {
            return Err(invalid_data());
        }
        let holder = self.requests.first_mut().ok_or_else(invalid_data)?;
        holder.release();
        let rows = holder.join(Instant::now() + super::ACTOR_DRAIN_TIMEOUT).await?;
        self.original_holder_drained = true;
        if !self.requests.iter().skip(1).all(FixtureRequest::output_is_held) {
            return Err(invalid_data());
        }
        Ok(rows)
    }

    async fn settle(&mut self, deadline: Instant) -> serde_json::Value {
        // Releasing a waiting actor cannot wait for that actor to obtain its first result packet.
        for request in &mut self.requests {
            request.release();
        }
        let mut actors = vec![];
        let mut actors_confirmed = !self.actor_start_unconfirmed;
        for request in &mut self.requests {
            let result = request.join(deadline).await;
            actors_confirmed &= result.is_ok();
            actors.push(serde_json::json!({
                "session": request.session,
                "prework_native_clock_without_offset":request.ready_without_offset,
                "completed_rows": request.completed_rows(),
                "error": result.err(),
            }));
        }
        let sources_confirmed =
            self.observer.as_ref().is_none_or(|pool| pool.source_shutdown() == SourceShutdown::Quiescent)
                && self.actor_pools.iter().all(|pool| pool.source_shutdown() == SourceShutdown::Quiescent);
        self.observer.take();
        self.actor_pools.clear();
        let may_drop = actors_confirmed
            && sources_confirmed
            && !self.control_unconfirmed
            && self.admin.is_some()
            && Instant::now() + CONTROL_TIMEOUT * 2 <= deadline;
        let mut database_removed = self.database.is_none();
        let mut drop_error = None;
        let mut profile_error = None;
        let mut database_cleanup_withheld = self.database.is_some() && !may_drop;
        if may_drop && let Some(database) = self.database.clone() {
            if self.profile.is_some()
                && let Err(error) = self.remove_profile().await
            {
                profile_error = Some(error);
            }
            database_cleanup_withheld = profile_error.is_some() || Instant::now() + CONTROL_TIMEOUT > deadline;
            if !database_cleanup_withheld {
                let sql = format!(
                    "USE [master];ALTER DATABASE [{database}] SET SINGLE_USER WITH ROLLBACK IMMEDIATE;DROP DATABASE [{database}]"
                );
                match self.admin_batch(&sql, AdministrativePurpose::Teardown).await {
                    Ok(()) => database_removed = true,
                    Err(error) => drop_error = Some(error),
                }
            }
        }
        self.admin.take();
        serde_json::json!({
            "actors": actors,
            "actor_completion_confirmed": actors_confirmed,
            "source_shutdown_confirmed": sources_confirmed,
            "administrative_shutdown_unconfirmed": self.control_unconfirmed,
            "owned_database_removed": database_removed,
            "drop_withheld": database_cleanup_withheld,
            "drop_error": drop_error,
            "resource_profile":self.profile.as_ref().map(ResourceProfile::snapshot),
            "profile_cleanup_error":profile_error,
            "cleanup_confirmed": actors_confirmed && sources_confirmed && !self.control_unconfirmed && database_removed,
        })
    }
}

pub(super) async fn run(case: Case, body: impl FnOnce(&mut Fixture) -> LocalBoxFuture<'_, Result<()>> + 'static) {
    // The controller must return Pending before LocalSet polls the owned body task. Its large receipt/setup
    // poll frame therefore cannot remain on the native connection stack while the body runs.
    tokio::task::LocalSet::new().run_until(run_case(case, body)).await;
}

async fn run_case(case: Case, body: impl FnOnce(&mut Fixture) -> LocalBoxFuture<'_, Result<()>> + 'static) {
    let started = Instant::now();
    let deadline = started + CASE_TIMEOUT;
    let mut fixture = Box::new(Fixture::new(case));
    let cancellation = fixture.cancellation.clone();
    let (setup_expired, setup) = finish_case(
        started + SETUP_TIMEOUT,
        &cancellation,
        Box::pin(AssertUnwindSafe(fixture.setup(case)).catch_unwind()),
    )
    .await;
    let (body_expired, body) = match setup {
        Ok(Ok(())) if !setup_expired => {
            let body_deadline = (Instant::now() + BODY_TIMEOUT).min(deadline - SETTLEMENT_TIMEOUT);
            // This is the only body task. It owns the existing fixture, catches the original body outcome
            // and returns that same owner. Never abort or detach it: cancellation still awaits settlement.
            let task = tokio::task::spawn_local(run_owned_body(fixture, move |owner| body(owner.as_mut())));
            let (expired, completed) = finish_case(body_deadline, &cancellation, task).await;
            let (returned, outcome) = completed.expect("the owned body returns its fixture and caught outcome");
            fixture = returned;
            (expired, outcome)
        }
        Ok(Ok(())) => (false, Ok(Err(CollectionStop::TimedOut.error()))),
        result => (false, result),
    };
    let settlement = Box::pin(fixture.settle(deadline)).await;
    let elapsed = started.elapsed();
    save_cost_receipt(
        &fixture.directory,
        "case",
        &serde_json::json!({
            "case": case.name(),
            "diagnostic_only":case.diagnostic_only(),
            "native_owned_baseline": fixture.admitted.as_ref().map(|owner| &owner.database),
            "owned_derived_database": fixture.database,
            "workload_actors": fixture.requests.len() + fixture.additional_actors,
            "held_output_actors": fixture.requests.len(),
            "scalar_episode_actors": fixture.additional_actors,
            "actor_limit": MAX_FIXTURE_REQUESTS,
            "source_points_started": fixture.observations,
            "source_points_completed": fixture.completed_observations,
            "source_point_limit": MAX_NATIVE_OBSERVATIONS,
            "source_queries_in_completed_points": fixture.completed_source_queries,
            "source_query_count": (fixture.completed_observations == fixture.observations)
                .then_some(fixture.completed_source_queries),
            "source_queries_upper_bound": fixture.observations * super::SOURCE_QUERY_LIMIT as usize,
            "source_query_scope":"measured-source points only; canonical Outbox captures retain their own source_queries in the episode manifests",
            "whole_login_or_cold_start_cost_proved":false,
            "rust_case_elapsed_ms": elapsed.as_secs_f64() * 1000.0,
            "rust_case_limit_seconds": CASE_TIMEOUT.as_secs(),
            "supervisor_startup_included": false,
            "setup_deadline_reached": setup_expired,
            "body_deadline_reached": body_expired,
            "original_holder_drained": fixture.original_holder_drained,
            "settlement": settlement,
            "body_error": body.as_ref().ok().and_then(|result| result.as_ref().err()),
            "unexercised_reason":fixture.unexercised_reason,
            "panicked": body.is_err(),
            "production_cost_qualified": false,
            "managed_azure_profile_qualified": false,
            "active_source_cancellation_control": "not attempted; case-deadline cancellation is safety cleanup only",
            "competing_lock_control": "unexercised; no extra actor or changed workload was introduced",
        }),
    )
    .expect("write the private original case receipt after settlement");
    require_case_success(body, &settlement, !setup_expired && !body_expired && elapsed <= CASE_TIMEOUT)
        .expect("the owned case must establish its declared observations within the fixed bounds");
}

// Call only after the original settlement and case receipt have completed. Secondary cleanup or deadline
// failure must not replace the original body error/panic; neither branch changes any native uncertainty flag.
fn require_case_success(
    body: std::thread::Result<Result<()>>,
    settlement: &serde_json::Value,
    within_deadline: bool,
) -> Result<()> {
    match body {
        Ok(result) => result?,
        Err(original) => std::panic::resume_unwind(original),
    }
    assert!(settlement["cleanup_confirmed"].as_bool() == Some(true), "{settlement}");
    assert!(within_deadline, "owned case deadline reached");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // These measure stored futures, not active poll-stack allocations. The body scheduling controls and
    // original native execution/settlement acceptance separately verify the owned runtime boundary.
    const MAX_CASE_FUTURE_BYTES: usize = 4 * 1024;
    const MAX_SOURCE_PHASE_FUTURE_BYTES: usize = 64 * 1024;
    const MAX_SETTLEMENT_FUTURE_BYTES: usize = 8 * 1024;

    fn frame_bytes(name: &str, future: &impl std::future::Future) -> usize {
        let bytes = std::mem::size_of_val(future);
        // Constructing and dropping these unpolled futures does not read environment/configuration, open a
        // connection, create a directory or dispatch any fixture/source SQL.
        eprintln!("owned grant fixture: {name} unboxed future frame = {bytes} bytes");
        bytes
    }

    #[test]
    fn native_body_error_remains_primary_after_failed_cleanup_and_deadline() {
        let settlement = serde_json::json!({
            "cleanup_confirmed":false,"administrative_shutdown_unconfirmed":true,"drop_withheld":true,
        });
        let unchanged = settlement.clone();
        let error =
            require_case_success(Ok(Err(CollectionStop::SourceUnavailable.error())), &settlement, false).unwrap_err();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceUnavailable);
        assert_eq!(settlement, unchanged, "error precedence grants no new native completion authority");
    }

    #[test]
    fn native_body_panic_payload_survives_secondary_cleanup_and_deadline_failure() {
        let settlement = serde_json::json!({"cleanup_confirmed":false});
        let panic = std::panic::catch_unwind(AssertUnwindSafe(|| {
            require_case_success(Err(Box::new("original native body panic")), &settlement, false)
        }))
        .unwrap_err();
        assert_eq!(panic.downcast_ref::<&str>(), Some(&"original native body panic"));
    }

    #[test]
    fn a_successful_body_still_requires_confirmed_cleanup_and_its_original_deadline() {
        for (cleanup, within_deadline) in [(false, true), (true, false)] {
            let settlement = serde_json::json!({"cleanup_confirmed":cleanup});
            assert!(
                std::panic::catch_unwind(|| { require_case_success(Ok(Ok(())), &settlement, within_deadline) })
                    .is_err()
            );
        }
        let settlement = serde_json::json!({"cleanup_confirmed":true});
        require_case_success(Ok(Ok(())), &settlement, true).unwrap();
    }

    #[test]
    fn native_fixture_future_frames_stay_within_their_owned_phase_budgets() {
        let case = frame_bytes("case", &run(Case::DrainOutput, |f| Box::pin(super::super::drain::prove(f))));
        let mut fixture = Fixture::unstarted(PathBuf::new());
        let setup = frame_bytes("setup", &fixture.setup(Case::DrainOutput));
        let reservations = frame_bytes("reservation proof", &super::super::reservations::prove(&mut fixture));
        let drain = frame_bytes("drain proof", &super::super::drain::prove(&mut fixture));
        let settlement = frame_bytes("settlement", &fixture.settle(Instant::now()));
        // Report every actual frame before any assertion, so a red first bound cannot hide later sizes.
        for (name, bytes, limit) in [
            ("case", case, MAX_CASE_FUTURE_BYTES),
            ("setup", setup, MAX_SOURCE_PHASE_FUTURE_BYTES),
            ("reservation proof", reservations, MAX_SOURCE_PHASE_FUTURE_BYTES),
            ("drain proof", drain, MAX_SOURCE_PHASE_FUTURE_BYTES),
            ("settlement", settlement, MAX_SETTLEMENT_FUTURE_BYTES),
        ] {
            assert!(bytes <= limit, "{name} future grew to {bytes} bytes (limit {limit}); box the actual owned phase");
        }
    }
}

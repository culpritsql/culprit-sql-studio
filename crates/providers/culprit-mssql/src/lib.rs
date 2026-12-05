//! SQL Server provider: reads Query Store, the plan cache and catalog/DMV statistics into a Culprit snapshot.
//! Every statistics query is read-only and runs with a short lock timeout and low deadlock priority.

// Plaintext fixture construction is available only in debug/test builds. Shipping features never enable this feature.
#[cfg(all(feature = "native-test-support", not(debug_assertions)))]
compile_error!(
    "culprit-mssql-provider native-test-support requires debug assertions and is unavailable in release builds"
);

mod activity;
mod actual;
mod ado;
mod advice;
mod backup_history;
mod builtin_safety;
pub use builtin_safety::verify as verify_builtin_safety;
mod cache_entry_memory;
mod cache_summary;
mod cached_definitions;
mod cached_payload;
mod cached_runtime;
mod cached_statements;
mod catalog_expression;
mod catalog_visibility;
mod cdc;
mod change_capture;
mod change_feed;
mod check_constraints;
mod collect;
mod columns;
mod columnstore_rowgroups;
mod compiler_gateways;
mod conn;
mod constraints;
mod database_identity;
mod database_properties;
pub mod deadlocks;
mod deployment;
mod foreign_keys;
mod full_text_populations;
mod grants;
mod index_operations;
mod indexes;
mod instance;
mod jobs;
mod live;
mod local_source;
mod qualification;
mod table_memory;
pub use qualification::assess_recipe_qualification;
mod memory_clerks;
mod memory_failures;
mod missing_indexes;
mod native_counter_fields;
mod native_failures;
mod numa_nodes;
mod oom_events;
mod open_transactions;
mod operations;
mod page_waits;
mod partitions;
mod performance;
mod periods;
use culprit_core::analysis::mssql_plan_capture as mssql;
use culprit_core::engine_ids;
#[cfg(all(feature = "native-test-support", debug_assertions))]
pub mod native_test_support;
#[cfg(test)]
mod plan_tests;
mod pressure;
mod probe;
mod processors;
mod query_store;
mod queues;
mod read;
mod read_metrics;
mod recorded;
mod relational_inputs;
mod replica;
mod replication;
mod request_memory;
mod resource_counters;
mod resources;
mod retained_definitions;
mod schedulers;
mod settings;
mod signals;
pub mod sources;
mod spread;
mod sql_time;
mod statement;
mod statement_origin;
mod statistics;
mod storage_io;
mod tables;
mod task_space;
mod telemetry;
mod tempdb_metadata_memory;
#[cfg(any(test, feature = "native-test-support"))]
mod test_support;
mod timeline;
mod triggers;
mod value;
mod version_store;
mod waits;
#[cfg(test)]
mod words;
mod workload;

use async_trait::async_trait;
use culprit_core::{
    ConnectionSpec, Environment, ExplainMode, LiveState, Plan, Provider, Result, ResultSet, ServerInfo, SessionAction,
    SessionActionOutcome, SessionActionTarget, SnapshotAcquisition, SnapshotOptions,
};

pub use ado::parse_ado;
use conn::{MsClient, Pool, SessionKind};

/// Identity of this crate's collector and native-plan parser, including a build revision when supplied.
pub fn component_version() -> culprit_core::ComponentVersion {
    culprit_core::ComponentVersion::package(
        env!("CARGO_PKG_NAME"),
        env!("CARGO_PKG_VERSION"),
        option_env!("CULPRIT_BUILD_REVISION").or(option_env!("GITHUB_SHA")),
    )
}

fn native_roster() -> culprit_core::Roster {
    culprit_core::Roster::new([&culprit_mssql_portable::PROFILE], &[&culprit_mssql_portable::ID])
        .expect("one native profile has one engine id")
}

fn native_owner() -> culprit_core::ResolvedEngine {
    static OWNER: std::sync::OnceLock<culprit_core::ResolvedEngine> = std::sync::OnceLock::new();
    *OWNER.get_or_init(|| {
        native_roster().require(&culprit_mssql_portable::ID).expect("the native profile admits its own id")
    })
}

pub struct MssqlProvider {
    endpoint_host: String,
    endpoint_port: u16,
    environment: Environment,
    pool: std::sync::Arc<Pool>,
}

impl MssqlProvider {
    pub fn new(spec: &ConnectionSpec) -> Result<Self> {
        Self::new_with_read_context(spec, culprit_core::ProviderReadContext::unobserved())
    }

    pub fn new_with_read_context(spec: &ConnectionSpec, context: culprit_core::ProviderReadContext) -> Result<Self> {
        let engine = match context.admitted_engine() {
            Some(engine) => {
                culprit_core::EngineAccess::admitted(engine).require_owner(engine_ids::MSSQL)?;
                culprit_core::ResolvedConnection::open(spec, engine)?;
                engine
            }
            None => conn::standalone_owner(),
        };
        let (config, endpoint_port) = conn::build_config_in(spec, engine)?;
        context.complete_reader_coverage();
        Ok(MssqlProvider {
            environment: spec.environment,
            pool: std::sync::Arc::new(Pool::with_owner(config, spec.transport.clone(), engine, context)),
            endpoint_host: spec.host.trim().into(),
            endpoint_port,
        })
    }

    /// Bind only the factory's current invocation before any provider method; no native work is performed.
    pub fn with_read_context(mut self, context: culprit_core::ProviderReadContext) -> Result<Self> {
        let pool = std::sync::Arc::get_mut(&mut self.pool)
            .ok_or_else(|| culprit_core::telemetry::DeliveryProblem::Integrity.error())?;
        if let Some(engine) = context.admitted_engine() {
            culprit_core::EngineAccess::admitted(engine).require_owner(pool.engine().id())?;
        }
        context.complete_reader_coverage();
        pool.observation = context;
        Ok(self)
    }

    /// Explicit cost measurement reuses the same native snapshot reader with its recorded execution context.
    pub fn qualification_source(
        &self,
        request: &culprit_core::telemetry::CollectionRequest,
    ) -> Result<Box<dyn culprit_core::telemetry::TelemetrySource>> {
        telemetry::qualification_source(self.pool.clone(), request, self.endpoint_host.clone(), self.endpoint_port)
    }

    async fn user_session(&self) -> Result<MsClient> {
        self.pool.observation.partial_reader_coverage(culprit_core::ProviderReadGap::UnhookedEnrichment);
        self.pool.connect(SessionKind::User).await
    }
}

/// Static declarations from the same source registrations that construct native telemetry readers.
/// This does not construct a provider, resolve credentials or establish runtime availability or work cost.
pub fn telemetry_recipes() -> Vec<culprit_core::telemetry::RecipeDescriptor> {
    telemetry::recipes()
}

/// Existing baseline readers capable of enforcing an independently admitted native profile. No admission is issued.
pub fn telemetry_profile_selectors() -> Vec<culprit_core::telemetry::RecipeSelector> {
    telemetry::profile_selectors()
}

#[async_trait]
impl culprit_core::TelemetryProvider for MssqlProvider {
    async fn telemetry_resources(
        &self,
        request: &culprit_core::telemetry::ResourceDiscoveryRequest,
    ) -> Result<Vec<culprit_core::telemetry::CollectionResource>> {
        telemetry::discover_resources(self.pool.clone(), request).await
    }
    fn telemetry_source(
        &self,
        request: &culprit_core::telemetry::CollectionRequest,
    ) -> Result<Box<dyn culprit_core::telemetry::TelemetrySource>> {
        telemetry::source(self.pool.clone(), request, self.endpoint_host.clone(), self.endpoint_port)
    }
    fn telemetry_source_for_safety(
        &self,
        request: &culprit_core::telemetry::CollectionRequest,
        profile: &culprit_core::telemetry::SourceProfileAdmission,
    ) -> Result<Box<dyn culprit_core::telemetry::TelemetrySource>> {
        let policy =
            profile.builtin_policy().ok_or_else(|| culprit_core::telemetry::CollectionStop::SourceChanged.error())?;
        if !builtin_safety::verify(policy)? {
            return Err(culprit_core::telemetry::CollectionStop::SourceChanged.error());
        }
        telemetry::safety_source(self.pool.clone(), request, self.endpoint_host.clone(), self.endpoint_port, profile)
    }
    fn telemetry_source_for_profile(
        &self,
        request: &culprit_core::telemetry::CollectionRequest,
        profile: &culprit_core::telemetry::SourceProfileAdmission,
    ) -> Result<Box<dyn culprit_core::telemetry::TelemetrySource>> {
        telemetry::profile_source(self.pool.clone(), request, self.endpoint_host.clone(), self.endpoint_port, profile)
    }
    async fn telemetry_intervals(
        &self,
        request: &culprit_core::telemetry::IntervalDiscoveryRequest,
    ) -> Result<culprit_core::telemetry::IntervalDiscoveryPage> {
        telemetry::discover(self.pool.clone(), &self.endpoint_host, self.endpoint_port, request).await
    }
}

#[async_trait]
impl Provider for MssqlProvider {
    fn as_telemetry(&self) -> Option<&dyn culprit_core::TelemetryProvider> {
        Some(self)
    }

    fn source_shutdown(&self) -> culprit_core::telemetry::SourceShutdown {
        self.pool.source_shutdown()
    }

    fn collector_version(&self) -> culprit_core::ComponentVersion {
        component_version()
    }

    fn engine(&self) -> culprit_core::ResolvedEngine {
        self.pool.engine()
    }

    async fn probe(&self) -> Result<ServerInfo> {
        let probe = self.pool.observe(|c| Box::pin(probe::run(c))).await?;
        let (have, missing) = probe::expected_capabilities(&probe);
        Ok(probe::server_info(&probe, have, missing, self.pool.engine()))
    }

    async fn acquire(&self, connection: &str, options: &SnapshotOptions) -> Result<SnapshotAcquisition> {
        let snapshot = collect::snapshot(self, connection, options).await?;
        SnapshotAcquisition::from_snapshot(snapshot)
    }

    async fn acquire_populations(
        &self,
        connection: &str,
        options: &SnapshotOptions,
    ) -> Result<culprit_core::PopulationAcquisition> {
        collect::snapshot_populations(self, connection, options).await?.try_into()
    }

    async fn explain(&self, sql: &str, mode: ExplainMode) -> Result<Plan> {
        let mut client = self.user_session().await?;
        match mode {
            ExplainMode::Estimated => statement::estimated_plan(&mut client, sql).await,
            ExplainMode::Analyze => statement::actual_plan(&mut client, sql).await,
        }
    }

    async fn live(&self) -> Result<LiveState> {
        Ok(self.live_with_database().await?.0)
    }

    async fn live_with_database(&self) -> Result<(LiveState, Option<culprit_core::DatabaseIdentity>)> {
        let (live, database) = live::collect_with_database(
            self.pool.clone(),
            self.endpoint_host.clone(),
            self.endpoint_port,
            !self.environment.is_production(),
        )
        .await?;
        Ok((live, Some(database)))
    }

    async fn lock_waits(&self) -> Result<Vec<culprit_core::LockWait>> {
        self.pool.observe(|c| Box::pin(deadlocks::lock_waits(c))).await
    }

    async fn deadlocks_in(
        &self,
        since_hours: f64,
        _engine: culprit_core::EngineAccess,
    ) -> Result<culprit_core::DeadlockReport> {
        let budget = culprit_core::telemetry::CollectionBudget { page_bytes: 8 * 1024 * 1024, ..Default::default() };
        let mut reader = read::ReadSession::new(self.pool.clone(), budget);
        let result = deadlocks::recent(&mut reader, since_hours).await;
        if reader.close().await == culprit_core::telemetry::SourceShutdown::Unconfirmed {
            return Err(culprit_core::telemetry::CollectionStop::CancellationUnconfirmed.error());
        }
        result
    }

    async fn recorded_changes_in(
        &self,
        since: &str,
        _engine: culprit_core::EngineAccess,
    ) -> Result<Vec<culprit_core::ChangeEvent>> {
        let since = since.to_string();
        self.pool
            .observe(move |c| {
                let since = since.clone();
                Box::pin(async move { recorded::changes(c, &since).await })
            })
            .await
    }

    async fn wait_sample(&self, seconds: u32) -> Result<culprit_core::WaitSample> {
        let probe = self.pool.observe(|c| Box::pin(probe::run(c))).await?;
        if !probe.can_read_dmvs() {
            return Err(waits_unreadable(probe.grant_hint()));
        }
        let azure = probe.is_azure_sql_database();
        let budget = culprit_core::telemetry::CollectionBudget {
            total_timeout_ms: seconds.saturating_mul(1000).saturating_add(60_000).min(900_000),
            ..Default::default()
        };
        let mut reader = read::ReadSession::new(self.pool.clone(), budget);
        let result = pressure::sample(&mut reader, azure, seconds).await;
        if reader.close().await == culprit_core::telemetry::SourceShutdown::Unconfirmed {
            return Err(culprit_core::telemetry::CollectionStop::CancellationUnconfirmed.error());
        }
        result
    }

    async fn interrupt_session(
        &self,
        target: &SessionActionTarget,
        action: SessionAction,
    ) -> Result<SessionActionOutcome> {
        if self.environment.is_production() {
            return Err(SessionActionTarget::production());
        }
        live::interrupt(&self.pool, &self.endpoint_host, self.endpoint_port, target, action).await
    }

    async fn period_stats(
        &self,
        baseline: &culprit_core::changes::Period,
        recent: &culprit_core::changes::Period,
        population: Option<&culprit_core::telemetry::NativeIdentity>,
    ) -> Result<Option<culprit_core::changes::PeriodData>> {
        let mut reader = query_store::Reader::open(self.pool.clone());
        reader.select_population(population)?;
        let result = periods::collect(&mut reader, baseline, recent).await;
        if reader.close().await == culprit_core::telemetry::SourceShutdown::Unconfirmed {
            return Err(culprit_core::telemetry::CollectionStop::CancellationUnconfirmed.error());
        }
        result
    }

    async fn stored_plan(&self, query_id: &str, plan_id: &str) -> Result<Option<Plan>> {
        let numeric = |s: &str| !s.is_empty() && s.chars().all(|c| c.is_ascii_digit());
        if !numeric(query_id) || !numeric(plan_id) {
            return Err(actual::ids_are_numbers());
        }
        let mut reader = query_store::Reader::open(self.pool.clone());
        let result =
            reader.definitions(&[plan_id.to_owned()], query_store::definitions::Kind::Plan, 2 * 1024 * 1024).await;
        if reader.close().await == culprit_core::telemetry::SourceShutdown::Unconfirmed {
            return Err(culprit_core::telemetry::CollectionStop::CancellationUnconfirmed.error());
        }
        let definitions = result?;
        let Some(definition) = definitions
            .into_iter()
            .find(|definition| definition.plan.as_ref().is_some_and(|plan| plan.query.query_id == query_id))
        else {
            return Ok(None);
        };
        definition.payload.text().map(mssql::parse).transpose()
    }

    async fn last_actual_plan(
        &self,
        request: &culprit_core::telemetry::RetainedActualPlanRequest,
    ) -> Result<culprit_core::telemetry::RetainedActualPlan> {
        actual::last_actual_plan(&self.pool, &self.endpoint_host, self.endpoint_port, request).await
    }

    async fn query_progress(&self, session: &str, _with_plan: bool) -> Result<culprit_core::QueryProgress> {
        actual::query_progress(&self.pool, session).await
    }

    async fn run(&self, sql: &str, limit: usize) -> Result<ResultSet> {
        let statement = culprit_core::sql::read_only_statement_for_grammar(sql, self.pool.engine())?;
        let mut client = self.user_session().await?;
        statement::run_read_only(&mut client, statement, limit).await
    }

    async fn preview(&self, sql: &str, limit: usize) -> Result<ResultSet> {
        let statement = culprit_core::sql::read_only_statement_for_grammar(sql, self.pool.engine())?;
        let mut client = self.user_session().await?;
        let sql = statement.to_owned();
        let pool = self.pool.clone();
        let transport = self.pool.transport_owner();
        // The task retains the client so dropping its caller still sends Attention and closes the session.
        let (owner, canceled) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            // Keep an SSH route alive long enough to deliver cancellation after its provider has been dropped.
            let _transport = transport;
            let result = tokio::select! {
                biased;
                _ = canceled => None,
                result = tokio::time::timeout(culprit_core::limits::PREVIEW_TIMEOUT, statement::run_read_only(&mut client, &sql, limit)) => Some(result),
            };
            match result {
                Some(Ok(result)) => result,
                _ => {
                    if !matches!(
                        tokio::time::timeout(std::time::Duration::from_secs(1), client.cancel_query()).await,
                        Ok(Ok(()))
                    ) {
                        pool.mark_uncertain();
                        return Err(culprit_core::telemetry::CollectionStop::CancellationUnconfirmed.error());
                    }
                    Err(culprit_core::limits::timeout_error())
                }
            }
        });
        let result = task.await.map_err(|_| {
            self.pool.mark_uncertain();
            preview_stopped()
        })?;
        drop(owner);
        result
    }

    async fn statement_types(&self, sql: &str) -> Result<Option<Vec<culprit_core::ServerStatement>>> {
        let mut client = self.user_session().await?;
        let types = statement::statement_types(&mut client, sql).await?;
        Ok(types.map(|types| {
            types.into_iter().map(|label| culprit_core::ServerStatement::for_engine(self.engine(), label)).collect()
        }))
    }

    /// SQL Server has no read-only transactions, so reads and writes share one path (autocommit); the Workspace only
    /// sends statements here that the classifier proved read, or that the person confirmed.
    async fn execute(&self, sql: &str, limit: usize) -> Result<ResultSet> {
        let mut client = self.user_session().await?;
        if !statement::returns_rows(sql, self.pool.engine()) {
            // "2 rows changed, committed." — the same words MySQL and PostgreSQL use.
            return statement::run_changes(&mut client, sql).await;
        }
        let mut result = statement::run(&mut client, sql, limit).await?;
        result.messages.push(statement::committed());
        Ok(result)
    }
}

/// Sampling waits without permission to read them; `grant` gives it.
pub(crate) fn waits_unreadable(grant: String) -> culprit_core::Error {
    culprit_core::Error::new(
        culprit_core::ErrorCode::PermissionDenied,
        culprit_core::t!("provider.mssql.waits.unreadable"),
    )
    .with_hint(grant)
}

/// The task running a table preview ended without an answer.
pub(crate) fn preview_stopped() -> culprit_core::Error {
    culprit_core::Error::internal(culprit_core::t!("provider.mssql.preview_stopped"))
}

#[cfg(test)]
mod plan_fixture;

//! SQL Server provider: reads Query Store, the plan cache and catalog/DMV statistics into a Culprit snapshot.
//! Every statistics query is read-only and runs with a short lock timeout and low deadlock priority.

// Plaintext fixture construction is available only in debug/test builds. Shipping features never enable this feature.
#[cfg(all(feature = "native-test-support", not(debug_assertions)))]
compile_error!(
    "culprit-mssql-provider native-test-support requires debug assertions and is unavailable in release builds"
);

mod activity;
mod actual;
#[cfg(test)]
mod advice;
#[cfg(test)]
mod backup_history {
    pub(crate) mod tests;
}
#[cfg(any(test, feature = "native-test-support"))]
mod cached_definitions;
#[cfg(any(test, feature = "native-test-support"))]
mod cached_runtime;
#[cfg(any(test, feature = "native-test-support"))]
mod cached_statements;
mod check_constraints;
mod collect;
mod columns;
mod conn;
#[cfg(test)]
mod database_properties;
pub mod deadlocks;
mod execution;
mod failure;
#[cfg(any(test, all(feature = "native-test-support", debug_assertions)))]
mod grants;
#[cfg(any(test, all(feature = "native-test-support", debug_assertions)))]
mod index_operations;
#[cfg(any(test, feature = "native-test-support"))]
mod indexes;
#[cfg(any(test, feature = "native-test-support"))]
mod instance;
mod interactive;
#[cfg(test)]
mod interactive_tests;
#[cfg(test)]
#[path = "../../../../../tests/support/interruptions.rs"]
mod interruptions;
mod jobs;
#[cfg(test)]
#[path = "../../../../../tests/support/leaving.rs"]
mod leaving;
#[cfg(test)]
#[path = "../../../../../tests/support/tds.rs"]
mod scripted_tds;
pub use culprit_mssql_knowledge::query_store::snapshot::QueryPlanPoint;
pub use telemetry::{DeadlockCapture, DeadlockSelection};
mod live;
#[cfg(any(test, feature = "native-test-support"))]
mod local_source;
mod lost_read;
#[cfg(test)]
mod memory_clerks {
    mod native_tests;
}
pub use culprit_mssql_knowledge::source_read::logical::{LogicalFocus, LogicalRead};
pub use telemetry::LogicalCapture;
#[cfg(test)]
mod open_transactions;
#[cfg(any(test, feature = "native-test-support"))]
mod operations;
mod partitions;
#[cfg(test)]
mod performance;
#[cfg(test)]
mod periods;
use culprit_mssql_knowledge::plan_capture as mssql;
#[cfg(any(test, all(feature = "native-test-support", debug_assertions)))]
pub mod native_test_support;
mod pressure;
mod probe;
mod query_store;
mod read;
mod read_metrics;
use culprit_mssql_knowledge::resources::session_read::qualification::SourceReadMetrics;
pub use read_metrics::ReaderWork;
#[cfg(any(test, feature = "native-test-support"))]
mod relational_inputs;
#[cfg(test)]
mod replication;
#[cfg(test)]
mod request_memory;
#[cfg(test)]
mod resource_counters;
mod resources;
#[cfg(any(test, feature = "native-test-support"))]
mod retained_definitions;
pub mod safety;
#[cfg(any(test, feature = "native-test-support"))]
mod schedulers;
#[cfg(test)]
mod settings;
#[cfg(test)]
mod signals;
pub mod sources;
pub(crate) use culprit_mssql_knowledge::sql_time;
mod statement;
mod statement_origin;
#[cfg(any(test, feature = "native-test-support"))]
mod statistics;
mod stop;
mod storage_io;
#[cfg(any(test, feature = "native-test-support"))]
mod tables;
#[cfg(test)]
mod task_space;
pub use telemetry::budgets as capture_budgets;
mod telemetry;
pub use activity::ActivityApproval;
pub use culprit_mssql_knowledge::{
    activity::reads::held::telemetry::{
        HeldRequest,
        pages::{HolderRequest, WriterRequest},
        participants::{BlockingRequest, Census},
        recovery::RecoveryRequest,
        resources::{GrantRequest, TaskSpaceRequest},
    },
    agent_jobs::reads::inventory::AgentJobsRequest,
    backup_history::reads::BackupHistory,
    capture_recipes,
    catalog::reads::settings::capture::SettingsRequest,
    local_point::LocalPoint,
    native_failures::reads::NativeFailuresRequest,
    operations::{
        change_capture::MssqlChangeCaptureFamily,
        reads::{cleanup::CleanupRequest, current::OperationalRequest},
    },
    plan_cache::{memory::CacheEntryMemoryFocus, reads::capture::CacheRequest},
    plan_capture::cache::{CacheFocus, CacheRead},
    replication::reads::capture::ReplicationRequest,
    request_work::{self, execution_profile::NativeExecutionFocus},
    resources::{
        processor_capture::ProcessorRead,
        reads::{counters::WaitCounterRequest, history::pool::settings::capture::PoolSettingsRequest},
    },
    session::{FrozenDeclaration, FrozenRequest, Opening, StreamRequest},
    source_read::logical::capture::LogicalRequest,
};
pub use telemetry::{
    DeclaredCapture, FrozenCapture, HistorySelection, ManagedInstanceCapture, ManagedInstanceSelection,
    ResourceHistoryCapture, ResourceHistorySelection, StreamedCapture,
};
#[cfg(any(test, feature = "native-test-support"))]
mod test_support;
mod triggers;
mod value;
#[cfg(test)]
mod version_store {
    mod native_tests;
}
#[cfg(test)]
mod words;
#[cfg(any(test, feature = "native-test-support"))]
mod workload;

use culprit_model::{
    Environment, Result, ServerInfo, SessionAction,
    interactive::{ExplainMode, ResultSet},
    limits::{OBSERVE_TIMEOUT, PREVIEW_TIMEOUT, QUERY_TIMEOUT},
    snapshot_options::SnapshotOptions,
    statement_end::LeftBehind,
};
use culprit_mssql_knowledge::activity::{live::LiveReading, locks::waited};
use culprit_protocol::{SessionActionOutcome, SessionActionTarget, connection::ConnectionSpec};

use conn::Pool;

/// Identity of this crate's collector and native-plan parser, including a build revision when supplied.
pub fn component_version() -> culprit_model::ComponentVersion {
    culprit_model::ComponentVersion::package(
        env!("CARGO_PKG_NAME"),
        env!("CARGO_PKG_VERSION"),
        option_env!("CULPRIT_BUILD_REVISION").or(option_env!("GITHUB_SHA")),
    )
}

static DRIVER: culprit_read::DriverProfile = culprit_read::DriverProfile::new(&culprit_mssql_portable::PROFILE);

pub struct MssqlProvider {
    endpoint_host: String,
    endpoint_port: u16,
    environment: Environment,
    pool: std::sync::Arc<Pool>,
}

impl MssqlProvider {
    pub fn new(spec: &ConnectionSpec) -> Result<Self> {
        Self::new_in(spec, DRIVER.owner(), None)
    }

    pub fn new_in(
        spec: &ConnectionSpec,
        engine: culprit_model::Engine,
        observer: Option<std::sync::Arc<dyn culprit_read::ReaderObserver<ReaderWork>>>,
    ) -> Result<Self> {
        if engine.id() != culprit_mssql_portable::ID || spec.engine.as_ref().is_some_and(|id| id != &engine.id()) {
            return Err(culprit_model::EngineRefusal::InvalidSource.into());
        }
        let (config, endpoint_port, redirect) = conn::build_config_in(spec, engine)?;
        Ok(Self {
            environment: spec.environment,
            pool: std::sync::Arc::new(Pool::with_owner(config, redirect, spec.transport.clone(), engine, observer)),
            endpoint_host: spec.host.trim().into(),
            endpoint_port,
        })
    }

    pub fn measure_compilation(
        &self,
        budget: &culprit_protocol::CollectionBudget,
        focus: Option<LogicalFocus>,
    ) -> Result<LogicalCapture> {
        telemetry::measure_compilation(self.pool.clone(), budget, focus, self.endpoint_host.clone(), self.endpoint_port)
    }
}

impl MssqlProvider {
    /// Ask the server whether these sessions still do anything. Meant for a provider that has no other work.
    pub async fn lost_read(
        &self,
        sessions: &culprit_protocol::lost_read::RecordedSessions,
    ) -> culprit_protocol::lost_read::ReadCheck {
        lost_read::check(self.pool.clone(), sessions).await
    }
    pub fn journal_sessions(&self, journal: std::sync::Arc<dyn culprit_protocol::lost_read::SessionJournal>) {
        self.pool.journal_sessions(journal);
    }
    /// What the next read of the collector does when the server is too busy.
    pub fn next_read_when_busy(&self, when_busy: culprit_protocol::recipes::WhenBusy) {
        self.pool.next_read_when_busy(when_busy);
    }
    pub fn idle_sessions(&self) -> Vec<culprit_protocol::lost_read::RecordedSession> {
        self.pool.idle_sessions()
    }

    pub async fn discover_resource(
        &self,
        kind: culprit_model::SharedResourceKind,
        budget: &culprit_protocol::CollectionBudget,
    ) -> Result<Option<culprit_mssql_knowledge::resources::DiscoveredResource>> {
        telemetry::discover_resources(self.pool.clone(), kind, budget).await
    }

    pub fn open_managed_instance(
        &self,
        read: &capture_recipes::CaptureRead,
        selection: ManagedInstanceSelection,
    ) -> Result<ManagedInstanceCapture> {
        telemetry::open_managed_instance(self.pool.clone(), read, selection)
    }

    pub fn open_deadlocks(
        &self,
        read: &capture_recipes::CaptureRead,
        selection: DeadlockSelection,
        approval: Option<ActivityApproval>,
        record_size: fn(&culprit_protocol::DeadlockEvent) -> Result<usize>,
    ) -> Result<DeadlockCapture> {
        telemetry::open_deadlocks(
            self.pool.clone(),
            read,
            selection,
            self.endpoint_host.clone(),
            self.endpoint_port,
            approval,
            record_size,
        )
    }

    pub fn open_resource_history(
        &self,
        read: &capture_recipes::CaptureRead,
        selection: ResourceHistorySelection,
        profile: Option<culprit_read::NativeProfileGuard>,
    ) -> Result<ResourceHistoryCapture> {
        telemetry::open_resource_history(
            self.pool.clone(),
            read,
            selection,
            self.endpoint_host.clone(),
            self.endpoint_port,
            profile,
        )
    }

    pub fn open_query_history(
        &self,
        read: &capture_recipes::CaptureRead,
        selection: HistorySelection,
        profile: Option<culprit_read::NativeProfileGuard>,
    ) -> Result<
        impl culprit_read::NativeHistoryCapture<
            Header = culprit_mssql_knowledge::query_store::history::HistoryMetadata,
            Row = culprit_mssql_knowledge::query_store::history::HistoryRow,
            Completion = culprit_mssql_knowledge::query_store::history::HistoryRecheck,
            Work = SourceReadMetrics,
        > + use<>,
    > {
        telemetry::open_query_history(
            self.pool.clone(),
            read,
            selection,
            profile,
            self.endpoint_host.clone(),
            self.endpoint_port,
        )
    }

    /// Open the frozen read that answers a declared recipe.
    pub fn open_frozen<D: FrozenRequest>(
        &self,
        read: &capture_recipes::CaptureRead,
        request: D,
        subject: &culprit_protocol::CollectionSubject,
        budget: &culprit_protocol::CollectionBudget,
        approval: Option<ActivityApproval>,
    ) -> Result<FrozenCapture<D>> {
        let requested = Opening {
            subject: subject.clone(),
            budget: budget.clone(),
            host: self.endpoint_host.clone(),
            port: self.endpoint_port,
            approval: approval.as_ref().map(ActivityApproval::binding),
            kept_failures: self.pool.kept_failures.clone(),
        };
        let guard = approval.map(|approval| approval.guard().clone());
        telemetry::frozen::open(self.pool.clone(), read, request, requested, guard)
    }

    /// Open the stream that answers a declared recipe.
    pub fn open_streamed<D: StreamRequest<Header: 'static, Row: 'static>>(
        &self,
        read: &capture_recipes::CaptureRead,
        request: D,
        budget: &culprit_protocol::CollectionBudget,
        guard: Option<culprit_read::NativeProfileGuard>,
    ) -> Result<StreamedCapture<D>> {
        let requested = Opening {
            subject: culprit_protocol::CollectionSubject::Database,
            budget: budget.clone(),
            host: self.endpoint_host.clone(),
            port: self.endpoint_port,
            approval: None,
            kept_failures: self.pool.kept_failures.clone(),
        };
        telemetry::open_streamed(self.pool.clone(), read, request, requested, guard)
    }

    /// Open the held read that answers a declared recipe.
    pub fn open_declared<D: HeldRequest + 'static>(
        &self,
        read: &capture_recipes::CaptureRead,
        request: D,
        budget: &culprit_protocol::CollectionBudget,
        profile: Option<culprit_read::NativeProfileGuard>,
    ) -> Result<DeclaredCapture<D>> {
        telemetry::open_declared(
            self.pool.clone(),
            read,
            request,
            budget,
            self.endpoint_host.clone(),
            self.endpoint_port,
            profile,
        )
    }

    pub async fn telemetry_definitions(
        &self,
        request: &culprit_protocol::query_definitions::hydration::BodyRequest,
        profile: Option<culprit_read::NativeProfileGuard>,
    ) -> Result<culprit_protocol::query_definitions::hydration::BodyBatch> {
        telemetry::read_bodies(self.pool.clone(), &self.endpoint_host, self.endpoint_port, request, profile)
            .await
            .map_err(query_store_right)
    }

    pub async fn telemetry_intervals(
        &self,
        request: &culprit_protocol::collector_fleet::IntervalDiscoveryRequest,
        profile: Option<culprit_read::NativeProfileGuard>,
    ) -> Result<culprit_protocol::collector_fleet::IntervalDiscoveryPage> {
        telemetry::discover(self.pool.clone(), &self.endpoint_host, self.endpoint_port, request, profile)
            .await
            .map_err(query_store_right)
    }
}

/// Neither of the two is a recipe, so nobody else names what they lack.
fn query_store_right(error: culprit_model::Error) -> culprit_model::Error {
    culprit_read::name_missing_right(error, culprit_mssql_knowledge::rights::QUERY_STORE.named)
}

impl MssqlProvider {
    pub fn source_shutdown(&self) -> culprit_protocol::SourceShutdown {
        self.pool.source_shutdown()
    }

    pub fn engine(&self) -> culprit_model::Engine {
        self.pool.engine()
    }

    pub async fn probe(&self) -> Result<ServerInfo> {
        let probe = self.pool.observe(|c| Box::pin(probe::run(c))).await?;
        let (have, missing) = probe::expected_capabilities(&probe);
        Ok(probe::server_info(&probe, have, missing, self.pool.engine()))
    }

    pub async fn read_snapshot(
        &self,
        connection: &str,
        options: &SnapshotOptions,
    ) -> Result<culprit_mssql_knowledge::scan::MssqlAcquisition> {
        Box::pin(collect::acquire(self, connection, options, false)).await
    }

    pub async fn read_populations(
        &self,
        connection: &str,
        options: &SnapshotOptions,
    ) -> Result<culprit_mssql_knowledge::scan::MssqlAcquisition> {
        Box::pin(collect::acquire(self, connection, options, true)).await
    }

    pub async fn explain(&self, sql: &str, mode: ExplainMode) -> Result<mssql::MssqlPlan> {
        let sql = sql.to_owned();
        let within = if mode == ExplainMode::Analyze { QUERY_TIMEOUT } else { OBSERVE_TIMEOUT };
        interactive::until_settled(&self.pool, within, LeftBehind::OnlyRead, move |client, progress| {
            Box::pin(async move {
                match mode {
                    ExplainMode::Estimated => statement::estimated_plan(client, &sql, progress).await,
                    ExplainMode::Analyze => statement::actual_plan(client, &sql, progress).await,
                }
            })
        })
        .await
    }

    pub async fn live(&self) -> Result<LiveReading> {
        Ok(self.live_with_database().await?.0)
    }

    pub async fn live_with_database(&self) -> Result<(LiveReading, Option<culprit_model::DatabaseIdentity>)> {
        let (live, database) = live::collect_with_database(
            self.pool.clone(),
            self.endpoint_host.clone(),
            self.endpoint_port,
            !self.environment.is_production(),
        )
        .await?;
        Ok((live, Some(database)))
    }

    pub async fn lock_waits(&self) -> Result<culprit_protocol::activity::ListedLocks<std::convert::Infallible>> {
        let mut reader = read::ReadSession::new(self.pool.clone(), execution::live_locks_budget());
        let result = waited::lock_waits(&mut reader).await;
        reader.finish(result).await
    }

    pub async fn deadlocks(&self, since_hours: f64) -> Result<culprit_model::plan::deadlock::DeadlockReport> {
        let mut reader = read::ReadSession::application(self.pool.clone());
        let result = deadlocks::recent(&mut reader, since_hours).await;
        reader.finish(result).await
    }

    pub async fn recorded_changes(&self, since: &str) -> Result<Vec<culprit_model::catalog::CatalogChangeEvent>> {
        let since = since.to_string();
        self.pool
            .observe(move |c| {
                let since = since.clone();
                Box::pin(async move { culprit_mssql_knowledge::catalog::reads::changes::changes(c, &since).await })
            })
            .await
    }

    pub async fn wait_sample(&self, seconds: u32) -> Result<culprit_model::waits::WaitSample> {
        let probe = self.pool.observe(|c| Box::pin(probe::run(c))).await?;
        let (scope, budget) = culprit_mssql_knowledge::resources::scan_pressure::sample::admit(&probe, seconds)?;
        let mut reader = read::ReadSession::new(self.pool.clone(), budget);
        let result = pressure::sample(&mut reader, scope, seconds).await;
        reader.finish(result).await
    }

    pub async fn interrupt_session(
        &self,
        target: &SessionActionTarget,
        action: SessionAction,
    ) -> Result<SessionActionOutcome> {
        if self.environment.is_production() {
            return Err(SessionActionTarget::production());
        }
        live::interrupt(&self.pool, &self.endpoint_host, self.endpoint_port, target, action).await
    }

    pub async fn period_stats(
        &self,
        baseline: &culprit_model::period::Period,
        recent: &culprit_model::period::Period,
        population: Option<&culprit_model::NativeIdentity>,
    ) -> Result<Option<culprit_model::period::PeriodData>> {
        culprit_mssql_knowledge::query_store::reads::periods::compare(
            crate::query_store::reader::open(self.pool.clone()),
            baseline,
            recent,
            population,
        )
        .await
    }

    pub async fn stored_plan(&self, query_id: &str, plan_id: &str) -> Result<Option<mssql::MssqlPlan>> {
        let request = culprit_mssql_knowledge::query_store::reads::definitions::StoredPlan::new(query_id, plan_id)?;
        request.read(crate::query_store::reader::open(self.pool.clone())).await
    }

    pub async fn last_actual_plan(
        &self,
        request: &culprit_protocol::RetainedActualPlanRequest,
    ) -> Result<mssql::RetainedActualPlan> {
        actual::last_actual_plan(&self.pool, &self.endpoint_host, self.endpoint_port, request).await
    }

    pub async fn query_progress(
        &self,
        session: &str,
        _with_plan: bool,
    ) -> Result<culprit_mssql_knowledge::request_work::progress::MssqlProgress> {
        actual::query_progress(&self.pool, session).await
    }

    pub async fn run(&self, sql: &str, limit: usize) -> Result<ResultSet> {
        self.read_only(sql, limit, QUERY_TIMEOUT).await
    }

    pub async fn preview(&self, sql: &str, limit: usize) -> Result<ResultSet> {
        self.read_only(sql, limit, PREVIEW_TIMEOUT).await
    }

    async fn read_only(&self, sql: &str, limit: usize, within: std::time::Duration) -> Result<ResultSet> {
        let sql = culprit_model::sql::read_only_statement_for_grammar(sql, self.pool.engine())?.to_owned();
        interactive::until_settled(&self.pool, within, LeftBehind::OnlyRead, move |client, progress| {
            Box::pin(async move { statement::run_read_only(client, &sql, limit, progress).await })
        })
        .await
    }

    pub async fn statement_types(&self, sql: &str) -> Result<Option<Vec<String>>> {
        let sql = sql.to_owned();
        interactive::until_settled(&self.pool, OBSERVE_TIMEOUT, LeftBehind::OnlyRead, move |client, progress| {
            Box::pin(async move { statement::statement_types(client, &sql, progress).await })
        })
        .await
    }

    /// SQL Server has no read-only transactions, so reads and writes share one path (autocommit); the Workspace only
    /// sends statements here that the classifier proved read, or that the person confirmed.
    pub async fn execute(&self, sql: &str, limit: usize) -> Result<ResultSet> {
        let returns_rows = statement::returns_rows(sql, self.pool.engine());
        let sql = sql.to_owned();
        interactive::until_settled(&self.pool, QUERY_TIMEOUT, LeftBehind::Unknown, move |client, progress| {
            Box::pin(async move {
                if !returns_rows {
                    // "2 rows changed, committed." — the same words MySQL and PostgreSQL use.
                    return statement::run_changes(client, &sql).await;
                }
                let mut result = statement::run(client, &sql, limit, progress).await?;
                result.messages.push(statement::committed());
                Ok(result)
            })
        })
        .await
    }
}

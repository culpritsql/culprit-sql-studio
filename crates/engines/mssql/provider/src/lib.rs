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
pub use builtin_safety::{policy as builtin_safety_policy, verify as verify_builtin_safety};
mod cache_entry_memory;
mod cache_summary;
mod cached_definitions;
mod cached_payload;
mod cached_runtime;
mod cached_statements;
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
mod foreign_keys;
mod full_text_populations;
mod grants;
mod index_operations;
mod indexes;
mod instance;
mod jobs;
pub use culprit_mssql_knowledge::query_store::snapshot::QueryPlanPoint;
pub use jobs::AgentJobsCapture;
pub use telemetry::{
    CacheEntryCapture, CleanupCapture, CounterCapture, CurrentWorkCapture, ExecutionProfileCapture, LocalPointCapture,
    MissingIndexCapture, PageHolderCapture, PagePopulationCapture, PageWriterCapture, PoolSettingsCapture,
    ProcessorCapture, QueryPlanCapture, RecoveryCapture, SettingsCapture,
};
pub use telemetry::{
    DeadlockCapture, DeadlockSelection, collections_for as shared_resource_collections, deadlock_selection,
};
mod live;
mod local_source;
mod memory_clerks;
mod memory_failures;
mod missing_indexes;
mod native_counter_fields;
mod native_failures;
mod table_memory;
pub use culprit_mssql_knowledge::source_read::logical::{LogicalFocus, LogicalRead};
pub use native_failures::ExtendedEventsCapture;
pub use read::qualification::AdmitQualificationPhase;
pub use telemetry::{ChangeCapture, LogicalCapture, ReplicationCapture};
mod numa_nodes;
mod oom_events;
mod open_transactions;
mod operations;
mod page_waits;
mod partitions;
mod performance;
mod periods;
use culprit_mssql_knowledge::plan_capture as mssql;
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
pub use read_metrics::{ReaderWork, SourceReadMetrics};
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
pub use telemetry::budgets as capture_budgets;
mod telemetry;
pub use activity::ActivityApproval;
pub use culprit_mssql_knowledge::{
    catalog::capture::CatalogRead,
    plan_capture::cache::{CacheFocus, CacheRead},
};
pub use telemetry::{
    ActivityCensusCapture, BackupHistoryCapture, BlockingCapture, CacheCapture, CatalogCapture, CompilerCapture,
    GrantCapture, HistorySelection, ManagedInstanceCapture, ManagedInstanceSelection, MssqlCollectionPlan,
    MssqlFrozenKind, RegisteredCollection, ResourceHistoryCapture, ResourceHistorySelection, TaskSpaceCapture,
    WorkerCapture, plan_collection, require_retained_cache_budget,
};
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

use culprit_model::{
    Environment, Result, ServerInfo, SessionAction,
    interactive::{ExplainMode, ResultSet},
    snapshot_options::SnapshotOptions,
};
use culprit_mssql_knowledge::activity::live::LiveReading;
use culprit_protocol::{SessionActionOutcome, SessionActionTarget, connection::ConnectionSpec};

pub use ado::parse_ado;
use conn::{MsClient, Pool, SessionKind};

/// Identity of this crate's collector and native-plan parser, including a build revision when supplied.
pub fn component_version() -> culprit_model::ComponentVersion {
    culprit_model::ComponentVersion::package(
        env!("CARGO_PKG_NAME"),
        env!("CARGO_PKG_VERSION"),
        option_env!("CULPRIT_BUILD_REVISION").or(option_env!("GITHUB_SHA")),
    )
}

fn native_roster() -> culprit_model::Roster {
    culprit_model::Roster::new([&culprit_mssql_portable::PROFILE], &[&culprit_mssql_portable::ID])
        .expect("one native profile has one engine id")
}

fn native_owner() -> culprit_model::ResolvedEngine {
    static OWNER: std::sync::OnceLock<culprit_model::ResolvedEngine> = std::sync::OnceLock::new();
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
        Self::new_in(spec, native_owner(), None)
    }

    pub fn new_in(
        spec: &ConnectionSpec,
        engine: culprit_model::ResolvedEngine,
        observer: Option<std::sync::Arc<dyn culprit_read::ReaderObserver<ReaderWork>>>,
    ) -> Result<Self> {
        if engine.id() != culprit_mssql_portable::ID || spec.engine.as_ref().is_some_and(|id| id != &engine.id()) {
            return Err(culprit_model::EngineRefusal::InvalidSource.into());
        }
        let (config, endpoint_port) = conn::build_config_in(spec, engine)?;
        Ok(Self {
            environment: spec.environment,
            pool: std::sync::Arc::new(Pool::with_owner(config, spec.transport.clone(), engine, observer)),
            endpoint_host: spec.host.trim().into(),
            endpoint_port,
        })
    }

    pub fn open_logical(
        &self,
        read: LogicalRead,
        budget: &culprit_protocol::CollectionBudget,
        focus: Option<LogicalFocus>,
        guard: Option<culprit_read::NativeProfileGuard>,
    ) -> Result<LogicalCapture> {
        telemetry::open_logical(
            self.pool.clone(),
            read,
            budget,
            focus,
            guard,
            self.endpoint_host.clone(),
            self.endpoint_port,
        )
    }
    pub fn measure_compilation(
        &self,
        budget: &culprit_protocol::CollectionBudget,
        focus: Option<LogicalFocus>,
        admit: AdmitQualificationPhase,
    ) -> Result<LogicalCapture> {
        telemetry::measure_compilation(
            self.pool.clone(),
            budget,
            focus,
            self.endpoint_host.clone(),
            self.endpoint_port,
            admit,
        )
    }

    async fn user_session(&self) -> Result<MsClient> {
        if let Some(observer) = &self.pool.observation {
            observer.untracked_enrichment();
        }
        self.pool.connect(SessionKind::User).await
    }
}

/// Static declarations from the same source registrations that construct native telemetry readers.
/// This does not construct a provider, resolve credentials or establish runtime availability or work cost.
pub fn telemetry_recipes() -> Vec<culprit_core::telemetry::RecipeDescriptor> {
    telemetry::recipes()
}

impl MssqlProvider {
    pub async fn discover_resource(
        &self,
        kind: culprit_model::SharedResourceKind,
        budget: &culprit_protocol::CollectionBudget,
    ) -> Result<Option<culprit_mssql_knowledge::resources::DiscoveredResource>> {
        telemetry::discover_resources(self.pool.clone(), kind, budget).await
    }

    #[cfg(any(test, feature = "native-test-support"))]
    pub async fn telemetry_resources(
        &self,
        request: &culprit_core::telemetry::ResourceDiscoveryRequest,
    ) -> Result<Vec<culprit_core::telemetry::CollectionResource>> {
        let resource = self.discover_resource(request.kind, &request.budget).await?;
        culprit_core::facts::mssql::bind_resource_discovery(request, resource, telemetry::collections_for)
    }
    /// Open an admitted reader that still binds its native pages at the acquisition site.
    pub fn open_registered_collection(
        &self,
        read: RegisteredCollection,
    ) -> Result<Box<dyn culprit_core::telemetry::TelemetrySource>> {
        read.open(self.pool.clone(), self.endpoint_host.clone(), self.endpoint_port)
    }

    pub fn open_managed_instance(&self, selection: ManagedInstanceSelection) -> Result<ManagedInstanceCapture> {
        telemetry::open_managed_instance(self.pool.clone(), selection)
    }

    pub fn open_deadlocks(
        &self,
        selection: DeadlockSelection,
        approval: Option<ActivityApproval>,
        record_size: fn(&culprit_protocol::DeadlockEvent) -> Result<usize>,
    ) -> Result<DeadlockCapture> {
        telemetry::open_deadlocks(
            self.pool.clone(),
            selection,
            self.endpoint_host.clone(),
            self.endpoint_port,
            approval,
            record_size,
        )
    }

    pub fn open_resource_history(&self, selection: ResourceHistorySelection) -> Result<ResourceHistoryCapture> {
        telemetry::open_resource_history(self.pool.clone(), selection, self.endpoint_host.clone(), self.endpoint_port)
    }

    pub fn open_query_history(
        &self,
        selection: HistorySelection,
    ) -> Result<
        impl culprit_read::NativeHistoryCapture<
            Header = culprit_mssql_knowledge::query_store::history::HistoryMetadata,
            Row = culprit_mssql_knowledge::query_store::history::HistoryRow,
            Completion = culprit_mssql_knowledge::query_store::history::HistoryRecheck,
            Work = SourceReadMetrics,
        > + use<>,
    > {
        telemetry::open_query_history(self.pool.clone(), selection, self.endpoint_host.clone(), self.endpoint_port)
    }

    pub fn open_activity_census(
        &self,
        subject: &culprit_protocol::CollectionSubject,
        budget: &culprit_protocol::CollectionBudget,
        profile: Option<ActivityApproval>,
    ) -> Result<ActivityCensusCapture> {
        telemetry::activity::open(
            self.pool.clone(),
            subject,
            budget,
            self.endpoint_host.clone(),
            self.endpoint_port,
            profile,
        )
    }

    pub fn open_blocking(
        &self,
        lookup: culprit_mssql_knowledge::activity::blocking::BlockingLookup,
        budget: &culprit_protocol::CollectionBudget,
        profile: Option<ActivityApproval>,
    ) -> Result<BlockingCapture> {
        telemetry::open_blocking(
            self.pool.clone(),
            lookup,
            budget,
            self.endpoint_host.clone(),
            self.endpoint_port,
            profile,
        )
    }

    pub fn open_page_writers(
        &self,
        lookup: culprit_mssql_knowledge::request_work::page_waits::writers::WriterLookup,
        budget: &culprit_protocol::CollectionBudget,
        size: culprit_mssql_knowledge::request_work::page_waits::writers::WriterWireSize,
        profile: Option<culprit_read::NativeProfileGuard>,
    ) -> Result<PageWriterCapture> {
        telemetry::open_page_writers(
            self.pool.clone(),
            lookup,
            budget,
            size,
            self.endpoint_host.clone(),
            self.endpoint_port,
            profile,
        )
    }

    pub fn open_page_holders(
        &self,
        lookup: culprit_mssql_knowledge::request_work::page_waits::holders::HolderLookup,
        budget: &culprit_protocol::CollectionBudget,
        size: culprit_mssql_knowledge::request_work::page_waits::holders::HolderWireSize,
        profile: Option<culprit_read::NativeProfileGuard>,
    ) -> Result<PageHolderCapture> {
        telemetry::open_page_holders(
            self.pool.clone(),
            lookup,
            budget,
            size,
            self.endpoint_host.clone(),
            self.endpoint_port,
            profile,
        )
    }

    pub fn open_page_population(
        &self,
        population: culprit_mssql_knowledge::request_work::page_waits::capture::PagePopulation,
        budget: &culprit_protocol::CollectionBudget,
        profile: Option<culprit_read::NativeProfileGuard>,
    ) -> Result<PagePopulationCapture> {
        telemetry::open_page_population(
            self.pool.clone(),
            population,
            budget,
            self.endpoint_host.clone(),
            self.endpoint_port,
            profile,
        )
    }

    pub fn open_cleanup(
        &self,
        budget: &culprit_protocol::CollectionBudget,
        profile: Option<ActivityApproval>,
    ) -> Result<CleanupCapture> {
        telemetry::open_cleanup(self.pool.clone(), budget, self.endpoint_host.clone(), self.endpoint_port, profile)
    }

    pub fn open_agent_jobs(
        &self,
        subject: &culprit_protocol::CollectionSubject,
        budget: &culprit_protocol::CollectionBudget,
    ) -> Result<AgentJobsCapture> {
        jobs::open(self.pool.clone(), subject, budget, self.endpoint_host.clone(), self.endpoint_port)
    }

    pub fn open_task_space(
        &self,
        scope: Option<culprit_protocol::LocalResourceReadScope>,
        budget: &culprit_protocol::CollectionBudget,
        profile: Option<culprit_read::NativeProfileGuard>,
    ) -> Result<TaskSpaceCapture> {
        telemetry::open_task_space(
            self.pool.clone(),
            scope,
            budget,
            self.endpoint_host.clone(),
            self.endpoint_port,
            profile,
        )
    }

    pub fn open_recovery(
        &self,
        origin: culprit_protocol::request_work::NativeRequestOrigin,
        scope: culprit_protocol::LocalResourceReadScope,
        budget: &culprit_protocol::CollectionBudget,
        profile: Option<culprit_read::NativeProfileGuard>,
    ) -> Result<RecoveryCapture> {
        telemetry::open_recovery(
            self.pool.clone(),
            (origin, scope),
            budget,
            self.endpoint_host.clone(),
            self.endpoint_port,
            profile,
        )
    }

    pub fn open_execution_profile(
        &self,
        focus: culprit_mssql_knowledge::request_work::execution_profile::NativeExecutionFocus,
        budget: &culprit_protocol::CollectionBudget,
        profile: Option<culprit_read::NativeProfileGuard>,
    ) -> Result<ExecutionProfileCapture> {
        telemetry::open_execution_profile(
            self.pool.clone(),
            focus,
            budget,
            self.endpoint_host.clone(),
            self.endpoint_port,
            profile,
        )
    }

    pub fn open_current_work(
        &self,
        origin: culprit_protocol::request_work::NativeRequestOrigin,
        budget: &culprit_protocol::CollectionBudget,
        profile: Option<culprit_read::NativeProfileGuard>,
    ) -> Result<CurrentWorkCapture> {
        telemetry::open_current_work(
            self.pool.clone(),
            origin,
            budget,
            self.endpoint_host.clone(),
            self.endpoint_port,
            profile,
        )
    }

    pub fn open_worker(
        &self,
        expected: culprit_mssql_knowledge::request_work::workers::WorkerReadScope,
        budget: &culprit_protocol::CollectionBudget,
        profile: Option<culprit_read::NativeProfileGuard>,
    ) -> Result<WorkerCapture> {
        telemetry::open_worker(
            self.pool.clone(),
            expected,
            budget,
            self.endpoint_host.clone(),
            self.endpoint_port,
            profile,
        )
    }

    pub fn open_compiler(
        &self,
        lookup: culprit_mssql_knowledge::request_work::compiler::CompilerLookup,
        budget: &culprit_protocol::CollectionBudget,
        profile: Option<culprit_read::NativeProfileGuard>,
    ) -> Result<CompilerCapture> {
        telemetry::open_compiler(
            self.pool.clone(),
            lookup,
            budget,
            self.endpoint_host.clone(),
            self.endpoint_port,
            profile,
        )
    }

    pub fn open_request_memory(
        &self,
        lookup: Option<culprit_mssql_knowledge::request_work::memory::capture::GrantLookup>,
        budget: &culprit_protocol::CollectionBudget,
        profile: Option<culprit_read::NativeProfileGuard>,
    ) -> Result<GrantCapture> {
        telemetry::open_request_memory(
            self.pool.clone(),
            lookup,
            budget,
            self.endpoint_host.clone(),
            self.endpoint_port,
            profile,
        )
    }

    pub fn open_cache(
        &self,
        read: CacheRead,
        budget: &culprit_protocol::CollectionBudget,
        focus: Option<CacheFocus>,
        profile: Option<culprit_read::NativeProfileGuard>,
    ) -> Result<CacheCapture> {
        telemetry::open_cache(
            self.pool.clone(),
            read,
            budget,
            focus,
            profile,
            self.endpoint_host.clone(),
            self.endpoint_port,
        )
    }
    pub fn open_catalog(
        &self,
        read: CatalogRead,
        budget: &culprit_protocol::CollectionBudget,
    ) -> Result<CatalogCapture> {
        telemetry::open_catalog(self.pool.clone(), read, budget, self.endpoint_host.clone(), self.endpoint_port)
    }
    pub fn open_cache_entry(
        &self,
        focus: culprit_mssql_knowledge::plan_cache::memory::CacheEntryMemoryFocus,
        budget: &culprit_protocol::CollectionBudget,
        guard: Option<culprit_read::NativeProfileGuard>,
    ) -> Result<CacheEntryCapture> {
        telemetry::open_cache_entry(
            self.pool.clone(),
            focus,
            budget,
            self.endpoint_host.clone(),
            self.endpoint_port,
            guard,
        )
    }
    pub fn open_counter_capture(
        &self,
        point: culprit_mssql_knowledge::resources::counter_capture::CounterRead,
        subject: &culprit_protocol::CollectionSubject,
        budget: &culprit_protocol::CollectionBudget,
        profile: Option<ActivityApproval>,
    ) -> Result<CounterCapture> {
        telemetry::open_counter_capture(
            self.pool.clone(),
            point,
            subject,
            budget,
            self.endpoint_host.clone(),
            self.endpoint_port,
            profile,
        )
    }
    pub fn open_processor_capture(
        &self,
        point: culprit_mssql_knowledge::resources::processor_capture::ProcessorRead,
        subject: &culprit_protocol::CollectionSubject,
        budget: &culprit_protocol::CollectionBudget,
    ) -> Result<ProcessorCapture> {
        telemetry::open_processor_capture(self.pool.clone(), point, subject, budget)
    }
    pub fn open_local_point(
        &self,
        point: culprit_mssql_knowledge::local_point::LocalPoint,
        budget: &culprit_protocol::CollectionBudget,
    ) -> Result<LocalPointCapture> {
        telemetry::open_local_point(self.pool.clone(), point, budget, self.endpoint_host.clone(), self.endpoint_port)
    }
    pub fn open_settings(
        &self,
        budget: &culprit_protocol::CollectionBudget,
        profile: Option<ActivityApproval>,
    ) -> Result<SettingsCapture> {
        telemetry::open_settings(self.pool.clone(), budget, self.endpoint_host.clone(), self.endpoint_port, profile)
    }

    pub fn open_columnstore(
        &self,
        target: culprit_mssql_knowledge::columnstore_rowgroups::MssqlColumnstoreTarget,
        budget: &culprit_protocol::CollectionBudget,
    ) -> Result<telemetry::ColumnstoreCapture> {
        telemetry::open_columnstore(self.pool.clone(), target, budget, self.endpoint_host.clone(), self.endpoint_port)
    }
    pub fn open_full_text(
        &self,
        target: culprit_mssql_knowledge::operations::full_text_populations::MssqlFullTextPopulationTarget,
        budget: &culprit_protocol::CollectionBudget,
    ) -> Result<telemetry::FullTextPopulationCapture> {
        telemetry::open_full_text(self.pool.clone(), target, budget, self.endpoint_host.clone(), self.endpoint_port)
    }
    pub fn open_table_memory(
        &self,
        target: culprit_mssql_portable::plan::MssqlObjectIdentity,
        budget: &culprit_protocol::CollectionBudget,
    ) -> Result<telemetry::TableMemoryCapture> {
        telemetry::open_table_memory(self.pool.clone(), target, budget, self.endpoint_host.clone(), self.endpoint_port)
    }
    pub fn open_pool_settings(
        &self,
        subject: &culprit_protocol::CollectionSubject,
        budget: &culprit_protocol::CollectionBudget,
    ) -> Result<PoolSettingsCapture> {
        telemetry::open_pool_settings(
            self.pool.clone(),
            subject,
            budget,
            self.endpoint_host.clone(),
            self.endpoint_port,
        )
    }
    pub fn open_missing_indexes(&self, budget: &culprit_protocol::CollectionBudget) -> Result<MissingIndexCapture> {
        telemetry::open_missing_indexes(self.pool.clone(), budget, self.endpoint_host.clone(), self.endpoint_port)
    }
    pub fn open_query_plan(
        &self,
        point: QueryPlanPoint,
        budget: &culprit_protocol::CollectionBudget,
    ) -> Result<QueryPlanCapture> {
        telemetry::open_query_plan(self.pool.clone(), point, budget, self.endpoint_host.clone(), self.endpoint_port)
    }
    pub fn open_change_capture(
        &self,
        family: culprit_mssql_knowledge::operations::change_capture::MssqlChangeCaptureFamily,
        budget: &culprit_protocol::CollectionBudget,
    ) -> Result<ChangeCapture> {
        telemetry::open_change_capture(
            self.pool.clone(),
            family,
            budget,
            self.endpoint_host.clone(),
            self.endpoint_port,
        )
    }

    pub fn open_replication(&self, budget: &culprit_protocol::CollectionBudget) -> Result<ReplicationCapture> {
        telemetry::open_replication(self.pool.clone(), budget, self.endpoint_host.clone(), self.endpoint_port)
    }

    pub fn open_extended_events(
        &self,
        subject: &culprit_protocol::CollectionSubject,
        budget: &culprit_protocol::CollectionBudget,
    ) -> Result<ExtendedEventsCapture> {
        native_failures::open(self.pool.clone(), subject, budget, self.endpoint_host.clone(), self.endpoint_port)
    }

    pub fn open_backup_history(&self, budget: &culprit_protocol::CollectionBudget) -> Result<BackupHistoryCapture> {
        telemetry::open_backup_history(self.pool.clone(), budget, self.endpoint_host.clone(), self.endpoint_port)
    }

    #[cfg(any(test, feature = "native-test-support"))]
    pub fn telemetry_source(
        &self,
        request: &culprit_core::telemetry::CollectionRequest,
    ) -> Result<Box<dyn culprit_core::telemetry::TelemetrySource>> {
        telemetry::source(self.pool.clone(), request, self.endpoint_host.clone(), self.endpoint_port)
    }
    pub fn telemetry_source_for_profile(
        &self,
        request: &culprit_core::telemetry::CollectionRequest,
        profile: &culprit_core::telemetry::SourceProfileAdmission,
    ) -> Result<Box<dyn culprit_core::telemetry::TelemetrySource>> {
        telemetry::profile_source(self.pool.clone(), request, self.endpoint_host.clone(), self.endpoint_port, profile)
    }
    pub async fn telemetry_intervals(
        &self,
        request: &culprit_protocol::collector_fleet::IntervalDiscoveryRequest,
    ) -> Result<culprit_protocol::collector_fleet::IntervalDiscoveryPage> {
        telemetry::discover(self.pool.clone(), &self.endpoint_host, self.endpoint_port, request).await
    }
}

impl MssqlProvider {
    pub fn source_shutdown(&self) -> culprit_protocol::SourceShutdown {
        self.pool.source_shutdown()
    }

    pub fn engine(&self) -> culprit_model::ResolvedEngine {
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

    #[cfg(any(test, feature = "native-test-support"))]
    pub async fn acquire(
        &self,
        connection: &str,
        options: &SnapshotOptions,
    ) -> Result<culprit_core::SnapshotAcquisition> {
        let input = self.read_snapshot(connection, options).await?;
        culprit_core::SnapshotAcquisition::from_mssql_readings(input, options)
    }

    pub async fn explain(&self, sql: &str, mode: ExplainMode) -> Result<mssql::MssqlPlan> {
        let mut client = self.user_session().await?;
        match mode {
            ExplainMode::Estimated => statement::estimated_plan(&mut client, sql).await,
            ExplainMode::Analyze => statement::actual_plan(&mut client, sql).await,
        }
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

    pub async fn lock_waits(&self) -> Result<Vec<culprit_protocol::activity::LockWait<std::convert::Infallible>>> {
        self.pool.observe(|c| Box::pin(deadlocks::lock_waits(c))).await
    }

    pub async fn deadlocks(&self, since_hours: f64) -> Result<culprit_model::plan::deadlock::DeadlockReport> {
        let budget = culprit_protocol::CollectionBudget { page_bytes: 8 * 1024 * 1024, ..Default::default() };
        let mut reader = read::ReadSession::new(self.pool.clone(), budget);
        let result = deadlocks::recent(&mut reader, since_hours).await;
        if reader.close().await == culprit_protocol::SourceShutdown::Unconfirmed {
            return Err(culprit_protocol::CollectionStop::CancellationUnconfirmed.error());
        }
        result
    }

    pub async fn recorded_changes(
        &self,
        since: &str,
    ) -> Result<Vec<culprit_mssql_knowledge::catalog::changes::CatalogChange>> {
        let since = since.to_string();
        self.pool
            .observe(move |c| {
                let since = since.clone();
                Box::pin(async move { recorded::changes(c, &since).await })
            })
            .await
    }

    pub async fn wait_sample(&self, seconds: u32) -> Result<culprit_model::waits::WaitSample> {
        let probe = self.pool.observe(|c| Box::pin(probe::run(c))).await?;
        if !probe.can_read_dmvs() {
            return Err(waits_unreadable(probe.grant_hint()));
        }
        let azure = probe.is_azure_sql_database();
        let budget = culprit_protocol::CollectionBudget {
            total_timeout_ms: seconds.saturating_mul(1000).saturating_add(60_000).min(900_000),
            ..Default::default()
        };
        let mut reader = read::ReadSession::new(self.pool.clone(), budget);
        let result = pressure::sample(&mut reader, azure, seconds).await;
        if reader.close().await == culprit_protocol::SourceShutdown::Unconfirmed {
            return Err(culprit_protocol::CollectionStop::CancellationUnconfirmed.error());
        }
        result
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
        let mut reader = query_store::Reader::open(self.pool.clone());
        reader.select_population(population)?;
        let result = periods::collect(&mut reader, baseline, recent).await;
        if reader.close().await == culprit_protocol::SourceShutdown::Unconfirmed {
            return Err(culprit_protocol::CollectionStop::CancellationUnconfirmed.error());
        }
        result
    }

    pub async fn stored_plan(&self, query_id: &str, plan_id: &str) -> Result<Option<mssql::MssqlPlan>> {
        let numeric = |s: &str| !s.is_empty() && s.chars().all(|c| c.is_ascii_digit());
        if !numeric(query_id) || !numeric(plan_id) {
            return Err(actual::ids_are_numbers());
        }
        let mut reader = query_store::Reader::open(self.pool.clone());
        let result =
            reader.definitions(&[plan_id.to_owned()], query_store::definitions::Kind::Plan, 2 * 1024 * 1024).await;
        if reader.close().await == culprit_protocol::SourceShutdown::Unconfirmed {
            return Err(culprit_protocol::CollectionStop::CancellationUnconfirmed.error());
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
        let statement = culprit_model::sql::read_only_statement_for_grammar(sql, self.pool.engine())?;
        let mut client = self.user_session().await?;
        statement::run_read_only(&mut client, statement, limit).await
    }

    pub async fn preview(&self, sql: &str, limit: usize) -> Result<ResultSet> {
        let statement = culprit_model::sql::read_only_statement_for_grammar(sql, self.pool.engine())?;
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
                result = tokio::time::timeout(culprit_model::limits::PREVIEW_TIMEOUT, statement::run_read_only(&mut client, &sql, limit)) => Some(result),
            };
            match result {
                Some(Ok(result)) => result,
                _ => {
                    if !matches!(
                        tokio::time::timeout(std::time::Duration::from_secs(1), client.cancel_query()).await,
                        Ok(Ok(()))
                    ) {
                        pool.mark_uncertain();
                        return Err(culprit_protocol::CollectionStop::CancellationUnconfirmed.error());
                    }
                    Err(culprit_model::limits::timeout_error())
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

    pub async fn statement_types(&self, sql: &str) -> Result<Option<Vec<String>>> {
        let mut client = self.user_session().await?;
        statement::statement_types(&mut client, sql).await
    }

    /// SQL Server has no read-only transactions, so reads and writes share one path (autocommit); the Workspace only
    /// sends statements here that the classifier proved read, or that the person confirmed.
    pub async fn execute(&self, sql: &str, limit: usize) -> Result<ResultSet> {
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
pub(crate) fn waits_unreadable(grant: String) -> culprit_model::Error {
    culprit_model::Error::new(
        culprit_model::ErrorCode::PermissionDenied,
        culprit_model::t!("provider.mssql.waits.unreadable"),
    )
    .with_hint(grant)
}

/// The task running a table preview ended without an answer.
pub(crate) fn preview_stopped() -> culprit_model::Error {
    culprit_model::Error::internal(culprit_model::t!("provider.mssql.preview_stopped"))
}

#[cfg(test)]
mod plan_fixture;

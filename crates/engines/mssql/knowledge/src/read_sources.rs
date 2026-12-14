//! Source inventory consumed by the provider and its read recipes.
use culprit_model::{EngineId, i18n::CatalogKey};
use culprit_protocol::{CollectionTarget, SourcePartition};

/// Per-record export allowance of the bounded SQL Server point readers.
pub const STATE_RECORD_ENVELOPE_BYTES: usize = 4096;

/// Settings acquisition retains the execution partition of this owner's read.
pub fn settings_acquisition_uses_execution_partition(engine: &EngineId) -> bool {
    *engine == culprit_mssql_portable::ID
}

/// A catalog read can establish this owner's database-local identity.
pub fn supports_database_local_catalog_owner(engine: &EngineId) -> bool {
    *engine == culprit_mssql_portable::ID
}

pub fn owns_local_catalog_partition(target: &CollectionTarget, partition: &SourcePartition) -> bool {
    supports_database_local_catalog_owner(&target.engine())
        && matches!(partition, SourcePartition::InstanceLocal { member: Some(member), .. }
            if member.kind == culprit_model::SharedResourceKind::Instance)
}

pub struct SourceDeclaration {
    pub id: &'static str,
    pub reads: CatalogKey<'static>,
}

macro_rules! source {
    ($id:expr, $message:expr) => {
        super::SourceDeclaration { id: $id, reads: $message }
    };
}

#[derive(Clone, Copy)]
pub struct Recipe {
    pub id: &'static str,
    pub version: u32,
}

impl Recipe {
    pub const fn new(id: &'static str, version: u32) -> Self {
        Self { id, version }
    }
}

pub mod catalog {
    pub const FORWARDED_FETCHES: super::SourceDeclaration =
        source!("forwarded_fetches", culprit_model::catalog_key!("provider.mssql.source.forwarded_fetches"));
    pub const DATABASE_SETTINGS: super::SourceDeclaration =
        source!("database settings", culprit_model::catalog_key!("provider.mssql.source.database_settings"));
    pub const SCOPED_SETTINGS: super::SourceDeclaration =
        source!("database scoped settings", culprit_model::catalog_key!("provider.mssql.source.scoped_settings"));
    pub const SERVER_SETTINGS: super::SourceDeclaration =
        source!("server settings", culprit_model::catalog_key!("provider.mssql.source.server_settings"));
    pub const SETTINGS: super::SourceDeclaration = source!(
        culprit_model::coverage::sources::SETTINGS,
        culprit_model::catalog_key!("provider.mssql.source.settings")
    );
    pub const INDEX_CONTENTION: super::SourceDeclaration =
        source!("index contention", culprit_model::catalog_key!("provider.mssql.source.index_contention"));
    pub const CONSTRAINTS: super::SourceDeclaration = source!(
        culprit_model::coverage::sources::CONSTRAINTS,
        culprit_model::catalog_key!("provider.mssql.source.constraints")
    );
    pub const COLUMNSTORE_ROWGROUPS: super::SourceDeclaration =
        source!("columnstore rowgroups", culprit_model::catalog_key!("provider.mssql.source.columnstore_rowgroups"));

    pub const TABLES_RECIPE: super::Recipe = super::Recipe::new("mssql.tables", 9);
    pub const FOREIGN_KEYS_RECIPE: super::Recipe = super::Recipe::new("mssql.foreign-keys", 3);
    pub const COLUMNS_RECIPE: super::Recipe = super::Recipe::new("mssql.columns", 3);
    pub const STATISTICS_RECIPE: super::Recipe = super::Recipe::new("mssql.statistics", 3);
    pub const INDEXES_RECIPE: super::Recipe = super::Recipe::new("mssql.indexes", 6);
    pub const CHECK_CONSTRAINTS_RECIPE: super::Recipe = super::Recipe::new("mssql.check-constraints", 3);
    pub const OBJECTS_RECIPE: super::Recipe = super::Recipe::new("mssql.objects", 3);
    pub const TRIGGERS_RECIPE: super::Recipe = super::Recipe::new("mssql.triggers", 3);
    pub const PARTITIONS_RECIPE: super::Recipe = super::Recipe::new("mssql.partitions", 3);
    pub const MISSING_INDEXES_RECIPE: super::Recipe = super::Recipe::new("mssql.missing-indexes", 3);

    pub const TABLES: super::SourceDeclaration =
        source!(culprit_model::coverage::sources::TABLES, culprit_model::catalog_key!("provider.mssql.source.tables"));
    pub const INDEXES: super::SourceDeclaration = source!(
        culprit_model::coverage::sources::INDEXES,
        culprit_model::catalog_key!("provider.mssql.source.indexes")
    );
    pub const COLUMNS: super::SourceDeclaration = source!(
        culprit_model::coverage::sources::COLUMNS,
        culprit_model::catalog_key!("provider.mssql.source.columns")
    );
    pub const FOREIGN_KEYS: super::SourceDeclaration = source!(
        culprit_model::coverage::sources::FOREIGN_KEYS,
        culprit_model::catalog_key!("provider.mssql.source.foreign_keys")
    );
    pub const STATISTICS: super::SourceDeclaration = source!(
        culprit_model::coverage::sources::STATISTICS,
        culprit_model::catalog_key!("provider.mssql.source.statistics")
    );
    pub const CHECK_CONSTRAINTS: super::SourceDeclaration = source!(
        culprit_model::coverage::sources::CHECK_CONSTRAINTS,
        culprit_model::catalog_key!("provider.mssql.source.check_constraints")
    );
    pub const PARTITIONS: super::SourceDeclaration =
        source!("partitions", culprit_model::catalog_key!("provider.mssql.source.partitions"));
    pub const TRIGGERS: super::SourceDeclaration =
        source!("triggers", culprit_model::catalog_key!("provider.mssql.source.triggers"));
    pub const OBJECTS: super::SourceDeclaration =
        source!("objects", culprit_model::catalog_key!("provider.mssql.source.objects"));
    pub const SEQUENCE_CAPACITY: super::SourceDeclaration = source!(
        culprit_model::coverage::sources::SEQUENCE_CAPACITY,
        culprit_model::catalog_key!("provider.mssql.source.sequence_capacity")
    );
    pub const MISSING_INDEXES: super::SourceDeclaration =
        source!("missing_indexes", culprit_model::catalog_key!("provider.mssql.source.missing_indexes"));
}

pub mod query_store {
    pub const CACHE_ENTRY_MEMORY: super::SourceDeclaration =
        source!("cache entry memory", culprit_model::catalog_key!("provider.mssql.source.cache_entry_memory"));
    pub const PLAN_CACHE_USE: super::SourceDeclaration =
        source!("plan cache use", culprit_model::catalog_key!("provider.mssql.source.plan_cache_use"));
    pub const TUNING_OPTIONS: super::SourceDeclaration =
        source!("automatic tuning options", culprit_model::catalog_key!("provider.mssql.source.tuning_options"));
    pub const TUNING_RECOMMENDATIONS: super::SourceDeclaration =
        source!("tuning recommendations", culprit_model::catalog_key!("provider.mssql.source.tuning_recommendations"));
    pub const FORCED_PLANS: super::SourceDeclaration =
        source!("forced plans", culprit_model::catalog_key!("provider.mssql.source.forced_plans"));
    pub const QUERY_HINTS: super::SourceDeclaration =
        source!("query hints", culprit_model::catalog_key!("provider.mssql.source.query_hints"));
    pub const QUERY_COSTS: super::SourceDeclaration = source!(
        culprit_model::coverage::sources::QUERY_COSTS,
        culprit_model::catalog_key!("provider.mssql.source.query_costs")
    );
    pub const QUERY_HISTORY_RECIPE: super::Recipe = super::Recipe::new("mssql.query-history", 8);
    pub const QUERY_COMPILATION_RECIPE: super::Recipe = super::Recipe::new("mssql.query-compilation", 6);
    pub const CACHED_RUNTIME_RECIPE: super::Recipe = super::Recipe::new("mssql.cached-runtime", 4);
    pub const PLAN_CACHE_SUMMARY_RECIPE: super::Recipe = super::Recipe::new("mssql.plan-cache-summary", 2);
    pub const RETAINED_PLANS_RECIPE: super::Recipe = super::Recipe::new("mssql.retained-plans", 9);
    pub const CACHED_DEFINITIONS_RECIPE: super::Recipe = super::Recipe::new("mssql.cached-definitions", 7);

    pub const QUERY_STORE: super::SourceDeclaration =
        source!("query_store", culprit_model::catalog_key!("provider.mssql.source.query_store"));
    pub const QUERY_COMPILATION: super::SourceDeclaration =
        source!("query compilation", culprit_model::catalog_key!("provider.mssql.source.query_compilation"));
    pub const QUERY_WAITS: super::SourceDeclaration = source!(
        culprit_model::coverage::sources::QUERY_WAITS,
        culprit_model::catalog_key!("provider.mssql.source.query_waits")
    );
    pub const QUERY_STORE_SETTINGS: super::SourceDeclaration =
        source!("query store settings", culprit_model::catalog_key!("provider.mssql.source.query_store_settings"));
    pub const PLAN_CACHE: super::SourceDeclaration =
        source!("plan_cache", culprit_model::catalog_key!("provider.mssql.source.plan_cache"));
    pub const QUERY_FAMILIES: super::SourceDeclaration =
        source!("query_families", culprit_model::catalog_key!("provider.mssql.source.query_families"));
    pub const COMPILATION_GATEWAYS: super::SourceDeclaration =
        source!("compilation gateways", culprit_model::catalog_key!("provider.mssql.source.compilation_gateways"));
    pub const COMPILATION_QUEUE: super::SourceDeclaration =
        source!("compilation queue", culprit_model::catalog_key!("provider.mssql.source.compilation_queue"));
}

pub mod activity {
    pub const MSSQL_CURRENT_REQUEST_WORK: super::SourceDeclaration = source!(
        "mssql-current-request-work",
        culprit_model::catalog_key!("provider.mssql.source.current_request_work")
    );
    pub const OPEN_TRANSACTIONS: super::SourceDeclaration = source!(
        culprit_model::coverage::sources::OPEN_TRANSACTIONS,
        culprit_model::catalog_key!("provider.mssql.source.open_transactions")
    );
    pub const WAIT_TOTALS: super::SourceDeclaration =
        source!("wait totals", culprit_model::catalog_key!("provider.mssql.source.wait_totals"));
    pub const PAGE_WAIT_TARGETS: super::SourceDeclaration =
        source!("page wait targets", culprit_model::catalog_key!("provider.mssql.source.page_wait_targets"));
    pub const TASK_SPACE: super::SourceDeclaration =
        source!("task space", culprit_model::catalog_key!("provider.mssql.source.task_space"));
    pub const WORKER_QUEUE: super::SourceDeclaration =
        source!("worker queue", culprit_model::catalog_key!("provider.mssql.source.worker_queue"));

    pub const ACTIVITY_RECIPE: super::Recipe = super::Recipe::new("mssql.activity", 8);
    pub const INSTANCE_ACTIVITY_RECIPE: super::Recipe = super::Recipe::new("mssql.instance-activity", 1);
    pub const BLOCKING_RECIPE: super::Recipe = super::Recipe::new("mssql.blocking", 3);
    pub const PAGE_WAIT_TARGETS_RECIPE: super::Recipe = super::Recipe::new("mssql.page-wait-targets", 4);
    pub const PAGE_WAIT_TASKS_RECIPE: super::Recipe = super::Recipe::new("mssql.page-wait-tasks", 5);
    pub const SHARED_TEMPDB_PAGE_WAIT_TARGETS_RECIPE: super::Recipe =
        super::Recipe::new("mssql.shared-tempdb-page-wait-targets", 5);
    pub const STATEMENT_GRANTS: super::SourceDeclaration =
        source!("memory grants per query", culprit_model::catalog_key!("provider.mssql.source.grants"));
    pub const STATEMENT_GRANTS_RECIPE: super::Recipe = super::Recipe::new("mssql.statement-grants", 3);

    pub const WAITS: super::SourceDeclaration =
        source!(culprit_model::coverage::sources::WAITS, culprit_model::catalog_key!("provider.mssql.source.waits"));
    pub const PENDING_GRANTS: super::SourceDeclaration =
        source!("memory grants", culprit_model::catalog_key!("provider.mssql.source.pending_grants"));
}

pub mod agent_jobs {
    pub const JOBS: super::SourceDeclaration =
        source!("mssql-agent-jobs", culprit_model::catalog_key!("view.mssql_agent_jobs.source.jobs"));
    pub const STEPS: super::SourceDeclaration =
        source!("mssql-agent-job-steps", culprit_model::catalog_key!("view.mssql_agent_jobs.source.steps"));
    pub const HISTORY: super::SourceDeclaration =
        source!("mssql-agent-job-history", culprit_model::catalog_key!("view.mssql_agent_jobs.source.history"));
    pub const CONTEXT: super::SourceDeclaration =
        source!("mssql-agent-context", culprit_model::catalog_key!("view.mssql_agent_jobs.source.context"));
}

pub mod resources {
    pub const VERSION_STORE: super::SourceDeclaration =
        source!("version store", culprit_model::catalog_key!("provider.mssql.source.version_store"));
    pub const PERSISTENT_VERSION_STORE: super::SourceDeclaration = source!(
        "persistent version store",
        culprit_model::catalog_key!("provider.mssql.source.persistent_version_store")
    );
    pub const TEMPDB_METADATA_MEMORY: super::SourceDeclaration =
        source!("tempdb metadata memory", culprit_model::catalog_key!("provider.mssql.source.tempdb_metadata_memory"));

    pub const MEMORY_CLERKS: super::SourceDeclaration =
        source!("memory clerks", culprit_model::catalog_key!("provider.mssql.source.memory_clerks"));

    pub const SCHEDULERS: super::SourceDeclaration =
        source!("schedulers", culprit_model::catalog_key!("provider.mssql.source.schedulers"));

    pub const FILE_LATENCY: super::SourceDeclaration = source!(
        culprit_model::coverage::sources::FILE_LATENCY,
        culprit_model::catalog_key!("provider.mssql.source.file_latency")
    );

    pub const TEMP_CAPACITY: super::SourceDeclaration =
        source!("temp_capacity", culprit_model::catalog_key!("provider.mssql.source.temp_capacity"));

    pub const CHANGE_FEED_ERRORS: super::SourceDeclaration =
        source!("change feed processing errors", culprit_model::catalog_key!("view.change_feed.source.errors"));

    pub const CHANGE_FEED_SCANS: super::SourceDeclaration =
        source!("change feed scan sessions", culprit_model::catalog_key!("view.change_feed.source.scans"));

    pub const CDC_ERRORS: super::SourceDeclaration =
        source!("cdc processing errors", culprit_model::catalog_key!("view.cdc.source.errors"));

    pub const CDC_SCANS: super::SourceDeclaration =
        source!("cdc scan sessions", culprit_model::catalog_key!("view.cdc.source.scans"));

    pub const CDC_STATUS: super::SourceDeclaration =
        source!("cdc status", culprit_model::catalog_key!("view.cdc.source.status"));

    pub const FULL_TEXT_POPULATIONS: super::SourceDeclaration =
        source!("full-text populations", culprit_model::catalog_key!("provider.mssql.source.full_text_populations"));

    pub const TABLE_MEMORY: super::SourceDeclaration =
        source!("memory-optimized table memory", culprit_model::catalog_key!("provider.mssql.source.table_memory"));

    pub const MEMORY_FAILURES: super::SourceDeclaration =
        source!("memory failures", culprit_model::catalog_key!("provider.mssql.source.memory_failures"));

    pub const HYPERSCALE_LOG_COMPONENTS: super::SourceDeclaration =
        source!("hyperscale-log-components", culprit_model::catalog_key!("view.hyperscale_log_components.source"));

    pub const CONFIGURED_LOG_RATES: super::SourceDeclaration =
        source!("configured-log-rates", culprit_model::catalog_key!("provider.mssql.source.configured_log_rates"));

    pub const BACKUP_HISTORY: super::SourceDeclaration =
        source!("database backup history", culprit_model::catalog_key!("view.backup_history.source"));

    pub const RESOURCE_HISTORY_RECIPE: super::Recipe = super::Recipe::new("mssql.resource-history", 4);
    pub const MANAGED_INSTANCE_RESOURCE_HISTORY_RECIPE: super::Recipe =
        super::Recipe::new("mssql.managed-instance-resource-history", 2);
    pub const POOL_RESOURCE_HISTORY_RECIPE: super::Recipe = super::Recipe::new("mssql.pool-resource-history", 2);

    pub const RESOURCES: super::SourceDeclaration =
        source!("resources", culprit_model::catalog_key!("provider.mssql.source.resources"));
    pub const MANAGED_INSTANCE_RESOURCES: super::SourceDeclaration = source!(
        "managed-instance-resource-history",
        culprit_model::catalog_key!("provider.mssql.source.managed_instance_resources")
    );
    pub const POOL_RESOURCES: super::SourceDeclaration =
        source!("pool resources", culprit_model::catalog_key!("provider.mssql.source.pool_resources"));
    pub const INSTANCE_RESOURCES: super::SourceDeclaration =
        source!("instance-resources", culprit_model::catalog_key!("view.instance_resources.source"));
    pub const PERFORMANCE_COUNTERS: super::SourceDeclaration =
        source!("performance counters", culprit_model::catalog_key!("provider.mssql.source.performance_counters"));
    pub const RESOURCE_USE: super::SourceDeclaration =
        source!("resource use", culprit_model::catalog_key!("provider.mssql.source.resource_use"));
    pub const LOGINS: super::SourceDeclaration =
        source!("logins", culprit_model::catalog_key!("provider.mssql.source.logins"));
}

pub mod replication {
    pub const REPLICATION_RECIPE: super::Recipe = super::Recipe::new("mssql.replication", 4);
    pub const READABLE_SECONDARY_RECOVERY_RECIPE: super::Recipe =
        super::Recipe::new("mssql.readable-secondary-recovery", 1);

    pub const REPLICATION: super::SourceDeclaration = source!(
        culprit_model::coverage::sources::REPLICATION,
        culprit_model::catalog_key!("provider.mssql.source.replication")
    );
    pub const AVAILABILITY_GROUP_STATE: super::SourceDeclaration = source!(
        "availability-group-state",
        culprit_model::catalog_key!("provider.mssql.source.availability_group_state")
    );
    pub const GEO_REPLICATION_LINKS: super::SourceDeclaration =
        source!("geo-replication-links", culprit_model::catalog_key!("provider.mssql.source.geo_replication_links"));
}

pub mod native_failures {
    pub const NATIVE_FAILURES: super::SourceDeclaration = source!(
        culprit_model::coverage::sources::NATIVE_FAILURES,
        culprit_model::catalog_key!("provider.mssql.source.native_failures")
    );
}

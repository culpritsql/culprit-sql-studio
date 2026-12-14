//! What a scan could read. A provider reads from sources: Query Store, the index usage view, pg_stat_statements,
//! performance_schema digests, the catalog… Each source either delivers a capability or doesn't, and one that fails
//! becomes a note and a locked capability with the reason and the fix, never a failed scan. Every provider keeps that
//! account with a [`Coverage`], so "what this login can see" means the same thing on every engine and checks that need
//! a missing capability are listed as locked instead of running on missing data.

use culprit_model::SourceId;
use culprit_model::coverage::{CollectorNote, Coverage, SourceOutcome, SourceState};
#[cfg(test)]
use culprit_model::error::Error;

/// Canonical built-in source identifiers shared between engine collectors and check evidence contracts.
/// External providers may still record custom source names.
pub mod source_id {
    use culprit_model::coverage::sources::{
        CATALOG, COLUMNS, DEADLOCKS, FOREIGN_KEYS, HISTOGRAMS, INDEXES, QUERY_COSTS, QUERY_ERRORS, QUERY_WAITS,
        SETTINGS, STATISTICS, TABLE_STORAGE, TABLES, WORKLOAD,
    };
    use culprit_protocol::READABLE_SECONDARY_RECOVERY_SOURCE as READABLE_SECONDARY_RECOVERY;
    pub const SIZES: &str = "sizes";
    pub const CONSTRAINTS: &str = "constraints";
    pub const CHECK_CONSTRAINTS: &str = culprit_mssql::read_sources::catalog::CHECK_CONSTRAINTS.id;
    pub const OBJECTS: &str = culprit_mssql::read_sources::catalog::OBJECTS.id;
    pub const TRIGGERS: &str = culprit_mssql::read_sources::catalog::TRIGGERS.id;
    pub const PARTITIONS: &str = culprit_mssql::read_sources::catalog::PARTITIONS.id;
    use culprit_mssql::plan_capture::cache::RETAINED_PLANS_SOURCE as RETAINED_PLANS;
    pub const TIMESCALE_HYPERTABLES: &str = culprit_postgres_knowledge::scan_sources::HYPERTABLES.name;
    pub const TIMESCALE_CHUNKS: &str = culprit_postgres_knowledge::scan_sources::CHUNKS.name;
    pub const TIMESCALE_INDEXES: &str = culprit_postgres_knowledge::scan_sources::HYPERTABLE_INDEXES.name;
    pub const DOCDB_EPOCHS: &str = culprit_yugabyte_knowledge::scan_sources::EPOCHS.name;
    pub const DOCDB_INDEX_USAGE: &str = culprit_yugabyte_knowledge::scan_sources::INDEX_USAGE.name;
    pub const DOCDB_PLAN_HISTORY: &str = culprit_yugabyte_knowledge::scan_sources::PLAN_HISTORY.name;
    pub const DOCDB_ACTIVITY_HISTORY: &str = culprit_yugabyte_knowledge::scan_sources::ACTIVITY_HISTORY.name;
    pub const DOCDB_TERMINATIONS: &str = culprit_yugabyte_knowledge::scan_sources::TERMINATIONS.name;
    pub const DOCDB_NODE_RESOURCES: &str = culprit_yugabyte_knowledge::scan_sources::NODE_RESOURCES.name;

    use culprit_clickhouse_knowledge::reads::source_id::{
        CLICKHOUSE_ACTIVITY_MINUTES, CLICKHOUSE_ASYNC_INSERTS, CLICKHOUSE_DISK_SPACE,
        CLICKHOUSE_DISTRIBUTED_REGRESSIONS, CLICKHOUSE_DISTRIBUTION_QUEUE, CLICKHOUSE_EXECUTION, CLICKHOUSE_FAILURES,
        CLICKHOUSE_LIVE, CLICKHOUSE_MERGES, CLICKHOUSE_MUTATIONS, CLICKHOUSE_NODE_MINUTES, CLICKHOUSE_PART_HISTORY,
        CLICKHOUSE_PART_MINUTES, CLICKHOUSE_PARTS, CLICKHOUSE_QUERY_FAMILIES, CLICKHOUSE_QUERY_METRICS,
        CLICKHOUSE_REPLICAS, CLICKHOUSE_REPLICATION_QUEUE, CLICKHOUSE_TIMELINE, CLICKHOUSE_VIEW_EVENTS,
        CLICKHOUSE_WORKER_EXECUTIONS,
    };

    pub const QUERY_STORE: &str = culprit_mssql::read_sources::query_store::QUERY_STORE.id;
    pub const PLAN_CACHE: &str = culprit_mssql::read_sources::query_store::PLAN_CACHE.id;
    pub const QUERY_LOG: &str = culprit_model::Source::QUERY_LOG.name;
    pub const QUERY_COMPILATION: &str = culprit_mssql::read_sources::query_store::QUERY_COMPILATION.id;
    pub const QUERY_FAMILIES: &str = culprit_mssql::read_sources::query_store::QUERY_FAMILIES.id;
    pub const PLAN_CACHE_USE: &str = culprit_mssql::read_sources::query_store::PLAN_CACHE_USE.id;

    pub const MISSING_INDEXES: &str = culprit_mssql::read_sources::catalog::MISSING_INDEXES.id;
    pub const FORWARDED_FETCHES: &str = culprit_mssql::read_sources::catalog::FORWARDED_FETCHES.id;
    pub const TUNING: &str = culprit_mssql::workload_advice::tuning::SOURCE;
    pub const MSSQL_AGENT_JOBS: &str = culprit_mssql::read_sources::agent_jobs::JOBS.id;
    pub const MSSQL_AGENT_STEPS: &str = culprit_mssql::read_sources::agent_jobs::STEPS.id;
    pub const MSSQL_AGENT_HISTORY: &str = culprit_mssql::read_sources::agent_jobs::HISTORY.id;
    pub const MSSQL_AGENT_CONTEXT: &str = culprit_mssql::read_sources::agent_jobs::CONTEXT.id;
    pub const INSTANCE_RESOURCES: &str = culprit_mssql::read_sources::resources::INSTANCE_RESOURCES.id;
    pub const TABLE_MEMORY: &str = culprit_mssql::read_sources::resources::TABLE_MEMORY.id;
    pub const FULL_TEXT_POPULATIONS: &str = culprit_mssql::read_sources::resources::FULL_TEXT_POPULATIONS.id;
    pub const CDC_STATUS: &str = culprit_mssql::read_sources::resources::CDC_STATUS.id;
    pub const CDC_SCANS: &str = culprit_mssql::read_sources::resources::CDC_SCANS.id;
    pub const CDC_ERRORS: &str = culprit_mssql::read_sources::resources::CDC_ERRORS.id;
    pub const CHANGE_FEED_SCANS: &str = culprit_mssql::read_sources::resources::CHANGE_FEED_SCANS.id;
    pub const CHANGE_FEED_ERRORS: &str = culprit_mssql::read_sources::resources::CHANGE_FEED_ERRORS.id;
    pub const COLUMNSTORE_ROWGROUPS: &str = culprit_mssql::read_sources::catalog::COLUMNSTORE_ROWGROUPS.id;
    use culprit_mssql::catalog::capture::INDEX_OPERATIONS_SOURCE as INDEX_OPERATIONS;
    pub const INDEX_CONTENTION: &str = culprit_mssql::read_sources::catalog::INDEX_CONTENTION.id;
    pub const LIVE_LOCKS: &str = culprit_mysql_knowledge::reads::sources::LIVE_LOCKS.name;
    pub const METADATA_LOCKS: &str = culprit_mysql_knowledge::reads::sources::METADATA_LOCKS.name;

    pub const DATABASE_SETTINGS: &str = culprit_mssql::read_sources::catalog::DATABASE_SETTINGS.id;
    pub const SCOPED_SETTINGS: &str = culprit_mssql::read_sources::catalog::SCOPED_SETTINGS.id;
    pub const SERVER_SETTINGS: &str = culprit_mssql::read_sources::catalog::SERVER_SETTINGS.id;
    pub const QUERY_STORE_SETTINGS: &str = culprit_mssql::read_sources::query_store::QUERY_STORE_SETTINGS.id;
    pub const ADVICE_SETTINGS: &str = culprit_postgres_knowledge::scan_sources::ADVICE_SETTINGS.name;
    pub const SERVER_VARIABLES: &str = culprit_mysql_knowledge::reads::sources::SERVER_VARIABLES.name;
    pub const WAITS: &str = "waits";
    pub const WAIT_TOTALS: &str = culprit_mssql::read_sources::activity::WAIT_TOTALS.id;
    pub const GLOBAL_STATUS: &str = culprit_mysql_knowledge::reads::sources::GLOBAL_STATUS.name;
    pub const PROCESSOR_TOPOLOGY: &str = culprit_mssql::resources::processor::PROCESSOR_TOPOLOGY_SOURCE;
    pub const BACKUP_HISTORY: &str = culprit_mssql::read_sources::resources::BACKUP_HISTORY.id;
    pub const CONFIGURED_LOG_RATES: &str = culprit_mssql::read_sources::resources::CONFIGURED_LOG_RATES.id;
    pub const HYPERSCALE_LOG_COMPONENTS: &str = culprit_mssql::read_sources::resources::HYPERSCALE_LOG_COMPONENTS.id;
    pub const MEMORY_CLERKS: &str = culprit_mssql::read_sources::resources::MEMORY_CLERKS.id;
    pub const TEMPDB_METADATA_MEMORY: &str = culprit_mssql::read_sources::resources::TEMPDB_METADATA_MEMORY.id;
    pub const MEMORY_FAILURES: &str = culprit_mssql::read_sources::resources::MEMORY_FAILURES.id;
    pub const NATIVE_FAILURES: &str = "native failures";
    pub const SCHEDULERS: &str = culprit_mssql::read_sources::resources::SCHEDULERS.id;
    pub const SHARED_MEMORY_ALLOCATIONS: &str = culprit_postgres_knowledge::scan::SHARED_MEMORY_ALLOCATIONS;
    pub const SHARED_RESOURCE_DETAILS: &str = culprit_model::Source::SHARED_RESOURCE_DETAILS.name;
    pub const CURRENT_REQUEST_MEMORY: &str = culprit_model::Source::CURRENT_REQUEST_MEMORY.name;
    pub const CURRENT_REQUEST_WORK: &str = culprit_mysql_knowledge::reads::sources::CURRENT_REQUEST_WORK.name;
    pub const MSSQL_CURRENT_REQUEST_WORK: &str = culprit_mssql::read_sources::activity::MSSQL_CURRENT_REQUEST_WORK.id;
    pub const CURRENT_EXECUTION_PROFILE: &str =
        culprit_mssql::request_work::execution_profile::CURRENT_EXECUTION_PROFILE_SOURCE;
    pub const CACHE_ENTRY_MEMORY: &str = culprit_mssql::read_sources::query_store::CACHE_ENTRY_MEMORY.id;
    pub const SESSION_MEMORY: &str = culprit_mysql_knowledge::reads::sources::SESSION_MEMORY.name;
    pub const PAGE_WAIT_TARGETS: &str = culprit_mssql::read_sources::activity::PAGE_WAIT_TARGETS.id;
    pub const TASK_SPACE: &str = culprit_mssql::read_sources::activity::TASK_SPACE.id;
    pub const PERFORMANCE_COUNTERS: &str = culprit_mssql::read_sources::resources::PERFORMANCE_COUNTERS.id;
    pub const DATABASE_STATS: &str = culprit_postgres_knowledge::scan_sources::DATABASE_STATS.name;
    pub const RESOURCES: &str = culprit_mssql::read_sources::resources::RESOURCES.id;
    pub const POOL_RESOURCES: &str = culprit_mssql::read_sources::resources::POOL_RESOURCES.id;
    pub const RESOURCE_USE: &str = culprit_mssql::read_sources::resources::RESOURCE_USE.id;
    pub const CHECKPOINTS: &str = culprit_postgres_knowledge::scan_sources::CHECKPOINTS.name;
    pub const OPEN_TRANSACTIONS: &str = "open transactions";
    pub const CLEANUP_SLOTS: &str = culprit_postgres_knowledge::scan_sources::CLEANUP_SLOTS.name;
    pub const CLEANUP_PREPARED: &str = culprit_postgres_knowledge::scan_sources::CLEANUP_PREPARED.name;
    pub const PENDING_GRANTS: &str = culprit_mssql::read_sources::activity::PENDING_GRANTS.id;
    pub const WORKER_QUEUE: &str = culprit_mssql::read_sources::activity::WORKER_QUEUE.id;
    pub const COMPILATION_QUEUE: &str = culprit_mssql::read_sources::query_store::COMPILATION_QUEUE.id;
    pub const COMPILATION_GATEWAYS: &str = culprit_mssql::read_sources::query_store::COMPILATION_GATEWAYS.id;
    pub const VERSION_STORE: &str = culprit_mssql::read_sources::resources::VERSION_STORE.id;
    pub const PERSISTENT_VERSION_STORE: &str = culprit_mssql::read_sources::resources::PERSISTENT_VERSION_STORE.id;
    pub const TUNING_OPTIONS: &str = culprit_mssql::read_sources::query_store::TUNING_OPTIONS.id;
    pub const TUNING_RECOMMENDATIONS: &str = culprit_mssql::read_sources::query_store::TUNING_RECOMMENDATIONS.id;
    pub const FORCED_PLANS: &str = culprit_mssql::read_sources::query_store::FORCED_PLANS.id;
    pub const QUERY_HINTS: &str = culprit_mssql::read_sources::query_store::QUERY_HINTS.id;
    pub const GRANTS: &str = culprit_mssql::read_sources::activity::STATEMENT_GRANTS.id;
    pub const FILE_LATENCY: &str = culprit_mssql::read_sources::resources::FILE_LATENCY.id;
    pub const SESSIONS: &str = culprit_protocol::activity::ACTIVITY_SESSIONS_SOURCE;
    pub const CONNECTIONS: &str = culprit_mysql_knowledge::reads::sources::CONNECTIONS.name;
    pub const LOGINS: &str = culprit_mssql::read_sources::resources::LOGINS.id;
    pub const REPLICATION: &str = "replication";
    pub const MSSQL_AVAILABILITY_GROUP_STATE: &str =
        culprit_mssql::read_sources::replication::AVAILABILITY_GROUP_STATE.id;
    pub const MSSQL_GEO_REPLICATION_LINKS: &str = culprit_mssql::read_sources::replication::GEO_REPLICATION_LINKS.id;
    pub const SIGNALS: &str = culprit_mysql_knowledge::reads::sources::SIGNALS.name;

    pub const LOG_CAPACITY: &str = culprit_mssql::pressure_checks::allocation::LOG_CAPACITY_SOURCE;
    pub const FILE_CAPACITY: &str = culprit_mssql::pressure_checks::allocation::FILE_CAPACITY_SOURCE;
    pub const TEMP_CAPACITY: &str = culprit_mssql::read_sources::resources::TEMP_CAPACITY.id;
    pub const SUSPECT_PAGES: &str = culprit_mssql::suspect_pages::SOURCE;
    pub const SEQUENCE_CAPACITY: &str = "sequence_capacity";
    pub const MULTIXACTS: &str = culprit_postgres_knowledge::scan_sources::MULTIXACTS.name;
    pub const ARCHIVER: &str = culprit_postgres_knowledge::scan_sources::ARCHIVER.name;
    pub const SUBSCRIPTION_ERRORS: &str = culprit_postgres_knowledge::scan_sources::SUBSCRIPTION_ERRORS.name;
    pub const STANDBY_CONFLICTS: &str = culprit_postgres_knowledge::scan_sources::STANDBY_CONFLICTS.name;
    pub const REDO_PRESSURE: &str = culprit_mysql_knowledge::reads::sources::REDO_PRESSURE.name;
    pub const CLUSTER_HEALTH: &str = culprit_mysql_knowledge::reads::sources::CLUSTER_HEALTH.name;
    pub const WAL_FILE: &str = culprit_sqlite_knowledge::reads::WAL_FILE;

    /// Canonical key/value map exported to `app/src/gen/source-ids.json` so the UI never hardcodes source-ID strings.
    pub fn exported_catalog() -> std::collections::BTreeMap<&'static str, &'static str> {
        std::collections::BTreeMap::from([
            ("TABLES", TABLES),
            ("INDEXES", INDEXES),
            ("WAITS", WAITS),
            ("SESSIONS", SESSIONS),
            ("SCHEDULERS", SCHEDULERS),
            ("FILE_CAPACITY", FILE_CAPACITY),
            ("SUSPECT_PAGES", SUSPECT_PAGES),
            ("PERFORMANCE_COUNTERS", PERFORMANCE_COUNTERS),
            ("MEMORY_CLERKS", MEMORY_CLERKS),
            ("TEMPDB_METADATA_MEMORY", TEMPDB_METADATA_MEMORY),
            ("MEMORY_FAILURES", MEMORY_FAILURES),
            ("NATIVE_FAILURES", NATIVE_FAILURES),
            ("GRANTS", GRANTS),
            ("CURRENT_REQUEST_MEMORY", CURRENT_REQUEST_MEMORY),
            ("SESSION_MEMORY", SESSION_MEMORY),
            ("PAGE_WAIT_TARGETS", PAGE_WAIT_TARGETS),
            ("TASK_SPACE", TASK_SPACE),
            ("QUERY_COMPILATION", QUERY_COMPILATION),
            ("COMPILATION_GATEWAYS", COMPILATION_GATEWAYS),
            ("OPEN_TRANSACTIONS", OPEN_TRANSACTIONS),
            ("PERSISTENT_VERSION_STORE", PERSISTENT_VERSION_STORE),
            ("STATEMENT_RUNTIME_CACHE", culprit_mssql::plan_capture::cache::CACHED_RUNTIME_READ_SOURCE),
            ("INSTANCE_RESOURCES", INSTANCE_RESOURCES),
            ("DATABASE_PROPERTIES", culprit_mssql::catalog::database_properties::DATABASE_PROPERTIES_SOURCE),
            (
                "HYPERSCALE_LOG_COMPONENTS",
                culprit_mssql::resources::hyperscale_log_components::HYPERSCALE_LOG_COMPONENTS_SOURCE,
            ),
            ("CONFIGURED_LOG_RATES", culprit_mssql::resources::log_rates::CONFIGURED_LOG_RATES_SOURCE),
            ("MSSQL_CPU_NODES", culprit_mssql::resources::numa_nodes::MSSQL_CPU_NODES_SOURCE),
            ("MSSQL_MEMORY_NODES", culprit_mssql::resources::numa_nodes::MSSQL_MEMORY_NODES_SOURCE),
            ("MSSQL_AGENT_JOBS", MSSQL_AGENT_JOBS),
            ("MSSQL_AGENT_STEPS", MSSQL_AGENT_STEPS),
            ("MSSQL_AGENT_HISTORY", MSSQL_AGENT_HISTORY),
            ("MSSQL_AGENT_CONTEXT", MSSQL_AGENT_CONTEXT),
            ("MYSQL_SCHEDULED_EVENTS", culprit_mysql_knowledge::jobs::SOURCE),
            ("TIMESCALE_JOBS", culprit_postgres_knowledge::timescale::jobs::evidence::TIMESCALE_JOBS_SOURCE),
            ("TIMESCALE_JOB_RUNS", culprit_postgres_knowledge::timescale::jobs::evidence::TIMESCALE_JOB_RUNS_SOURCE),
            (
                "TIMESCALE_CONTINUOUS_AGGREGATES",
                culprit_postgres_knowledge::timescale::jobs::evidence::TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE,
            ),
            ("MSSQL_CDC_STATUS", culprit_mssql::operations::cdc::MSSQL_CDC_STATUS_SOURCE),
            ("MSSQL_CDC_SCANS", culprit_mssql::operations::cdc::MSSQL_CDC_SCANS_SOURCE),
            ("MSSQL_CDC_ERRORS", culprit_mssql::operations::cdc::MSSQL_CDC_ERRORS_SOURCE),
            ("MSSQL_CHANGE_FEED_STATUS", culprit_mssql::operations::change_feed::MSSQL_CHANGE_FEED_STATUS_SOURCE),
            ("MSSQL_CHANGE_FEED_SCANS", culprit_mssql::operations::change_feed::MSSQL_CHANGE_FEED_SCANS_SOURCE),
            ("MSSQL_CHANGE_FEED_ERRORS", culprit_mssql::operations::change_feed::MSSQL_CHANGE_FEED_ERRORS_SOURCE),
            ("QUERY_STORE", QUERY_STORE),
            ("MSSQL_CPU_POOLS", culprit_mssql::resources::processor::MSSQL_CPU_POOLS_SOURCE),
            ("MSSQL_CPU_HISTORY", culprit_mssql::resources::processor::MSSQL_CPU_HISTORY_SOURCE),
            ("MARIADB_GALERA", culprit_mysql_knowledge::galera::MARIADB_GALERA_SOURCE),
            ("CLICKHOUSE_TIMELINE", CLICKHOUSE_TIMELINE),
            ("CLICKHOUSE_LIVE", CLICKHOUSE_LIVE),
            ("CLICKHOUSE_VIEW_EVENTS", CLICKHOUSE_VIEW_EVENTS),
            ("CLICKHOUSE_WORKER_EXECUTIONS", CLICKHOUSE_WORKER_EXECUTIONS),
            ("CLICKHOUSE_EXECUTION_PRESSURE", culprit_clickhouse_knowledge::evidence::CLICKHOUSE_PRESSURE_SOURCE),
            ("CLICKHOUSE_DISTRIBUTED_REGRESSIONS", CLICKHOUSE_DISTRIBUTED_REGRESSIONS),
            ("CLICKHOUSE_FAILURES", CLICKHOUSE_FAILURES),
            ("CLICKHOUSE_PARTS", CLICKHOUSE_PARTS),
            ("CLICKHOUSE_MERGES", CLICKHOUSE_MERGES),
            ("CLICKHOUSE_MUTATIONS", CLICKHOUSE_MUTATIONS),
            ("CLICKHOUSE_REPLICAS", CLICKHOUSE_REPLICAS),
            ("CLICKHOUSE_REPLICATION_QUEUE", CLICKHOUSE_REPLICATION_QUEUE),
            ("CLICKHOUSE_DISTRIBUTION_QUEUE", CLICKHOUSE_DISTRIBUTION_QUEUE),
            ("CLICKHOUSE_EXECUTION", CLICKHOUSE_EXECUTION),
            ("CLICKHOUSE_QUERY_METRICS", CLICKHOUSE_QUERY_METRICS),
            ("CLICKHOUSE_PLAN_COMPARISON", culprit_clickhouse_knowledge::evidence::CLICKHOUSE_PLAN_COMPARISON_SOURCE),
            ("CLICKHOUSE_PART_RETENTION", culprit_clickhouse_knowledge::evidence::CLICKHOUSE_PART_RETENTION_SOURCE),
            ("CLICKHOUSE_PART_HISTORY", CLICKHOUSE_PART_HISTORY),
            ("CLICKHOUSE_ASYNC_INSERTS", CLICKHOUSE_ASYNC_INSERTS),
            ("CLICKHOUSE_WORKER_POOL_WINDOW", culprit_clickhouse_knowledge::evidence::CLICKHOUSE_WORKER_POOL_SOURCE),
            ("CLICKHOUSE_NODE_MINUTES", CLICKHOUSE_NODE_MINUTES),
            ("CLICKHOUSE_ACTIVITY_MINUTES", CLICKHOUSE_ACTIVITY_MINUTES),
            ("CLICKHOUSE_DISK_SPACE", CLICKHOUSE_DISK_SPACE),
            ("CLICKHOUSE_PART_MINUTES", CLICKHOUSE_PART_MINUTES),
        ])
    }

    /// All canonical built-in IDs, including sources whose coverage belongs to a separate native read.
    pub const ALL: &[&str] = &[
        CATALOG,
        TABLES,
        INDEXES,
        COLUMNS,
        FOREIGN_KEYS,
        STATISTICS,
        SIZES,
        TABLE_STORAGE,
        CONSTRAINTS,
        CHECK_CONSTRAINTS,
        OBJECTS,
        TRIGGERS,
        PARTITIONS,
        RETAINED_PLANS,
        TIMESCALE_HYPERTABLES,
        TIMESCALE_CHUNKS,
        TIMESCALE_INDEXES,
        culprit_postgres_knowledge::timescale::jobs::evidence::TIMESCALE_JOBS_SOURCE,
        culprit_postgres_knowledge::timescale::jobs::evidence::TIMESCALE_JOB_RUNS_SOURCE,
        culprit_postgres_knowledge::timescale::jobs::evidence::TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE,
        culprit_mysql_knowledge::jobs::SOURCE,
        culprit_mysql_knowledge::group_replication::MYSQL_GROUP_REPLICATION_SOURCE,
        MSSQL_AGENT_JOBS,
        MSSQL_AGENT_STEPS,
        MSSQL_AGENT_HISTORY,
        MSSQL_AGENT_CONTEXT,
        BACKUP_HISTORY,
        TABLE_MEMORY,
        COLUMNSTORE_ROWGROUPS,
        FULL_TEXT_POPULATIONS,
        culprit_mssql::operations::change_feed::MSSQL_CHANGE_FEED_STATUS_SOURCE,
        CHANGE_FEED_SCANS,
        CHANGE_FEED_ERRORS,
        CDC_STATUS,
        CDC_SCANS,
        CDC_ERRORS,
        crate::telemetry::MSSQL_MANAGED_INSTANCE_RESOURCES_SOURCE,
        culprit_mssql::resources::numa_nodes::MSSQL_CPU_NODES_SOURCE,
        culprit_mssql::resources::numa_nodes::MSSQL_MEMORY_NODES_SOURCE,
        culprit_mssql::resources::pool::settings::MSSQL_POOL_SETTINGS_SOURCE,
        INSTANCE_RESOURCES,
        culprit_mssql::resources::processor::MSSQL_CPU_POOLS_SOURCE,
        culprit_mssql::resources::processor::MSSQL_CPU_HISTORY_SOURCE,
        DOCDB_EPOCHS,
        DOCDB_INDEX_USAGE,
        DOCDB_PLAN_HISTORY,
        DOCDB_ACTIVITY_HISTORY,
        DOCDB_TERMINATIONS,
        DOCDB_NODE_RESOURCES,
        WORKLOAD,
        QUERY_STORE,
        QUERY_WAITS,
        PLAN_CACHE,
        QUERY_LOG,
        QUERY_COSTS,
        QUERY_COMPILATION,
        CONFIGURED_LOG_RATES,
        HYPERSCALE_LOG_COMPONENTS,
        culprit_mssql::catalog::database_properties::DATABASE_PROPERTIES_SOURCE,
        QUERY_ERRORS,
        QUERY_FAMILIES,
        PLAN_CACHE_USE,
        HISTOGRAMS,
        MISSING_INDEXES,
        FORWARDED_FETCHES,
        TUNING,
        INDEX_CONTENTION,
        INDEX_OPERATIONS,
        LIVE_LOCKS,
        METADATA_LOCKS,
        SETTINGS,
        DATABASE_SETTINGS,
        SCOPED_SETTINGS,
        SERVER_SETTINGS,
        QUERY_STORE_SETTINGS,
        ADVICE_SETTINGS,
        SERVER_VARIABLES,
        WAITS,
        WAIT_TOTALS,
        GLOBAL_STATUS,
        PROCESSOR_TOPOLOGY,
        MEMORY_CLERKS,
        TEMPDB_METADATA_MEMORY,
        MEMORY_FAILURES,
        NATIVE_FAILURES,
        SCHEDULERS,
        SHARED_MEMORY_ALLOCATIONS,
        SHARED_RESOURCE_DETAILS,
        CURRENT_REQUEST_MEMORY,
        CURRENT_REQUEST_WORK,
        MSSQL_CURRENT_REQUEST_WORK,
        CURRENT_EXECUTION_PROFILE,
        READABLE_SECONDARY_RECOVERY,
        CACHE_ENTRY_MEMORY,
        SESSION_MEMORY,
        PAGE_WAIT_TARGETS,
        TASK_SPACE,
        PERFORMANCE_COUNTERS,
        DATABASE_STATS,
        RESOURCES,
        POOL_RESOURCES,
        RESOURCE_USE,
        CHECKPOINTS,
        OPEN_TRANSACTIONS,
        CLEANUP_SLOTS,
        CLEANUP_PREPARED,
        PENDING_GRANTS,
        WORKER_QUEUE,
        COMPILATION_QUEUE,
        COMPILATION_GATEWAYS,
        VERSION_STORE,
        PERSISTENT_VERSION_STORE,
        TUNING_OPTIONS,
        TUNING_RECOMMENDATIONS,
        FORCED_PLANS,
        QUERY_HINTS,
        GRANTS,
        FILE_LATENCY,
        SESSIONS,
        CONNECTIONS,
        LOGINS,
        REPLICATION,
        SIGNALS,
        LOG_CAPACITY,
        FILE_CAPACITY,
        TEMP_CAPACITY,
        SEQUENCE_CAPACITY,
        SUSPECT_PAGES,
        MULTIXACTS,
        ARCHIVER,
        SUBSCRIPTION_ERRORS,
        STANDBY_CONFLICTS,
        REDO_PRESSURE,
        CLUSTER_HEALTH,
        WAL_FILE,
        DEADLOCKS,
        culprit_model::posture::POSTURE_SOURCE,
        culprit_mssql::plan_capture::cache::CACHED_RUNTIME_READ_SOURCE,
        MSSQL_AVAILABILITY_GROUP_STATE,
        MSSQL_GEO_REPLICATION_LINKS,
        culprit_mysql_knowledge::galera::MARIADB_GALERA_SOURCE,
        CLICKHOUSE_TIMELINE,
        CLICKHOUSE_QUERY_FAMILIES,
        CLICKHOUSE_LIVE,
        CLICKHOUSE_VIEW_EVENTS,
        CLICKHOUSE_WORKER_EXECUTIONS,
        culprit_clickhouse_knowledge::evidence::CLICKHOUSE_PRESSURE_SOURCE,
        CLICKHOUSE_DISTRIBUTED_REGRESSIONS,
        CLICKHOUSE_FAILURES,
        CLICKHOUSE_PARTS,
        CLICKHOUSE_MERGES,
        CLICKHOUSE_MUTATIONS,
        CLICKHOUSE_REPLICAS,
        CLICKHOUSE_REPLICATION_QUEUE,
        CLICKHOUSE_DISTRIBUTION_QUEUE,
        CLICKHOUSE_EXECUTION,
        CLICKHOUSE_QUERY_METRICS,
        culprit_clickhouse_knowledge::evidence::CLICKHOUSE_PLAN_COMPARISON_SOURCE,
        culprit_clickhouse_knowledge::evidence::CLICKHOUSE_PART_RETENTION_SOURCE,
        CLICKHOUSE_PART_HISTORY,
        CLICKHOUSE_ASYNC_INSERTS,
        culprit_clickhouse_knowledge::evidence::CLICKHOUSE_WORKER_POOL_SOURCE,
        CLICKHOUSE_NODE_MINUTES,
        CLICKHOUSE_ACTIVITY_MINUTES,
        CLICKHOUSE_DISK_SPACE,
        CLICKHOUSE_PART_MINUTES,
    ];

    pub use culprit_protocol::scan_sources::ARCHIVE_FRAMEWORK_SOURCES;

    // Bind one owner's catalog to the saved order without allocating or doing
    // string lookups on every replay.
    macro_rules! bind_scan_sources {
        ($catalog:path) => {{
            use culprit_protocol::scan_sources::{ArchiveSources, ScanSources};
            const DECLARED: ScanSources<ArchiveSources> = $catalog;
            const ORDERED: [&str; DECLARED.archive.count()] = DECLARED.archive.ordered($crate::source_id::ALL);
            const BOUND: ScanSources<&[&str]> =
                ScanSources { archive: &ORDERED, retained_plans: DECLARED.retained_plans, optional: DECLARED.optional };
            &BOUND
        }};
    }
    pub(crate) use bind_scan_sources;
}

impl crate::SnapshotDraft {
    /// Withheld or uninterpretable evidence remains an explicit gap rather than an empty successful read.
    pub fn record_unavailable_evidence(&mut self, source_id: &str, message: culprit_model::i18n::Message) {
        if let Ok(source) = SourceId::parse(source_id) {
            let outcome =
                SourceOutcome { source, state: SourceState::Unavailable, reason: Some(message.clone().into()) };
            if let Some(existing) = self.sources.iter_mut().find(|existing| existing.source == source_id) {
                *existing = outcome;
            } else {
                self.sources.push(outcome);
            }
        }
        if !self.notes.iter().any(|note| note.collector == source_id && note.message.message() == message) {
            self.notes.push(CollectorNote::recorded(source_id, message));
        }
    }
}

/// Attach portable coverage to a host snapshot.
pub trait CoverageExt {
    fn append_to(self, snapshot: &mut crate::SnapshotDraft);
}

impl CoverageExt for Coverage {
    fn append_to(self, snapshot: &mut crate::SnapshotDraft) {
        self.apply_to(&mut snapshot.server, &mut snapshot.notes, &mut snapshot.sources);
    }
}

impl crate::SnapshotDraft {
    pub fn source_outcome(&self, name: &str) -> Option<&SourceOutcome> {
        culprit_model::coverage::source_outcome(&self.sources, name)
    }

    /// Positive statement measurements do not establish absence when their source or population coverage is partial.
    /// A missing source outcome retains its existing unknown policy; it does not create a new failure.
    pub fn workload_absence_problem(&self) -> Option<String> {
        let workload = self.workload.as_ref()?;
        self.source_problem(&[workload.evidence_source()]).or_else(|| {
            workload
                .population_catalog
                .as_ref()
                .filter(|catalog| catalog.is_valid() && !catalog.has_complete_membership())
                .map(|_| culprit_model::t!("pipeline.note.runtime_population_observed"))
        })
    }

    /// Why one of these sources didn't deliver in full: its recorded outcome, partial or unavailable. Notes are prose,
    /// never read as a failure; a source the scan didn't record has no problem to report (and no clean result either).
    pub fn source_problem(&self, names: &[&str]) -> Option<String> {
        culprit_model::coverage::source_problem(&self.sources, names)
    }
}

#[cfg(test)]
mod tests {
    use super::{CoverageExt, Error, source_id};
    use culprit_model::Capability;
    use culprit_model::coverage::{Coverage, Source, SourceState};

    #[test]
    fn unimplemented_requested_shared_details_stay_unavailable_without_withdrawing_other_evidence() {
        let roster = culprit_portable_roster::builtin_roster();
        for engine in roster.engines().map(|owner| owner.id()) {
            let mut coverage = Coverage::with(vec![Capability::TableStats], vec![]);
            coverage.shared_resource_details_unavailable_in(engine.as_ref());
            let outcomes = coverage.outcomes();
            assert_eq!(outcomes.len(), 1);
            assert_eq!(outcomes[0].source, source_id::SHARED_RESOURCE_DETAILS);
            assert_eq!(outcomes[0].state, SourceState::Unavailable);
            assert!(
                outcomes[0]
                    .reason
                    .as_ref()
                    .and_then(culprit_model::LocalizedText::source)
                    .is_some_and(culprit_model::i18n::Message::is_translatable)
            );
            let (have, missing, notes) = coverage.finish();
            assert!(have.contains(&Capability::TableStats));
            assert!(missing.is_empty());
            assert_eq!(notes.len(), 1);
        }
    }

    #[test]
    fn unavailable_request_memory_does_not_withdraw_other_capabilities_or_claim_empty_measurements() {
        let mut coverage = Coverage::with(vec![Capability::TableStats], vec![]);
        coverage.request_memory_unavailable_in(culprit_portable_roster::engine_ids::POSTGRES.as_ref());
        let outcomes = coverage.outcomes();
        assert_eq!(outcomes.len(), 1);
        assert_eq!(outcomes[0].source, source_id::CURRENT_REQUEST_MEMORY);
        assert_eq!(outcomes[0].state, SourceState::Unavailable);
        assert!(
            outcomes[0]
                .reason
                .as_ref()
                .and_then(culprit_model::LocalizedText::source)
                .is_some_and(culprit_model::i18n::Message::is_translatable)
        );
        let (have, missing, notes) = coverage.finish();
        assert_eq!(have, [Capability::TableStats]);
        assert!(missing.is_empty());
        assert_eq!(notes.len(), 1);
    }

    const INDEXES: Source = Source {
        name: "indexes",
        reads: "index statistics",
        delivers: &[Capability::IndexUsage, Capability::TableStats],
    };

    #[test]
    fn detail_collectors_retain_their_source_account() {
        let mut s: crate::SnapshotDraft =
            serde_json::from_str(include_str!("../../../fixtures/postgres-demo.json")).unwrap();
        s.sources.retain(|o| o.source != "indexes");
        let mut main = Coverage::default();
        main.read_rows(&INDEXES, Ok(vec![1]));
        main.append_to(&mut s);
        let mut detail = Coverage::default();
        detail.source_failed(&INDEXES, &Error::internal("details timed out"));
        detail.append_to(&mut s);
        assert_eq!(s.source_outcome("indexes").unwrap().state, SourceState::Partial);
        assert!(!s.server.has(Capability::IndexUsage));
        assert!(!s.server.has(Capability::TableStats));
        assert!(
            s.server
                .missing
                .iter()
                .any(|m| m.capability == Capability::IndexUsage && m.reason.text().contains("details timed out"))
        );
        assert_eq!(s.notes.len(), 1);
        let saved = serde_json::to_string(&s).unwrap();
        let loaded: crate::SnapshotDraft = serde_json::from_str(&saved).unwrap();
        assert_eq!(loaded.sources, s.sources);
        assert_eq!(loaded.source_problem(&["indexes"]).as_deref(), Some("details timed out"));
    }
}

#[cfg(test)]
mod workload_tests;

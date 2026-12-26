//! Every source Culprit reads on SQL Server, in one list. A scan reads each through [`read`], which is
//! `Coverage::read` for this driver's errors: a source that fails becomes a note, and the capabilities it delivers are
//! locked with why (a permission error says so, with the grant this login needs). A source without capabilities adds
//! detail some checks use; without it those checks say less, never something wrong.

use crate::read_sources;
use culprit_model::{Capability, Coverage, Error, ErrorCode, Source, i18n::Message};
use culprit_protocol::scan_sources::{ArchiveSources, OptionalSources, ScanSources};
pub const MANAGED_INSTANCE_RESOURCES: Source = Source {
    name: read_sources::resources::MANAGED_INSTANCE_RESOURCES.id,
    reads: read_sources::resources::MANAGED_INSTANCE_RESOURCES.reads,
    delivers: &[],
};
pub const BACKUP_HISTORY: Source = Source {
    name: read_sources::resources::BACKUP_HISTORY.id,
    reads: read_sources::resources::BACKUP_HISTORY.reads,
    delivers: &[],
};
pub const TABLE_MEMORY: Source = Source {
    name: read_sources::resources::TABLE_MEMORY.id,
    reads: read_sources::resources::TABLE_MEMORY.reads,
    delivers: &[],
};

pub const COLUMNSTORE_ROWGROUPS: Source = Source {
    name: read_sources::catalog::COLUMNSTORE_ROWGROUPS.id,
    reads: read_sources::catalog::COLUMNSTORE_ROWGROUPS.reads,
    delivers: &[],
};

pub const FULL_TEXT_POPULATIONS: Source = Source {
    name: read_sources::resources::FULL_TEXT_POPULATIONS.id,
    reads: read_sources::resources::FULL_TEXT_POPULATIONS.reads,
    delivers: &[],
};

pub const CHANGE_FEED_AVAILABILITY: Source = Source {
    name: crate::operations::change_feed::MSSQL_CHANGE_FEED_STATUS_SOURCE,
    reads: culprit_model::key!("view.change_feed.source.availability"),
    delivers: &[],
};
pub const CHANGE_FEED_SCANS: Source = Source {
    name: read_sources::resources::CHANGE_FEED_SCANS.id,
    reads: read_sources::resources::CHANGE_FEED_SCANS.reads,
    delivers: &[],
};
pub const CHANGE_FEED_ERRORS: Source = Source {
    name: read_sources::resources::CHANGE_FEED_ERRORS.id,
    reads: read_sources::resources::CHANGE_FEED_ERRORS.reads,
    delivers: &[],
};
pub const CDC_STATUS: Source = Source {
    name: read_sources::resources::CDC_STATUS.id,
    reads: read_sources::resources::CDC_STATUS.reads,
    delivers: &[],
};
pub const CDC_SCANS: Source = Source {
    name: read_sources::resources::CDC_SCANS.id,
    reads: read_sources::resources::CDC_SCANS.reads,
    delivers: &[],
};
pub const CDC_ERRORS: Source = Source {
    name: read_sources::resources::CDC_ERRORS.id,
    reads: read_sources::resources::CDC_ERRORS.reads,
    delivers: &[],
};
pub const AGENT_JOBS: Source =
    Source { name: read_sources::agent_jobs::JOBS.id, reads: read_sources::agent_jobs::JOBS.reads, delivers: &[] };
pub const AGENT_STEPS: Source =
    Source { name: read_sources::agent_jobs::STEPS.id, reads: read_sources::agent_jobs::STEPS.reads, delivers: &[] };
pub const AGENT_HISTORY: Source = Source {
    name: read_sources::agent_jobs::HISTORY.id,
    reads: read_sources::agent_jobs::HISTORY.reads,
    delivers: &[],
};
pub const AGENT_CONTEXT: Source = Source {
    name: read_sources::agent_jobs::CONTEXT.id,
    reads: read_sources::agent_jobs::CONTEXT.reads,
    delivers: &[],
};
pub const SUSPECT_PAGES: Source = {
    let source = crate::suspect_pages::READ.source;
    Source { name: source.name, reads: source.reads, delivers: source.delivers }
};
pub const HYPERSCALE_LOG_COMPONENTS: Source = Source {
    name: read_sources::resources::HYPERSCALE_LOG_COMPONENTS.id,
    reads: read_sources::resources::HYPERSCALE_LOG_COMPONENTS.reads,
    delivers: &[],
};
pub const CONFIGURED_LOG_RATES: Source = Source {
    name: read_sources::resources::CONFIGURED_LOG_RATES.id,
    reads: read_sources::resources::CONFIGURED_LOG_RATES.reads,
    delivers: &[],
};
pub use crate::operations::storage::{FILE_CAPACITY, LOG_CAPACITY};
pub const TEMP_CAPACITY: Source = Source {
    name: read_sources::resources::TEMP_CAPACITY.id,
    reads: read_sources::resources::TEMP_CAPACITY.reads,
    delivers: &[],
};
pub const SEQUENCE_CAPACITY: Source = Source {
    name: read_sources::catalog::SEQUENCE_CAPACITY.id,
    reads: read_sources::catalog::SEQUENCE_CAPACITY.reads,
    delivers: &[],
};

/// Query Store's runtime statistics, plans and waits per query, by interval.
pub use crate::query_store::{QUERY_STORE, QUERY_STORE_TIMELINE};
/// When the server started, which is when the counters in its views began.
pub const SERVER_START: Source = Source {
    name: read_sources::catalog::SERVER_START.id,
    reads: read_sources::catalog::SERVER_START.reads,
    delivers: &[],
};
/// Query Store wait categories over the selected workload window, including known zeroes.
pub const QUERY_WAITS: Source = Source {
    name: read_sources::query_store::QUERY_WAITS.id,
    reads: read_sources::query_store::QUERY_WAITS.reads,
    delivers: &[],
};
/// sys.dm_exec_query_stats: totals per cached plan, where Query Store is off.
pub const PLAN_CACHE: Source = Source {
    name: read_sources::query_store::PLAN_CACHE.id,
    reads: read_sources::query_store::PLAN_CACHE.reads,
    delivers: &[Capability::PlanCache],
};
/// Object generations and native creation/alteration dates; no removal history is inferred.
pub const OBJECTS: Source =
    Source { name: read_sources::catalog::OBJECTS.id, reads: read_sources::catalog::OBJECTS.reads, delivers: &[] };
pub const TRIGGERS: Source =
    Source { name: read_sources::catalog::TRIGGERS.id, reads: read_sources::catalog::TRIGGERS.reads, delivers: &[] };
pub const PARTITIONS: Source = Source {
    name: read_sources::catalog::PARTITIONS.id,
    reads: read_sources::catalog::PARTITIONS.reads,
    delivers: &[],
};
pub const RETAINED_PLANS: Source = Source {
    name: crate::plan_capture::cache::RETAINED_PLANS_SOURCE,
    reads: culprit_model::key!("provider.mssql.source.retained_plans"),
    delivers: &[],
};
/// Row counts, sizes and heap or clustered storage per table.
pub const TABLES: Source = Source {
    name: read_sources::catalog::TABLES.id,
    reads: read_sources::catalog::TABLES.reads,
    delivers: &[Capability::TableStats],
};
/// Keys, sizes and sys.dm_db_index_usage_stats per index.
pub const INDEXES: Source = Source {
    name: read_sources::catalog::INDEXES.id,
    reads: read_sources::catalog::INDEXES.reads,
    delivers: &[Capability::IndexUsage],
};
pub const COLUMNS: Source =
    Source { name: read_sources::catalog::COLUMNS.id, reads: read_sources::catalog::COLUMNS.reads, delivers: &[] };
pub const DATABASE_PROPERTIES: Source = Source {
    name: crate::catalog::database_properties::DATABASE_PROPERTIES_SOURCE,
    reads: culprit_model::key!("view.database_properties.source"),
    delivers: &[],
};
/// sys.dm_exec_connections: the sessions of this database that nothing encrypts.
pub const UNENCRYPTED_SESSIONS: Source = Source {
    name: "unencrypted-sessions",
    reads: culprit_model::key!("provider.mssql.source.unencrypted_sessions"),
    delivers: &[],
};
pub const FOREIGN_KEYS: Source = Source {
    name: read_sources::catalog::FOREIGN_KEYS.id,
    reads: read_sources::catalog::FOREIGN_KEYS.reads,
    delivers: &[],
};
/// Statistics objects: when each was updated and how many rows changed since.
pub const STATISTICS: Source = Source {
    name: read_sources::catalog::STATISTICS.id,
    reads: read_sources::catalog::STATISTICS.reads,
    delivers: &[Capability::Statistics],
};
/// The optimizer's missing-index requests.
pub const MISSING_INDEXES: Source = Source {
    name: read_sources::catalog::MISSING_INDEXES.id,
    reads: read_sources::catalog::MISSING_INDEXES.reads,
    delivers: &[Capability::MissingIndexes],
};
/// Wait totals: this database's (Azure SQL Database) or the instance's.
pub const WAITS: Source = Source {
    name: read_sources::activity::WAITS.id,
    reads: read_sources::activity::WAITS.reads,
    delivers: &[Capability::WaitStats],
};
/// sys.dm_db_resource_stats on Azure SQL Database: CPU, I/O, log and workers against the tier's limits.
pub const RESOURCES: Source = Source {
    name: read_sources::resources::RESOURCES.id,
    reads: read_sources::resources::RESOURCES.reads,
    delivers: &[Capability::ResourceUsage],
};
pub const POOL_RESOURCES: Source = Source {
    name: read_sources::resources::POOL_RESOURCES.id,
    reads: read_sources::resources::POOL_RESOURCES.reads,
    delivers: &[],
};
pub const INSTANCE_RESOURCES: Source = Source {
    name: read_sources::resources::INSTANCE_RESOURCES.id,
    reads: read_sources::resources::INSTANCE_RESOURCES.reads,
    delivers: &[],
};
pub const TEMPDB_METADATA_MEMORY: Source = Source {
    name: read_sources::resources::TEMPDB_METADATA_MEMORY.id,
    reads: read_sources::resources::TEMPDB_METADATA_MEMORY.reads,
    delivers: &[],
};
pub const MEMORY_CLERKS: Source = Source {
    name: read_sources::resources::MEMORY_CLERKS.id,
    reads: read_sources::resources::MEMORY_CLERKS.reads,
    delivers: &[],
};
pub const MEMORY_FAILURES: Source = Source {
    name: read_sources::resources::MEMORY_FAILURES.id,
    reads: read_sources::resources::MEMORY_FAILURES.reads,
    delivers: &[],
};
pub const NATIVE_FAILURES: Source = Source {
    name: read_sources::native_failures::NATIVE_FAILURES.id,
    reads: read_sources::native_failures::NATIVE_FAILURES.reads,
    delivers: &[],
};
/// Manual node-profile sources do not expand ordinary snapshot acquisition.
pub const CPU_NODES: Source = Source {
    name: crate::resources::numa_nodes::MSSQL_CPU_NODES_SOURCE,
    reads: culprit_model::key!("view.numa_nodes.source.cpu"),
    delivers: &[],
};
pub const MEMORY_NODES: Source = Source {
    name: crate::resources::numa_nodes::MSSQL_MEMORY_NODES_SOURCE,
    reads: culprit_model::key!("view.numa_nodes.source.memory"),
    delivers: &[],
};

pub const SCHEDULERS: Source = Source {
    name: read_sources::resources::SCHEDULERS.id,
    reads: read_sources::resources::SCHEDULERS.reads,
    delivers: &[],
};
/// Heaps' forwarded fetches, for the index advisor.
pub const FORWARDED_FETCHES: Source = Source {
    name: read_sources::catalog::FORWARDED_FETCHES.id,
    reads: read_sources::catalog::FORWARDED_FETCHES.reads,
    delivers: &[],
};
/// Statements that differ only in their literals.
pub const QUERY_FAMILIES: Source = Source {
    name: read_sources::query_store::QUERY_FAMILIES.id,
    reads: read_sources::query_store::QUERY_FAMILIES.reads,
    delivers: &[],
};
/// How much of the plan cache single-use plans take.
pub const PLAN_CACHE_USE: Source = Source {
    name: read_sources::query_store::PLAN_CACHE_USE.id,
    reads: read_sources::query_store::PLAN_CACHE_USE.reads,
    delivers: &[],
};
/// Automatic tuning's recommendations and forced plans.
pub use crate::workload_advice::capture::TUNING;
/// Database, scoped and server settings.
pub const SETTINGS: Source =
    Source { name: read_sources::catalog::SETTINGS.id, reads: read_sources::catalog::SETTINGS.reads, delivers: &[] };
pub const DATABASE_SETTINGS: Source = Source {
    name: read_sources::catalog::DATABASE_SETTINGS.id,
    reads: read_sources::catalog::DATABASE_SETTINGS.reads,
    delivers: &[],
};
pub const SCOPED_SETTINGS: Source = Source {
    name: read_sources::catalog::SCOPED_SETTINGS.id,
    reads: read_sources::catalog::SCOPED_SETTINGS.reads,
    delivers: &[],
};
pub const SERVER_SETTINGS: Source = Source {
    name: read_sources::catalog::SERVER_SETTINGS.id,
    reads: read_sources::catalog::SERVER_SETTINGS.reads,
    delivers: &[],
};
pub const POOL_GOVERNANCE_SETTINGS: Source = Source {
    name: crate::resources::pool::settings::MSSQL_POOL_SETTINGS_SOURCE,
    reads: culprit_model::key!("provider.mssql.source.pool_governance_settings"),
    delivers: &[],
};
pub const QUERY_STORE_SETTINGS: Source = Source {
    name: read_sources::query_store::QUERY_STORE_SETTINGS.id,
    reads: read_sources::query_store::QUERY_STORE_SETTINGS.reads,
    delivers: &[],
};
pub const PROCESSOR_TOPOLOGY: Source = Source {
    name: crate::resources::processor::PROCESSOR_TOPOLOGY_SOURCE,
    reads: culprit_model::key!("provider.mssql.source.processor_topology"),
    delivers: &[],
};
pub const COMPILATION_GATEWAYS: Source = Source {
    name: read_sources::query_store::COMPILATION_GATEWAYS.id,
    reads: read_sources::query_store::COMPILATION_GATEWAYS.reads,
    delivers: &[],
};
pub const COMPILATION_QUEUE: Source = Source {
    name: read_sources::query_store::COMPILATION_QUEUE.id,
    reads: read_sources::query_store::COMPILATION_QUEUE.reads,
    delivers: &[],
};
/// Performance counters: batches, compiles, page life.
pub const PERFORMANCE_COUNTERS: Source = Source {
    name: read_sources::resources::PERFORMANCE_COUNTERS.id,
    reads: read_sources::resources::PERFORMANCE_COUNTERS.reads,
    delivers: &[],
};
/// The last hour's resource use on Azure SQL Database, for the health signals.
pub const RESOURCE_USE: Source = Source {
    name: read_sources::resources::RESOURCE_USE.id,
    reads: read_sources::resources::RESOURCE_USE.reads,
    delivers: &[],
};
/// Queries waiting for a memory grant now.
pub const PENDING_GRANTS: Source = Source {
    name: read_sources::activity::PENDING_GRANTS.id,
    reads: read_sources::activity::PENDING_GRANTS.reads,
    delivers: &[],
};
pub const CURRENT_REQUEST_WORK: Source = Source {
    name: read_sources::activity::MSSQL_CURRENT_REQUEST_WORK.id,
    reads: read_sources::activity::MSSQL_CURRENT_REQUEST_WORK.reads,
    delivers: &[],
};
pub const CURRENT_REQUEST_MEMORY: Source = Source {
    name: culprit_model::Source::CURRENT_REQUEST_MEMORY.name,
    reads: culprit_model::key!("provider.mssql.source.current_request_memory"),
    delivers: &[],
};
pub const CACHE_ENTRY_MEMORY: Source = Source {
    name: read_sources::query_store::CACHE_ENTRY_MEMORY.id,
    reads: read_sources::query_store::CACHE_ENTRY_MEMORY.reads,
    delivers: &[],
};
pub const PAGE_WAIT_TARGETS: Source = Source {
    name: read_sources::activity::PAGE_WAIT_TARGETS.id,
    reads: read_sources::activity::PAGE_WAIT_TARGETS.reads,
    delivers: &[],
};
pub const TASK_SPACE: Source = Source {
    name: read_sources::activity::TASK_SPACE.id,
    reads: read_sources::activity::TASK_SPACE.reads,
    delivers: &[],
};
pub const WORKER_QUEUE: Source = Source {
    name: read_sources::activity::WORKER_QUEUE.id,
    reads: read_sources::activity::WORKER_QUEUE.reads,
    delivers: &[],
};
pub const VERSION_STORE: Source = Source {
    name: read_sources::resources::VERSION_STORE.id,
    reads: read_sources::resources::VERSION_STORE.reads,
    delivers: &[],
};
pub const PERSISTENT_VERSION_STORE: Source = Source {
    name: read_sources::resources::PERSISTENT_VERSION_STORE.id,
    reads: read_sources::resources::PERSISTENT_VERSION_STORE.reads,
    delivers: &[],
};

/// Signal, thread pool and memory waits, for the health signals.
pub const WAIT_TOTALS: Source = Source {
    name: read_sources::activity::WAIT_TOTALS.id,
    reads: read_sources::activity::WAIT_TOTALS.reads,
    delivers: &[],
};
pub use crate::workload_advice::capture::FORCED_PLANS;
pub use crate::workload_advice::capture::QUERY_HINTS;
pub use crate::workload_advice::capture::TUNING_OPTIONS;
pub use crate::workload_advice::capture::TUNING_RECOMMENDATIONS;
/// Memory granted and used per cached query.
pub const GRANTS: Source = Source {
    name: read_sources::activity::STATEMENT_GRANTS.id,
    reads: read_sources::activity::STATEMENT_GRANTS.reads,
    delivers: &[],
};
/// The oldest open transaction, and what it holds back.
pub const OPEN_TRANSACTIONS: Source = Source {
    name: read_sources::activity::OPEN_TRANSACTIONS.id,
    reads: read_sources::activity::OPEN_TRANSACTIONS.reads,
    delivers: &[],
};

/// CPU, reads and waits per query beyond time (Query Store's runtime statistics).
pub const QUERY_COSTS: Source = Source {
    name: read_sources::query_store::QUERY_COSTS.id,
    reads: read_sources::query_store::QUERY_COSTS.reads,
    delivers: &[],
};
/// This database's compilation counts and timings for retained Query Store entries.
pub const QUERY_COMPILATION: Source = Source {
    name: read_sources::query_store::QUERY_COMPILATION.id,
    reads: read_sources::query_store::QUERY_COMPILATION.reads,
    delivers: &[],
};
/// Row and page lock waits, latch waits and escalations per index.
pub const INDEX_OPERATIONS: Source = Source {
    name: crate::catalog::capture::INDEX_OPERATIONS_SOURCE,
    reads: culprit_model::key!("provider.mssql.source.index_operations"),
    delivers: &[],
};

pub const INDEX_CONTENTION: Source = Source {
    name: read_sources::catalog::INDEX_CONTENTION.id,
    reads: read_sources::catalog::INDEX_CONTENTION.reads,
    delivers: &[],
};
/// Foreign keys and CHECK constraints not trusted.
pub const CONSTRAINTS: Source = Source {
    name: read_sources::catalog::CONSTRAINTS.id,
    reads: read_sources::catalog::CONSTRAINTS.reads,
    delivers: &[],
};
pub const CHECK_CONSTRAINTS: Source = Source {
    name: read_sources::catalog::CHECK_CONSTRAINTS.id,
    reads: read_sources::catalog::CHECK_CONSTRAINTS.reads,
    delivers: &[],
};
/// sys.dm_io_virtual_file_stats: read and write latency per file.
pub const FILE_LATENCY: Source = Source {
    name: read_sources::resources::FILE_LATENCY.id,
    reads: read_sources::resources::FILE_LATENCY.reads,
    delivers: &[],
};
/// Logins and connection resets, for connection churn.
pub const LOGINS: Source =
    Source { name: read_sources::resources::LOGINS.id, reads: read_sources::resources::LOGINS.reads, delivers: &[] };
pub const REPLICATION: Source = Source {
    name: read_sources::replication::REPLICATION.id,
    reads: read_sources::replication::REPLICATION.reads,
    delivers: &[],
};
pub const AVAILABILITY_GROUP_STATE: Source = Source {
    name: read_sources::replication::AVAILABILITY_GROUP_STATE.id,
    reads: read_sources::replication::AVAILABILITY_GROUP_STATE.reads,
    delivers: &[],
};
pub const GEO_REPLICATION_LINKS: Source = Source {
    name: read_sources::replication::GEO_REPLICATION_LINKS.id,
    reads: read_sources::replication::GEO_REPLICATION_LINKS.reads,
    delivers: &[],
};

pub const SCHEMA: &[Source] = &[TABLES, INDEXES, COLUMNS, FOREIGN_KEYS, STATISTICS, CONSTRAINTS, MISSING_INDEXES];

/// Every source above, for listings (`culprit sources`).
pub const ALL: &[Source] = &[
    MANAGED_INSTANCE_RESOURCES,
    BACKUP_HISTORY,
    COLUMNSTORE_ROWGROUPS,
    FULL_TEXT_POPULATIONS,
    TABLE_MEMORY,
    CHANGE_FEED_AVAILABILITY,
    CHANGE_FEED_SCANS,
    CHANGE_FEED_ERRORS,
    CDC_STATUS,
    CDC_SCANS,
    CDC_ERRORS,
    AGENT_JOBS,
    AGENT_STEPS,
    AGENT_HISTORY,
    AGENT_CONTEXT,
    HYPERSCALE_LOG_COMPONENTS,
    CONFIGURED_LOG_RATES,
    MEMORY_FAILURES,
    NATIVE_FAILURES,
    CURRENT_REQUEST_MEMORY,
    CURRENT_REQUEST_WORK,
    CACHE_ENTRY_MEMORY,
    PAGE_WAIT_TARGETS,
    TASK_SPACE,
    REPLICATION,
    AVAILABILITY_GROUP_STATE,
    GEO_REPLICATION_LINKS,
    LOG_CAPACITY,
    FILE_CAPACITY,
    TEMP_CAPACITY,
    SEQUENCE_CAPACITY,
    SUSPECT_PAGES,
    QUERY_STORE,
    QUERY_STORE_TIMELINE,
    QUERY_WAITS,
    PLAN_CACHE,
    TABLES,
    INDEXES,
    COLUMNS,
    FOREIGN_KEYS,
    STATISTICS,
    CHECK_CONSTRAINTS,
    OBJECTS,
    TRIGGERS,
    PARTITIONS,
    RETAINED_PLANS,
    MISSING_INDEXES,
    WAITS,
    RESOURCES,
    POOL_RESOURCES,
    MEMORY_CLERKS,
    TEMPDB_METADATA_MEMORY,
    INSTANCE_RESOURCES,
    SCHEDULERS,
    CPU_NODES,
    MEMORY_NODES,
    CPU_POOLS,
    CPU_HISTORY,
    FORWARDED_FETCHES,
    QUERY_FAMILIES,
    PLAN_CACHE_USE,
    TUNING,
    TUNING_OPTIONS,
    TUNING_RECOMMENDATIONS,
    FORCED_PLANS,
    QUERY_HINTS,
    SETTINGS,
    DATABASE_SETTINGS,
    DATABASE_PROPERTIES,
    UNENCRYPTED_SESSIONS,
    SCOPED_SETTINGS,
    SERVER_SETTINGS,
    SERVER_START,
    QUERY_STORE_SETTINGS,
    POOL_GOVERNANCE_SETTINGS,
    PROCESSOR_TOPOLOGY,
    COMPILATION_GATEWAYS,
    COMPILATION_QUEUE,
    PERFORMANCE_COUNTERS,
    RESOURCE_USE,
    PENDING_GRANTS,
    WORKER_QUEUE,
    VERSION_STORE,
    PERSISTENT_VERSION_STORE,
    WAIT_TOTALS,
    GRANTS,
    OPEN_TRANSACTIONS,
    QUERY_COSTS,
    QUERY_COMPILATION,
    INDEX_CONTENTION,
    INDEX_OPERATIONS,
    CONSTRAINTS,
    FILE_LATENCY,
    LOGINS,
];

/// The reader's own guidance wins. Do not construct grant SQL for other outcomes.
pub(crate) fn permission_hint<M: Into<Message>>(error: Error, grant: impl FnOnce() -> M) -> Error {
    if error.code == ErrorCode::PermissionDenied && error.hint.is_none() { error.with_hint(grant()) } else { error }
}

/// Record a bounded native read, adding this database's permission hint when applicable.
pub fn read<T>(
    coverage: &mut Coverage,
    source: &Source,
    result: culprit_model::Result<T>,
    grant: impl FnOnce() -> String,
) -> Option<T> {
    coverage.read(source, result.map_err(|error| permission_hint(error, grant)))
}

/// A catalog read also records whether it returned any rows.
pub fn read_rows<T>(
    coverage: &mut Coverage,
    source: &Source,
    result: culprit_model::Result<Vec<T>>,
    grant: impl FnOnce() -> String,
) -> Option<Vec<T>> {
    let rows = read(coverage, source, result, grant)?;
    coverage.completed(source, rows.len());
    Some(rows)
}

pub const CPU_POOLS: Source = Source {
    name: crate::resources::processor::MSSQL_CPU_POOLS_SOURCE,
    reads: culprit_model::key!("provider.mssql.source.cpu_pools"),
    delivers: &[],
};
pub const CPU_HISTORY: Source = Source {
    name: crate::resources::processor::MSSQL_CPU_HISTORY_SOURCE,
    reads: culprit_model::key!("provider.mssql.source.cpu_history"),
    delivers: &[],
};

/// The availability and geo-replication reports carry independent coverage.
pub(crate) const ARCHIVE: ArchiveSources = ArchiveSources {
    scan: ALL,
    independent: &[AVAILABILITY_GROUP_STATE.name, GEO_REPLICATION_LINKS.name],
    additional: &[
        crate::request_work::execution_profile::CURRENT_EXECUTION_PROFILE_SOURCE,
        culprit_model::coverage::sources::DEADLOCKS,
        culprit_protocol::READABLE_SECONDARY_RECOVERY_SOURCE,
        culprit_protocol::activity::ACTIVITY_SESSIONS_SOURCE,
        culprit_model::coverage::sources::WORKLOAD,
    ],
};

pub const SCAN_SOURCES: ScanSources = ScanSources {
    described: ALL,
    archive: &ARCHIVE.names::<{ ARCHIVE.count() }>(),
    others: &[
        crate::activity::blocking::SOURCE,
        crate::plan_capture::cache::CACHED_RUNTIME_READ_SOURCE,
        crate::replication::MSSQL_REPLICATION_STATE_SOURCE,
        crate::replication::hyperscale::MSSQL_HYPERSCALE_REPLICAS_SOURCE,
        crate::replication::samples::MSSQL_AZURE_REPLICA_STATE_SOURCE,
        crate::resources::readable_history::MSSQL_READABLE_RESOURCE_HISTORY_SOURCE,
        crate::source_read::statement_definitions::STATEMENT_DEFINITIONS_SOURCE,
    ],
    retained_plans: Some(RETAINED_PLANS),
    query_history: Some(crate::query_store::QUERY_STORE),
    optional: OptionalSources {
        request_memory: &[CURRENT_REQUEST_MEMORY.name],
        session_memory: &[],
        page_wait_targets: &[PAGE_WAIT_TARGETS.name],
        task_space: &[TASK_SPACE.name],
        memory_failures: &[MEMORY_FAILURES.name],
        native_failures: &[
            NATIVE_FAILURES.name,
            AGENT_JOBS.name,
            AGENT_STEPS.name,
            AGENT_HISTORY.name,
            AGENT_CONTEXT.name,
        ],
        shared_resources: &[MEMORY_CLERKS.name, SCHEDULERS.name, INSTANCE_RESOURCES.name],
    },
    in_app: &[
        ("COMPILATION_GATEWAYS", crate::read_sources::query_store::COMPILATION_GATEWAYS.id),
        ("DATABASE_PROPERTIES", crate::catalog::database_properties::DATABASE_PROPERTIES_SOURCE),
        ("GRANTS", crate::read_sources::activity::STATEMENT_GRANTS.id),
        ("INSTANCE_RESOURCES", crate::read_sources::resources::INSTANCE_RESOURCES.id),
        ("MEMORY_FAILURES", crate::read_sources::resources::MEMORY_FAILURES.id),
        ("MSSQL_AGENT_CONTEXT", crate::read_sources::agent_jobs::CONTEXT.id),
        ("MSSQL_AGENT_HISTORY", crate::read_sources::agent_jobs::HISTORY.id),
        ("MSSQL_AGENT_JOBS", crate::read_sources::agent_jobs::JOBS.id),
        ("MSSQL_AGENT_STEPS", crate::read_sources::agent_jobs::STEPS.id),
        ("MSSQL_CDC_ERRORS", crate::operations::cdc::MSSQL_CDC_ERRORS_SOURCE),
        ("MSSQL_CDC_SCANS", crate::operations::cdc::MSSQL_CDC_SCANS_SOURCE),
        ("MSSQL_CDC_STATUS", crate::operations::cdc::MSSQL_CDC_STATUS_SOURCE),
        ("MSSQL_CHANGE_FEED_ERRORS", crate::operations::change_feed::MSSQL_CHANGE_FEED_ERRORS_SOURCE),
        ("MSSQL_CHANGE_FEED_SCANS", crate::operations::change_feed::MSSQL_CHANGE_FEED_SCANS_SOURCE),
        ("MSSQL_CHANGE_FEED_STATUS", crate::operations::change_feed::MSSQL_CHANGE_FEED_STATUS_SOURCE),
        ("MSSQL_CPU_NODES", crate::resources::numa_nodes::MSSQL_CPU_NODES_SOURCE),
        ("MSSQL_MEMORY_NODES", crate::resources::numa_nodes::MSSQL_MEMORY_NODES_SOURCE),
        ("PAGE_WAIT_TARGETS", crate::read_sources::activity::PAGE_WAIT_TARGETS.id),
        ("PERFORMANCE_COUNTERS", crate::read_sources::resources::PERFORMANCE_COUNTERS.id),
        ("PERSISTENT_VERSION_STORE", crate::read_sources::resources::PERSISTENT_VERSION_STORE.id),
        ("QUERY_COMPILATION", crate::read_sources::query_store::QUERY_COMPILATION.id),
        ("QUERY_STORE", crate::read_sources::query_store::QUERY_STORE.id),
        ("SCHEDULERS", crate::read_sources::resources::SCHEDULERS.id),
        ("STATEMENT_RUNTIME_CACHE", crate::plan_capture::cache::CACHED_RUNTIME_READ_SOURCE),
        ("SUSPECT_PAGES", crate::suspect_pages::SOURCE),
        ("TASK_SPACE", crate::read_sources::activity::TASK_SPACE.id),
    ],
};

#[cfg(test)]
mod permission_tests {
    use super::*;
    #[test]
    fn permission_guidance_is_lazy_and_preserves_a_more_specific_denial() {
        let denial = || Error::new(ErrorCode::PermissionDenied, "denied");
        let generic = permission_hint(denial(), || "generic");
        assert_eq!(generic.hint.as_deref(), Some("generic"));
        let never = || -> &'static str { panic!("unexpected grant generation") };
        let specific = permission_hint(denial().with_hint("specific"), never);
        assert_eq!(specific.hint.as_deref(), Some("specific"));
        let failure = permission_hint(Error::new(ErrorCode::QueryFailed, "failure"), never);
        assert_eq!(failure.hint, None);
    }
}

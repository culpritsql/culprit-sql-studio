//! Every source Culprit reads on SQL Server, in one list. A scan reads each through [`read`], which is
//! `Coverage::read` for this driver's errors: a source that fails becomes a note, and the capabilities it delivers are
//! locked with why (a permission error says so, with the grant this login needs). A source without capabilities adds
//! detail some checks use; without it those checks say less, never something wrong.

use crate::{read_sources, rights};
use culprit_model::{Capability, Coverage, Error, ErrorCode, Source, i18n::Message};
use culprit_protocol::scan_sources::{ArchiveSources, OptionalSources, ScanSources};
pub const MANAGED_INSTANCE_RESOURCES: Source = read_sources::resources::MANAGED_INSTANCE_RESOURCES.delivering(&[]);
pub const BACKUP_HISTORY: Source = read_sources::resources::BACKUP_HISTORY.delivering(&[]);
pub const TABLE_MEMORY: Source = read_sources::resources::TABLE_MEMORY.delivering(&[]);

pub const COLUMNSTORE_ROWGROUPS: Source = read_sources::catalog::COLUMNSTORE_ROWGROUPS.delivering(&[]);

pub const FULL_TEXT_POPULATIONS: Source = read_sources::resources::FULL_TEXT_POPULATIONS.delivering(&[]);

pub const CHANGE_FEED_AVAILABILITY: Source = Source {
    name: crate::operations::change_feed::MSSQL_CHANGE_FEED_STATUS_SOURCE,
    reads: culprit_model::key!("view.change_feed.source.availability"),
    delivers: &[],
    needs: rights::OPEN,
};
pub const CHANGE_FEED_SCANS: Source = read_sources::resources::CHANGE_FEED_SCANS.delivering(&[]);
pub const CHANGE_FEED_ERRORS: Source = read_sources::resources::CHANGE_FEED_ERRORS.delivering(&[]);
pub const CDC_STATUS: Source = read_sources::resources::CDC_STATUS.delivering(&[]);
pub const CDC_SCANS: Source = read_sources::resources::CDC_SCANS.delivering(&[]);
pub const CDC_ERRORS: Source = read_sources::resources::CDC_ERRORS.delivering(&[]);
pub const AGENT_JOBS: Source = read_sources::agent_jobs::JOBS.delivering(&[]);
pub const AGENT_STEPS: Source = read_sources::agent_jobs::STEPS.delivering(&[]);
pub const AGENT_HISTORY: Source = read_sources::agent_jobs::HISTORY.delivering(&[]);
pub const AGENT_CONTEXT: Source = read_sources::agent_jobs::CONTEXT.delivering(&[]);
pub const SUSPECT_PAGES: Source = {
    let source = crate::suspect_pages::READ.source;
    Source { name: source.name, reads: source.reads, delivers: source.delivers, needs: source.needs }
};
pub const HYPERSCALE_LOG_COMPONENTS: Source = read_sources::resources::HYPERSCALE_LOG_COMPONENTS.delivering(&[]);
pub const CONFIGURED_LOG_RATES: Source = read_sources::resources::CONFIGURED_LOG_RATES.delivering(&[]);
pub use crate::operations::storage::{FILE_CAPACITY, LOG_CAPACITY};
pub const TEMP_CAPACITY: Source = read_sources::resources::TEMP_CAPACITY.delivering(&[]);
pub const SEQUENCE_CAPACITY: Source = read_sources::catalog::SEQUENCE_CAPACITY.delivering(&[]);

/// Query Store's runtime statistics, plans and waits per query, by interval.
pub use crate::query_store::{QUERY_STORE, QUERY_STORE_TIMELINE};
/// When the server started, which is when the counters in its views began.
pub const SERVER_START: Source = read_sources::catalog::SERVER_START.delivering(&[]);
/// Query Store wait categories over the selected workload window, including known zeroes.
pub const QUERY_WAITS: Source = read_sources::query_store::QUERY_WAITS.delivering(&[]);
/// sys.dm_exec_query_stats: totals per cached plan, where Query Store is off.
pub const PLAN_CACHE: Source = read_sources::query_store::PLAN_CACHE.delivering(&[Capability::PlanCache]);
/// Object generations and native creation/alteration dates; no removal history is inferred.
pub const OBJECTS: Source = read_sources::catalog::OBJECTS.delivering(&[]);
pub const TRIGGERS: Source = read_sources::catalog::TRIGGERS.delivering(&[]);
pub const PARTITIONS: Source = read_sources::catalog::PARTITIONS.delivering(&[]);
pub const RETAINED_PLANS: Source = Source {
    name: crate::plan_capture::cache::RETAINED_PLANS_SOURCE,
    reads: culprit_model::key!("provider.mssql.source.retained_plans"),
    delivers: &[],
    needs: rights::SERVER_STATE,
};
/// Row counts, sizes and heap or clustered storage per table.
pub const TABLES: Source = read_sources::catalog::TABLES.delivering(&[Capability::TableStats]);
/// Keys, sizes and sys.dm_db_index_usage_stats per index.
pub const INDEXES: Source = read_sources::catalog::INDEXES.delivering(&[Capability::IndexUsage]);
/// The counters among them, which need a right of their own. A scan has one source for both.
pub const fn index_usage() -> Source {
    read_sources::catalog::INDEX_USAGE.delivering(&[Capability::IndexUsage])
}
pub const COLUMNS: Source = read_sources::catalog::COLUMNS.delivering(&[]);
pub const DATABASE_PROPERTIES: Source = Source {
    name: crate::catalog::database_properties::DATABASE_PROPERTIES_SOURCE,
    reads: culprit_model::key!("view.database_properties.source"),
    delivers: &[],
    needs: rights::OPEN,
};
/// sys.dm_exec_connections: the sessions of this database that nothing encrypts.
pub const UNENCRYPTED_SESSIONS: Source = Source {
    name: "unencrypted-sessions",
    reads: culprit_model::key!("provider.mssql.source.unencrypted_sessions"),
    delivers: &[],
    needs: rights::STATE,
};
pub const FOREIGN_KEYS: Source = read_sources::catalog::FOREIGN_KEYS.delivering(&[]);
/// sys.server_audits and the audit specifications of the server and the database: whether they record who changes rights
/// and objects.
pub const AUDIT_TRAIL: Source = Source {
    name: culprit_model::posture::AUDIT_TRAIL_SOURCE,
    reads: culprit_model::key!("provider.mssql.source.audit_trail"),
    delivers: &[],
    needs: rights::AUDITS,
};
/// Statistics objects: when each was updated and how many rows changed since.
pub const STATISTICS: Source = read_sources::catalog::STATISTICS.delivering(&[Capability::Statistics]);
/// The optimizer's missing-index requests.
pub const MISSING_INDEXES: Source = read_sources::catalog::MISSING_INDEXES.delivering(&[Capability::MissingIndexes]);
/// Wait totals: this database's (Azure SQL Database) or the instance's.
pub const WAITS: Source = read_sources::activity::WAITS.delivering(&[Capability::WaitStats]);
/// sys.dm_db_resource_stats on Azure SQL Database: CPU, I/O, log and workers against the tier's limits.
pub const RESOURCES: Source = read_sources::resources::RESOURCES.delivering(&[Capability::ResourceUsage]);
pub const POOL_RESOURCES: Source = read_sources::resources::POOL_RESOURCES.delivering(&[]);
pub const INSTANCE_RESOURCES: Source = read_sources::resources::INSTANCE_RESOURCES.delivering(&[]);
pub const TEMPDB_METADATA_MEMORY: Source = read_sources::resources::TEMPDB_METADATA_MEMORY.delivering(&[]);
pub const MEMORY_CLERKS: Source = read_sources::resources::MEMORY_CLERKS.delivering(&[]);
pub const MEMORY_FAILURES: Source = read_sources::resources::MEMORY_FAILURES.delivering(&[]);
pub const NATIVE_FAILURES: Source = read_sources::native_failures::NATIVE_FAILURES.delivering(&[]);
/// Manual node-profile sources do not expand ordinary snapshot acquisition.
pub const CPU_NODES: Source = Source {
    name: crate::resources::numa_nodes::MSSQL_CPU_NODES_SOURCE,
    reads: culprit_model::key!("view.numa_nodes.source.cpu"),
    delivers: &[],
    needs: rights::INSTANCE_STATE,
};
pub const MEMORY_NODES: Source = Source {
    name: crate::resources::numa_nodes::MSSQL_MEMORY_NODES_SOURCE,
    reads: culprit_model::key!("view.numa_nodes.source.memory"),
    delivers: &[],
    needs: rights::INSTANCE_STATE,
};

pub const SCHEDULERS: Source = read_sources::resources::SCHEDULERS.delivering(&[]);
/// Heaps' forwarded fetches, for the index advisor.
pub const FORWARDED_FETCHES: Source = read_sources::catalog::FORWARDED_FETCHES.delivering(&[]);
/// Statements that differ only in their literals.
pub const QUERY_FAMILIES: Source = read_sources::query_store::QUERY_FAMILIES.delivering(&[]);
/// How much of the plan cache single-use plans take.
pub const PLAN_CACHE_USE: Source = read_sources::query_store::PLAN_CACHE_USE.delivering(&[]);
/// Automatic tuning's recommendations and forced plans.
pub use crate::workload_advice::capture::TUNING;
/// Database, scoped and server settings.
pub const SETTINGS: Source = read_sources::catalog::SETTINGS.delivering(&[]);
pub const DATABASE_SETTINGS: Source = read_sources::catalog::DATABASE_SETTINGS.delivering(&[]);
pub const SCOPED_SETTINGS: Source = read_sources::catalog::SCOPED_SETTINGS.delivering(&[]);
pub const SERVER_SETTINGS: Source = read_sources::catalog::SERVER_SETTINGS.delivering(&[]);
pub const POOL_GOVERNANCE_SETTINGS: Source = Source {
    name: crate::resources::pool::settings::MSSQL_POOL_SETTINGS_SOURCE,
    reads: culprit_model::key!("provider.mssql.source.pool_governance_settings"),
    delivers: &[],
    needs: rights::AZURE_STATE,
};
pub const QUERY_STORE_SETTINGS: Source = read_sources::query_store::QUERY_STORE_SETTINGS.delivering(&[]);
pub const PROCESSOR_TOPOLOGY: Source = Source {
    name: crate::resources::processor::PROCESSOR_TOPOLOGY_SOURCE,
    reads: culprit_model::key!("provider.mssql.source.processor_topology"),
    delivers: &[],
    needs: rights::BOXED_STATE,
};
pub const COMPILATION_GATEWAYS: Source = read_sources::query_store::COMPILATION_GATEWAYS.delivering(&[]);
pub const COMPILATION_QUEUE: Source = read_sources::query_store::COMPILATION_QUEUE.delivering(&[]);
/// Performance counters: batches, compiles, page life.
pub const PERFORMANCE_COUNTERS: Source = read_sources::resources::PERFORMANCE_COUNTERS.delivering(&[]);
/// The last hour's resource use on Azure SQL Database, for the health signals.
pub const RESOURCE_USE: Source = read_sources::resources::RESOURCE_USE.delivering(&[]);
/// Queries waiting for a memory grant now.
pub const PENDING_GRANTS: Source = read_sources::activity::PENDING_GRANTS.delivering(&[]);
/// Who is connected and what runs. The live view asks for it, a scan doesn't.
pub const fn sessions() -> Source {
    read_sources::activity::SESSIONS.delivering(&[Capability::Sessions])
}
pub const CURRENT_REQUEST_WORK: Source = read_sources::activity::MSSQL_CURRENT_REQUEST_WORK.delivering(&[]);
pub const CURRENT_REQUEST_MEMORY: Source = Source {
    name: culprit_model::Source::CURRENT_REQUEST_MEMORY.name,
    reads: culprit_model::key!("provider.mssql.source.current_request_memory"),
    delivers: &[],
    needs: rights::STATE,
};
pub const CACHE_ENTRY_MEMORY: Source = read_sources::query_store::CACHE_ENTRY_MEMORY.delivering(&[]);
pub const PAGE_WAIT_TARGETS: Source = read_sources::activity::PAGE_WAIT_TARGETS.delivering(&[]);
pub const TASK_SPACE: Source = read_sources::activity::TASK_SPACE.delivering(&[]);
pub const WORKER_QUEUE: Source = read_sources::activity::WORKER_QUEUE.delivering(&[]);
pub const VERSION_STORE: Source = read_sources::resources::VERSION_STORE.delivering(&[]);
pub const PERSISTENT_VERSION_STORE: Source = read_sources::resources::PERSISTENT_VERSION_STORE.delivering(&[]);

/// Signal, thread pool and memory waits, for the health signals.
pub const WAIT_TOTALS: Source = read_sources::activity::WAIT_TOTALS.delivering(&[]);
pub use crate::workload_advice::capture::FORCED_PLANS;
pub use crate::workload_advice::capture::QUERY_HINTS;
pub use crate::workload_advice::capture::TUNING_OPTIONS;
pub use crate::workload_advice::capture::TUNING_RECOMMENDATIONS;
/// Memory granted and used per cached query.
pub const GRANTS: Source = read_sources::activity::STATEMENT_GRANTS.delivering(&[]);
/// The oldest open transaction, and what it holds back.
pub const OPEN_TRANSACTIONS: Source = read_sources::activity::OPEN_TRANSACTIONS.delivering(&[]);

/// CPU, reads and waits per query beyond time (Query Store's runtime statistics).
pub const QUERY_COSTS: Source = read_sources::query_store::QUERY_COSTS.delivering(&[]);
/// This database's compilation counts and timings for retained Query Store entries.
pub const QUERY_COMPILATION: Source = read_sources::query_store::QUERY_COMPILATION.delivering(&[]);
/// Row and page lock waits, latch waits and escalations per index.
pub const INDEX_OPERATIONS: Source = Source {
    name: crate::catalog::capture::INDEX_OPERATIONS_SOURCE,
    reads: culprit_model::key!("provider.mssql.source.index_operations"),
    delivers: &[],
    needs: rights::DATABASE_STATE,
};

pub const INDEX_CONTENTION: Source = read_sources::catalog::INDEX_CONTENTION.delivering(&[]);
/// Foreign keys and CHECK constraints not trusted.
pub const CONSTRAINTS: Source = read_sources::catalog::CONSTRAINTS.delivering(&[]);
pub const CHECK_CONSTRAINTS: Source = read_sources::catalog::CHECK_CONSTRAINTS.delivering(&[]);
/// sys.dm_io_virtual_file_stats: read and write latency per file.
pub const FILE_LATENCY: Source = read_sources::resources::FILE_LATENCY.delivering(&[]);
/// Logins and connection resets, for connection churn.
pub const LOGINS: Source = read_sources::resources::LOGINS.delivering(&[]);
pub const REPLICATION: Source = read_sources::replication::REPLICATION.delivering(&[]);
pub const AVAILABILITY_GROUP_STATE: Source = read_sources::replication::AVAILABILITY_GROUP_STATE.delivering(&[]);
pub const GEO_REPLICATION_LINKS: Source = read_sources::replication::GEO_REPLICATION_LINKS.delivering(&[]);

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
    AUDIT_TRAIL,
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
    needs: rights::BOXED_STATE,
};
pub const CPU_HISTORY: Source = Source {
    name: crate::resources::processor::MSSQL_CPU_HISTORY_SOURCE,
    reads: culprit_model::key!("provider.mssql.source.cpu_history"),
    delivers: &[],
    needs: rights::BOXED_STATE,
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

/// What no read of the table has and the archive has no place for.
const OTHERS: &[&str] = &[
    crate::activity::blocking::SOURCE,
    crate::activity::blocking::statements::SOURCE,
    crate::plan_capture::cache::CACHED_RUNTIME_READ_SOURCE,
    crate::replication::MSSQL_REPLICATION_STATE_SOURCE,
    crate::replication::hyperscale::MSSQL_HYPERSCALE_REPLICAS_SOURCE,
    crate::replication::samples::MSSQL_AZURE_REPLICA_STATE_SOURCE,
    crate::resources::readable_history::MSSQL_READABLE_RESOURCE_HISTORY_SOURCE,
    crate::source_read::statement_definitions::STATEMENT_DEFINITIONS_SOURCE,
];

pub const SCAN_SOURCES: ScanSources = ScanSources {
    described: ALL,
    archive: &ARCHIVE.names::<{ ARCHIVE.count() }>(),
    others: &crate::reads::outside_archive::<{ OTHERS.len() + crate::reads::count_outside_archive(ARCHIVE) }>(
        OTHERS, ARCHIVE,
    ),
    retained_plans: Some(RETAINED_PLANS),
    query_history: Some(crate::query_store::QUERY_STORE),
    optional: OptionalSources {
        request_memory: &[CURRENT_REQUEST_MEMORY.name],
        native_failures: &[
            NATIVE_FAILURES.name,
            AGENT_JOBS.name,
            AGENT_STEPS.name,
            AGENT_HISTORY.name,
            AGENT_CONTEXT.name,
        ],
        shared_resources: &[MEMORY_CLERKS.name, SCHEDULERS.name, INSTANCE_RESOURCES.name],
        own: &[PAGE_WAIT_TARGETS.name, TASK_SPACE.name, MEMORY_FAILURES.name],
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

//! What a scan could read. A provider reads from sources: Query Store, the index usage view, pg_stat_statements,
//! performance_schema digests, the catalog… Each source either delivers a capability or doesn't, and one that fails
//! becomes a note and a locked capability with the reason and the fix, never a failed scan. Every provider keeps that
//! account with a [`Coverage`], so "what this login can see" means the same thing on every engine and checks that need
//! a missing capability are listed as locked instead of running on missing data.

use crate::error::{Error, ErrorCode};
pub use culprit_model::SourceId;
pub use culprit_model::coverage::{CollectorNote, Coverage, Source, SourceOutcome, SourceState, same_source};

/// Canonical built-in source identifiers shared between engine collectors and check evidence contracts.
/// External providers may still record custom source names.
pub mod source_id {
    pub use culprit_protocol::READABLE_SECONDARY_RECOVERY_SOURCE as READABLE_SECONDARY_RECOVERY;
    pub const CATALOG: &str = "catalog";
    pub const TABLES: &str = "tables";
    pub const INDEXES: &str = "indexes";
    pub const COLUMNS: &str = "columns";
    pub const FOREIGN_KEYS: &str = "foreign_keys";
    pub const STATISTICS: &str = "statistics";
    pub const SIZES: &str = "sizes";
    pub const TABLE_STORAGE: &str = "table storage";
    pub const CONSTRAINTS: &str = "constraints";
    pub const CHECK_CONSTRAINTS: &str = "check_constraints";
    pub const OBJECTS: &str = "objects";
    pub const TRIGGERS: &str = "triggers";
    pub const PARTITIONS: &str = "partitions";
    pub const RETAINED_PLANS: &str = "retained_plans";
    pub const TIMESCALE_HYPERTABLES: &str = "timescale-hypertables";
    pub const TIMESCALE_CHUNKS: &str = "timescale-chunks";
    pub const TIMESCALE_INDEXES: &str = "timescale-indexes";
    pub const DOCDB_EPOCHS: &str = "docdb-counter-epochs";
    pub const DOCDB_INDEX_USAGE: &str = "docdb-index-usage";
    pub const DOCDB_PLAN_HISTORY: &str = "docdb-plan-history";
    pub const DOCDB_ACTIVITY_HISTORY: &str = "docdb-activity-history";
    pub const DOCDB_TERMINATIONS: &str = "docdb-terminations";
    pub const DOCDB_NODE_RESOURCES: &str = "docdb-node-resources";

    pub use culprit_clickhouse_knowledge::reads::source_id::{
        CLICKHOUSE_ACTIVITY_MINUTES, CLICKHOUSE_ASYNC_INSERTS, CLICKHOUSE_DISK_SPACE,
        CLICKHOUSE_DISTRIBUTED_REGRESSIONS, CLICKHOUSE_DISTRIBUTION_QUEUE, CLICKHOUSE_EXECUTION, CLICKHOUSE_FAILURES,
        CLICKHOUSE_LIVE, CLICKHOUSE_MERGES, CLICKHOUSE_MUTATIONS, CLICKHOUSE_NODE_MINUTES, CLICKHOUSE_PART_HISTORY,
        CLICKHOUSE_PART_MINUTES, CLICKHOUSE_PARTS, CLICKHOUSE_QUERY_FAMILIES, CLICKHOUSE_QUERY_METRICS,
        CLICKHOUSE_REPLICAS, CLICKHOUSE_REPLICATION_QUEUE, CLICKHOUSE_TIMELINE, CLICKHOUSE_VIEW_EVENTS,
        CLICKHOUSE_WORKER_EXECUTIONS,
    };

    pub const WORKLOAD: &str = "workload";
    pub const QUERY_STORE: &str = "query_store";
    pub const QUERY_WAITS: &str = "query_waits";
    pub const PLAN_CACHE: &str = "plan_cache";
    pub const QUERY_LOG: &str = culprit_model::Source::QUERY_LOG.name;
    pub const QUERY_COSTS: &str = "query costs";
    pub const QUERY_COMPILATION: &str = "query compilation";
    pub const QUERY_ERRORS: &str = "query errors";
    pub const QUERY_FAMILIES: &str = "query_families";
    pub const PLAN_CACHE_USE: &str = "plan cache use";
    pub const HISTOGRAMS: &str = "histograms";

    pub const MISSING_INDEXES: &str = "missing_indexes";
    pub const FORWARDED_FETCHES: &str = "forwarded_fetches";
    pub const TUNING: &str = "tuning";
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
    pub const INDEX_OPERATIONS: &str = "index operations";
    pub const INDEX_CONTENTION: &str = "index contention";
    pub const LIVE_LOCKS: &str = "live_locks";
    pub const METADATA_LOCKS: &str = "metadata_locks";

    pub const SETTINGS: &str = "settings";
    pub const DATABASE_SETTINGS: &str = "database settings";
    pub const SCOPED_SETTINGS: &str = "database scoped settings";
    pub const SERVER_SETTINGS: &str = "server settings";
    pub const QUERY_STORE_SETTINGS: &str = "query store settings";
    pub const ADVICE_SETTINGS: &str = "advice settings";
    pub const SERVER_VARIABLES: &str = "server variables";
    pub const WAITS: &str = "waits";
    pub const WAIT_TOTALS: &str = "wait totals";
    pub const GLOBAL_STATUS: &str = "global status";
    pub const PROCESSOR_TOPOLOGY: &str = culprit_mssql::resources::processor::PROCESSOR_TOPOLOGY_SOURCE;
    pub const BACKUP_HISTORY: &str = culprit_mssql::read_sources::resources::BACKUP_HISTORY.id;
    pub const CONFIGURED_LOG_RATES: &str = culprit_mssql::read_sources::resources::CONFIGURED_LOG_RATES.id;
    pub const HYPERSCALE_LOG_COMPONENTS: &str = culprit_mssql::read_sources::resources::HYPERSCALE_LOG_COMPONENTS.id;
    pub const MEMORY_CLERKS: &str = culprit_mssql::read_sources::resources::MEMORY_CLERKS.id;
    pub const TEMPDB_METADATA_MEMORY: &str = "tempdb metadata memory";
    pub const MEMORY_FAILURES: &str = culprit_mssql::read_sources::resources::MEMORY_FAILURES.id;
    pub const NATIVE_FAILURES: &str = "native failures";
    pub const SCHEDULERS: &str = culprit_mssql::read_sources::resources::SCHEDULERS.id;
    pub const SHARED_MEMORY_ALLOCATIONS: &str = "shared memory allocations";
    pub const SHARED_RESOURCE_DETAILS: &str = culprit_model::Source::SHARED_RESOURCE_DETAILS.name;
    pub const CURRENT_REQUEST_MEMORY: &str = culprit_model::Source::CURRENT_REQUEST_MEMORY.name;
    pub const CURRENT_REQUEST_WORK: &str = "mysql-current-request-work";
    pub const MSSQL_CURRENT_REQUEST_WORK: &str = "mssql-current-request-work";
    pub const CURRENT_EXECUTION_PROFILE: &str =
        culprit_mssql::request_work::execution_profile::CURRENT_EXECUTION_PROFILE_SOURCE;
    pub const CACHE_ENTRY_MEMORY: &str = "cache entry memory";
    pub const SESSION_MEMORY: &str = culprit_mysql_knowledge::reads::sources::SESSION_MEMORY.name;
    pub const PAGE_WAIT_TARGETS: &str = "page wait targets";
    pub const TASK_SPACE: &str = "task space";
    pub const PERFORMANCE_COUNTERS: &str = "performance counters";
    pub const DATABASE_STATS: &str = "database statistics";
    pub const RESOURCES: &str = "resources";
    pub const POOL_RESOURCES: &str = "pool resources";
    pub const RESOURCE_USE: &str = "resource use";
    pub const CHECKPOINTS: &str = "checkpoints";
    pub const OPEN_TRANSACTIONS: &str = "open transactions";
    pub const CLEANUP_SLOTS: &str = "cleanup slots";
    pub const CLEANUP_PREPARED: &str = "cleanup prepared";
    pub const PENDING_GRANTS: &str = "memory grants";
    pub const WORKER_QUEUE: &str = culprit_mssql::read_sources::activity::WORKER_QUEUE.id;
    pub const COMPILATION_QUEUE: &str = "compilation queue";
    pub const COMPILATION_GATEWAYS: &str = "compilation gateways";
    pub const VERSION_STORE: &str = "version store";
    pub const PERSISTENT_VERSION_STORE: &str = "persistent version store";
    pub const TUNING_OPTIONS: &str = "automatic tuning options";
    pub const TUNING_RECOMMENDATIONS: &str = "tuning recommendations";
    pub const FORCED_PLANS: &str = "forced plans";
    pub const QUERY_HINTS: &str = "query hints";
    pub const GRANTS: &str = "memory grants per query";
    pub const FILE_LATENCY: &str = culprit_mssql::read_sources::resources::FILE_LATENCY.id;
    pub const SESSIONS: &str = "sessions";
    pub const CONNECTIONS: &str = "connections";
    pub const LOGINS: &str = "logins";
    pub const REPLICATION: &str = "replication";
    pub const MSSQL_AVAILABILITY_GROUP_STATE: &str = "availability-group-state";
    pub const MSSQL_GEO_REPLICATION_LINKS: &str = "geo-replication-links";
    pub const SIGNALS: &str = "signals";

    pub const LOG_CAPACITY: &str = "log_capacity";
    pub const FILE_CAPACITY: &str = "file_capacity";
    pub const TEMP_CAPACITY: &str = culprit_mssql::read_sources::resources::TEMP_CAPACITY.id;
    pub const SUSPECT_PAGES: &str = "suspect_pages";
    pub const SEQUENCE_CAPACITY: &str = "sequence_capacity";
    pub const MULTIXACTS: &str = "multixacts";
    pub const ARCHIVER: &str = "archiver";
    pub const SUBSCRIPTION_ERRORS: &str = "subscription_errors";
    pub const STANDBY_CONFLICTS: &str = "standby_conflicts";
    pub const REDO_PRESSURE: &str = "redo_pressure";
    pub const CLUSTER_HEALTH: &str = culprit_mysql_knowledge::reads::sources::CLUSTER_HEALTH.name;
    pub const WAL_FILE: &str = "wal_file";
    pub const DEADLOCKS: &str = "deadlocks";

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
            ("CURRENT_REQUEST_MEMORY", CURRENT_REQUEST_MEMORY),
            ("SESSION_MEMORY", SESSION_MEMORY),
            ("PAGE_WAIT_TARGETS", PAGE_WAIT_TARGETS),
            ("TASK_SPACE", TASK_SPACE),
            ("QUERY_COMPILATION", QUERY_COMPILATION),
            ("COMPILATION_GATEWAYS", COMPILATION_GATEWAYS),
            ("OPEN_TRANSACTIONS", OPEN_TRANSACTIONS),
            ("PERSISTENT_VERSION_STORE", PERSISTENT_VERSION_STORE),
            ("STATEMENT_RUNTIME_CACHE", crate::telemetry::CACHED_RUNTIME_READ_SOURCE),
            ("INSTANCE_RESOURCES", INSTANCE_RESOURCES),
            ("DATABASE_PROPERTIES", crate::telemetry::DATABASE_PROPERTIES_SOURCE),
            ("HYPERSCALE_LOG_COMPONENTS", crate::telemetry::HYPERSCALE_LOG_COMPONENTS_SOURCE),
            ("CONFIGURED_LOG_RATES", crate::telemetry::CONFIGURED_LOG_RATES_SOURCE),
            ("MSSQL_CPU_NODES", crate::telemetry::MSSQL_CPU_NODES_SOURCE),
            ("MSSQL_MEMORY_NODES", crate::telemetry::MSSQL_MEMORY_NODES_SOURCE),
            ("MSSQL_AGENT_JOBS", MSSQL_AGENT_JOBS),
            ("MSSQL_AGENT_STEPS", MSSQL_AGENT_STEPS),
            ("MSSQL_AGENT_HISTORY", MSSQL_AGENT_HISTORY),
            ("MSSQL_AGENT_CONTEXT", MSSQL_AGENT_CONTEXT),
            ("MYSQL_SCHEDULED_EVENTS", crate::telemetry::MYSQL_SCHEDULED_EVENTS_SOURCE),
            ("TIMESCALE_JOBS", crate::telemetry::TIMESCALE_JOBS_SOURCE),
            ("TIMESCALE_JOB_RUNS", crate::telemetry::TIMESCALE_JOB_RUNS_SOURCE),
            ("TIMESCALE_CONTINUOUS_AGGREGATES", crate::telemetry::TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE),
            ("MSSQL_CDC_STATUS", crate::telemetry::MSSQL_CDC_STATUS_SOURCE),
            ("MSSQL_CDC_SCANS", crate::telemetry::MSSQL_CDC_SCANS_SOURCE),
            ("MSSQL_CDC_ERRORS", crate::telemetry::MSSQL_CDC_ERRORS_SOURCE),
            ("MSSQL_CHANGE_FEED_STATUS", crate::telemetry::MSSQL_CHANGE_FEED_STATUS_SOURCE),
            ("MSSQL_CHANGE_FEED_SCANS", crate::telemetry::MSSQL_CHANGE_FEED_SCANS_SOURCE),
            ("MSSQL_CHANGE_FEED_ERRORS", crate::telemetry::MSSQL_CHANGE_FEED_ERRORS_SOURCE),
            ("QUERY_STORE", QUERY_STORE),
            ("MSSQL_CPU_POOLS", crate::telemetry::MSSQL_CPU_POOLS_SOURCE),
            ("MSSQL_CPU_HISTORY", crate::telemetry::MSSQL_CPU_HISTORY_SOURCE),
            ("MARIADB_GALERA", crate::telemetry::MARIADB_GALERA_SOURCE),
            ("CLICKHOUSE_TIMELINE", CLICKHOUSE_TIMELINE),
            ("CLICKHOUSE_LIVE", CLICKHOUSE_LIVE),
            ("CLICKHOUSE_VIEW_EVENTS", CLICKHOUSE_VIEW_EVENTS),
            ("CLICKHOUSE_WORKER_EXECUTIONS", CLICKHOUSE_WORKER_EXECUTIONS),
            ("CLICKHOUSE_EXECUTION_PRESSURE", crate::telemetry::CLICKHOUSE_PRESSURE_SOURCE),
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
            ("CLICKHOUSE_PLAN_COMPARISON", crate::telemetry::CLICKHOUSE_PLAN_COMPARISON_SOURCE),
            ("CLICKHOUSE_PART_RETENTION", crate::telemetry::CLICKHOUSE_PART_RETENTION_SOURCE),
            ("CLICKHOUSE_PART_HISTORY", CLICKHOUSE_PART_HISTORY),
            ("CLICKHOUSE_ASYNC_INSERTS", CLICKHOUSE_ASYNC_INSERTS),
            ("CLICKHOUSE_WORKER_POOL_WINDOW", crate::telemetry::CLICKHOUSE_WORKER_POOL_SOURCE),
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
        crate::telemetry::TIMESCALE_JOBS_SOURCE,
        crate::telemetry::TIMESCALE_JOB_RUNS_SOURCE,
        crate::telemetry::TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE,
        crate::telemetry::MYSQL_SCHEDULED_EVENTS_SOURCE,
        crate::telemetry::MYSQL_GROUP_REPLICATION_SOURCE,
        MSSQL_AGENT_JOBS,
        MSSQL_AGENT_STEPS,
        MSSQL_AGENT_HISTORY,
        MSSQL_AGENT_CONTEXT,
        BACKUP_HISTORY,
        TABLE_MEMORY,
        COLUMNSTORE_ROWGROUPS,
        FULL_TEXT_POPULATIONS,
        crate::telemetry::MSSQL_CHANGE_FEED_STATUS_SOURCE,
        CHANGE_FEED_SCANS,
        CHANGE_FEED_ERRORS,
        CDC_STATUS,
        CDC_SCANS,
        CDC_ERRORS,
        crate::telemetry::MSSQL_MANAGED_INSTANCE_RESOURCES_SOURCE,
        crate::telemetry::MSSQL_CPU_NODES_SOURCE,
        crate::telemetry::MSSQL_MEMORY_NODES_SOURCE,
        crate::telemetry::MSSQL_POOL_SETTINGS_SOURCE,
        INSTANCE_RESOURCES,
        crate::telemetry::MSSQL_CPU_POOLS_SOURCE,
        crate::telemetry::MSSQL_CPU_HISTORY_SOURCE,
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
        crate::telemetry::DATABASE_PROPERTIES_SOURCE,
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
        crate::POSTURE_SOURCE,
        crate::telemetry::CACHED_RUNTIME_READ_SOURCE,
        MSSQL_AVAILABILITY_GROUP_STATE,
        MSSQL_GEO_REPLICATION_LINKS,
        crate::telemetry::MARIADB_GALERA_SOURCE,
        CLICKHOUSE_TIMELINE,
        CLICKHOUSE_QUERY_FAMILIES,
        CLICKHOUSE_LIVE,
        CLICKHOUSE_VIEW_EVENTS,
        CLICKHOUSE_WORKER_EXECUTIONS,
        crate::telemetry::CLICKHOUSE_PRESSURE_SOURCE,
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
        crate::telemetry::CLICKHOUSE_PLAN_COMPARISON_SOURCE,
        crate::telemetry::CLICKHOUSE_PART_RETENTION_SOURCE,
        CLICKHOUSE_PART_HISTORY,
        CLICKHOUSE_ASYNC_INSERTS,
        crate::telemetry::CLICKHOUSE_WORKER_POOL_SOURCE,
        CLICKHOUSE_NODE_MINUTES,
        CLICKHOUSE_ACTIVITY_MINUTES,
        CLICKHOUSE_DISK_SPACE,
        CLICKHOUSE_PART_MINUTES,
    ];

    /// Coverage that the framework can add independently of the source engine.
    pub const ARCHIVE_FRAMEWORK_SOURCES: [&str; 2] = [QUERY_LOG, SHARED_RESOURCE_DETAILS];

    macro_rules! archive_sources {
        ($($source:expr),* $(,)?) => {{
            const OWNED: &[&str] = &[$($source),*];
            const COUNT: usize = OWNED.len() + $crate::source_id::ARCHIVE_FRAMEWORK_SOURCES.len();
            const SOURCES: [&str; COUNT] = $crate::source_id::ordered_archive_sources(OWNED);
            &SOURCES
        }};
    }
    pub(crate) use archive_sources;

    /// Preserve canonical source order when adding framework sources to an owner's declaration.
    pub(crate) const fn ordered_archive_sources<const N: usize>(owned: &[&'static str]) -> [&'static str; N] {
        let mut sources = [""; N];
        let mut index = 0;
        let mut next = 0;
        while index < ALL.len() {
            let source = ALL[index];
            if contains_id(owned, source) || contains_id(&ARCHIVE_FRAMEWORK_SOURCES, source) {
                sources[next] = source;
                next += 1;
            }
            index += 1;
        }
        assert!(next == N, "archive sources must be distinct canonical IDs");
        sources
    }

    const fn contains_id(sources: &[&str], source: &str) -> bool {
        let mut index = 0;
        while index < sources.len() {
            if same_id(sources[index].as_bytes(), source.as_bytes()) {
                return true;
            }
            index += 1;
        }
        false
    }

    const fn same_id(left: &[u8], right: &[u8]) -> bool {
        if left.len() != right.len() {
            return false;
        }
        let mut index = 0;
        while index < left.len() {
            if left[index] != right[index] {
                return false;
            }
            index += 1;
        }
        true
    }
}

impl crate::SnapshotDraft {
    /// Withheld or uninterpretable evidence remains an explicit gap rather than an empty successful read.
    pub fn record_unavailable_evidence(&mut self, source_id: &str, message: crate::i18n::Message) {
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

/// Attach portable coverage to a Core snapshot and record unavailable native opt-ins.
pub trait CoverageExt {
    fn append_to(self, snapshot: &mut crate::SnapshotDraft);
    fn shared_resource_details_unavailable_in(&mut self, engine_label: &str);
    fn request_memory_unavailable_in(&mut self, engine_label: &str);
}

impl CoverageExt for Coverage {
    fn append_to(self, snapshot: &mut crate::SnapshotDraft) {
        self.apply_to(&mut snapshot.server, &mut snapshot.notes, &mut snapshot.sources);
    }

    /// A requested profile with no native implementation is unavailable, never healthy absence or a failed scan.
    fn shared_resource_details_unavailable_in(&mut self, engine_label: &str) {
        self.source_failed(
            &Source::SHARED_RESOURCE_DETAILS,
            &Error::new(
                ErrorCode::Unsupported,
                crate::message!("provider.shared_resources.unsupported", engine = engine_label),
            ),
        );
    }
    /// Native per-request memory is a capability; an unsupported explicit request never becomes a measured zero.
    fn request_memory_unavailable_in(&mut self, engine_label: &str) {
        self.source_failed(
            &Source::CURRENT_REQUEST_MEMORY,
            &Error::new(
                ErrorCode::Unsupported,
                crate::message!("provider.request_memory.unsupported", engine = engine_label),
            ),
        );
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
                .map(|_| crate::t!("pipeline.note.runtime_population_observed"))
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
    use super::{
        CollectorNote, Coverage, CoverageExt, Error, ErrorCode, Source, SourceId, SourceOutcome, SourceState,
        same_source, source_id,
    };
    use crate::{Capability, MissingCapability};

    #[test]
    fn database_detail_is_absent_from_shared_shapes_and_dropped_on_clone() {
        use crate::error::{DatabaseCode, DatabaseFailure, local_operation_error_detail};

        const MARKER: &str = "private-driver-canary";
        let error = Error::database(ErrorCode::QueryFailed, DatabaseFailure::Syntax, DatabaseCode::sql_state("42601"))
            .attach_native_detail(MARKER.into());
        assert!(local_operation_error_detail(&error).unwrap().contains(MARKER));
        assert!(local_operation_error_detail(&error.clone()).is_none());
        assert!(!format!("{error:?}").contains(MARKER));
        assert!(!serde_json::to_string(&error).unwrap().contains(MARKER));
        let mut coverage = crate::Coverage::default();
        assert!(coverage.read::<()>(&crate::Source::QUERY_LOG, Err(error)).is_none());
        let outcomes = coverage.outcomes();
        let (_, missing, notes) = coverage.finish();
        let saved = serde_json::to_string(&(outcomes, missing, notes)).unwrap();
        assert!(saved.contains("42601"));
        assert!(!saved.contains(MARKER));
    }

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
                    .and_then(crate::LocalizedText::source)
                    .is_some_and(crate::i18n::Message::is_translatable)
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
        coverage.request_memory_unavailable_in(crate::engine_ids::POSTGRES.as_ref());
        let outcomes = coverage.outcomes();
        assert_eq!(outcomes.len(), 1);
        assert_eq!(outcomes[0].source, source_id::CURRENT_REQUEST_MEMORY);
        assert_eq!(outcomes[0].state, SourceState::Unavailable);
        assert!(
            outcomes[0]
                .reason
                .as_ref()
                .and_then(crate::LocalizedText::source)
                .is_some_and(crate::i18n::Message::is_translatable)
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
    fn merging_collection_parts_preserves_the_first_structured_repair() {
        let mut first = Coverage::default();
        first.missing_capability(MissingCapability::sql(
            Capability::QueryStore,
            "Une explication.",
            "ALTER DATABASE CURRENT SET QUERY_STORE = ON;",
        ));
        let mut later = Coverage::default();
        later.lacking(Capability::QueryStore, "Another diagnosis", None);
        let mut combined = Coverage::default();
        combined.merge(first);
        combined.merge(later);
        let (_, missing, _) = combined.finish();
        assert_eq!(missing[0].reason.text(), "Une explication.");
        assert_eq!(missing[0].action.as_ref().unwrap().sql, "ALTER DATABASE CURRENT SET QUERY_STORE = ON;");
    }

    #[test]
    fn partial_table_notes_and_merged_reasons_render_from_their_recorded_arguments() {
        use crate::i18n::scope;
        let first = crate::message!(
            "provider.sqlite.catalog.columns_unavailable",
            table = "docs",
            error = "no such module: fts9"
        );
        let second = crate::message!("provider.sqlite.settings.partial");
        let mut coverage = Coverage::default();
        scope("fr", || {
            coverage.partial_table(&INDEXES, "main.docs", first.clone());
            let mut later = Coverage::default();
            later.partial(&INDEXES, second.clone());
            coverage.merge(later);
            coverage.completed(&INDEXES, 5);
        });
        let outcomes = coverage.outcomes();
        let (_, _, notes) = coverage.finish();
        for language in ["en", "de", "fr", "es"] {
            scope(language, || {
                let mut outcome = outcomes[0].clone();
                outcome.refresh_language();
                assert_eq!(outcome.state, SourceState::Partial);
                assert_eq!(outcome.reason_text(), Some(format!("{} {}", first.render(), second.render()).as_str()));
                let mut note = notes[0].clone();
                note.refresh_language();
                assert_eq!(note.message.text(), first.render());
                assert_eq!(note.table.as_deref(), Some("main.docs"));
            });
        }
    }

    #[test]
    fn source_failures_keep_catalog_errors_and_hints_for_the_reader() {
        use crate::i18n::{MessageValue, scope};
        let message = crate::message!("provider.mysql.workload.digests_full", time = MessageValue::Duration(1500.0));
        let hint = crate::message!("provider.sqlite.error.interrupted.hint");
        let mut coverage = Coverage::with(vec![Capability::IndexUsage], vec![]);
        scope("fr", || {
            let error = Error::internal(message.clone()).with_hint(hint.clone());
            let json = serde_json::to_value(&error).unwrap();
            assert_eq!(json.as_object().unwrap().len(), 3, "catalog references stay out of the error wire format");
            coverage.source_failed(&INDEXES, &error);
        });
        let mut outcomes = coverage.outcomes();
        let (have, mut missing, mut notes) = coverage.finish();
        assert!(!have.contains(&Capability::IndexUsage));
        for language in ["en", "de", "fr", "es"] {
            scope(language, || {
                outcomes[0].refresh_language();
                notes[0].refresh_language();
                assert_eq!(outcomes[0].reason_text(), Some(message.render().as_str()));
                assert_eq!(notes[0].message.text(), message.render());
                for missing in &mut missing {
                    missing.render_messages();
                    assert_eq!(missing.fix.as_ref().map(crate::LocalizedText::text), Some(hint.render().as_str()));
                    assert!(missing.reason.text().contains(&message.render()));
                }
            });
        }
    }

    #[test]
    fn empty_success_and_failure_have_different_outcomes() {
        let mut c = Coverage::default();
        assert_eq!(c.read_rows::<u8>(&INDEXES, Ok(vec![])), Some(vec![]));
        assert_eq!(c.outcomes()[0].state, SourceState::Empty);
        c.note(INDEXES.name, "This source has no visible rows.");
        assert_eq!(c.outcomes()[0].state, SourceState::Empty);
        c.source_failed(&INDEXES, &Error::internal("timeout"));
        assert_eq!(c.outcomes()[0].state, SourceState::Partial);
        c.completed(&INDEXES, 5);
        assert_eq!(c.outcomes()[0].state, SourceState::Partial, "a later successful part must not clear the failure");
    }

    #[test]
    fn parallel_source_parts_merge_conservatively_in_either_order() {
        for reverse in [false, true] {
            let mut a = Coverage::default();
            a.read_rows(&INDEXES, Ok(vec![1]));
            let mut b = Coverage::default();
            b.source_failed(&INDEXES, &Error::internal("timeout"));
            let combined = if reverse {
                b.merge(a);
                b
            } else {
                a.merge(b);
                a
            };
            assert_eq!(combined.outcomes().len(), 1);
            assert_eq!(combined.outcomes()[0].state, SourceState::Partial);
            assert_eq!(combined.outcomes()[0].reason_text(), Some("timeout"));
        }
    }

    #[test]
    fn configuration_can_establish_inapplicability_but_a_failure_cannot() {
        let mut c = Coverage::default();
        c.read(&INDEXES, Ok(false));
        c.not_applicable(&INDEXES, "Feature disabled");
        assert_eq!(c.outcomes()[0].state, SourceState::NotApplicable);
        let mut failed = Coverage::default();
        failed.source_failed(&INDEXES, &Error::internal("permission denied"));
        failed.not_applicable(&INDEXES, "Feature disabled");
        assert_eq!(failed.outcomes()[0].state, SourceState::Partial);
    }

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

    // One rule for every engine: a source that fails is a note and its capabilities locked with why, even ones the
    // probe expected, and the scan goes on.
    #[test]
    fn a_failed_source_is_a_note_and_its_capabilities_locked() {
        let mut c = Coverage::with(vec![Capability::IndexUsage], Vec::new());
        let read: Option<Vec<u8>> = c.read(&INDEXES, Err(Error::internal("statement timeout")));
        assert!(read.is_none());
        assert_eq!(c.read(&INDEXES, Ok(3)), Some(3));
        let (have, missing, notes) = c.finish();
        assert!(have.is_empty());
        assert_eq!(missing.len(), 2);
        assert_eq!(missing[0].reason.text(), "Reading index statistics failed: statement timeout");
        assert_eq!(notes.len(), 1);
        // Denied: the login lacks the permission, and the grant is the fix.
        let denied = Error::new(ErrorCode::PermissionDenied, "permission denied for pg_stat_user_indexes")
            .with_hint("GRANT pg_read_all_stats TO app;");
        let mut c = Coverage::default();
        c.source_failed(&INDEXES, &denied);
        let (_, missing, _) = c.finish();
        assert_eq!(missing[0].reason.text(), "This login lacks the permission to read index statistics.");
        assert_eq!(missing[0].fix.as_ref().map(crate::LocalizedText::text), Some("GRANT pg_read_all_stats TO app;"));
    }

    #[test]
    fn a_capability_the_probe_expected_can_be_lost() {
        let mut c = Coverage::with(vec![Capability::TableStats, Capability::IndexUsage], Vec::new());
        c.lost(Capability::IndexUsage, "Reading it failed: timeout", None);
        let (have, missing, _) = c.finish();
        assert_eq!(have, vec![Capability::TableStats]);
        assert_eq!(missing[0].capability, Capability::IndexUsage);
    }

    #[test]
    fn a_failed_source_locks_its_capability_unless_another_delivered_it() {
        let mut workload = Coverage::default();
        workload.delivered(Capability::QueryStore);
        let mut schema = Coverage::default();
        let denied = Error::new(ErrorCode::PermissionDenied, "VIEW DATABASE STATE permission denied");
        schema.failed("index usage", Capability::IndexUsage, &denied, Some("GRANT VIEW DATABASE STATE TO app;".into()));
        schema.failed("query store", Capability::QueryStore, &Error::internal("timeout"), None);
        workload.merge(schema);
        let (have, missing, notes) = workload.finish();
        assert_eq!(have, vec![Capability::QueryStore]);
        assert_eq!(missing.len(), 1);
        assert_eq!(missing[0].capability, Capability::IndexUsage);
        assert_eq!(missing[0].reason.text(), "This login lacks the permission to read it.");
        assert_eq!(missing[0].fix.as_ref().map(crate::LocalizedText::text), Some("GRANT VIEW DATABASE STATE TO app;"));
        assert_eq!(notes.len(), 2);
    }
}

#[cfg(test)]
mod workload_tests;

#[cfg(test)]
mod localized_reason_tests {
    use super::{
        CollectorNote, Coverage, CoverageExt, Error, ErrorCode, Source, SourceId, SourceOutcome, SourceState,
        same_source, source_id,
    };

    #[test]
    fn mixed_native_and_catalog_reasons_merge_without_losing_authority_or_changing_state() {
        let source = Source { name: "mixed-test", reads: "test", delivers: &[] };
        let message = crate::message!("view.indexed_views.sharing_withheld");
        let mut coverage = Coverage::default();
        coverage.recorded(&source, SourceState::Collected, Some("native <raw> context".into()));
        coverage.recorded_message(&source, SourceState::Unavailable, message.clone());
        let original = coverage.outcomes().remove(0);
        assert_eq!(original.state, SourceState::Partial);
        let encoded = serde_json::to_vec(&original).unwrap();
        let mut restored: SourceOutcome = crate::i18n::scope("fr", || serde_json::from_slice(&encoded).unwrap());
        assert_eq!(serde_json::to_vec(&restored).unwrap(), encoded);
        crate::i18n::scope("fr", || restored.refresh_language());
        assert_eq!(restored.state, SourceState::Partial);
        assert_eq!(restored.source, original.source);
        assert_eq!(
            restored.reason_text(),
            Some(format!("native <raw> context {}", crate::i18n::scope("fr", || message.render())).as_str())
        );
        assert_ne!(restored.reason_text(), original.reason_text());
    }

    #[test]
    fn saved_reasons_reject_a_stale_independent_message_field_even_when_reason_is_null() {
        let raw = serde_json::json!({
            "source": "indexes", "state": "unavailable", "reason": null,
            "reason_message": { "kind": "catalog", "key": "view.indexed_views.sharing_withheld", "arguments": {} }
        });
        assert!(serde_json::from_value::<SourceOutcome>(raw).is_err());
    }
}

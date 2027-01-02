//! Source names and capabilities at the interactive scan boundary.

use super::{CHECKED, capture::recipes::rights};
use culprit_model::{Capability, Source};
use culprit_protocol::{
    declared_reads::{count_with_checked, with_checked},
    scan_sources::{ArchiveSources, OptionalSources, ScanSources},
};

pub const CURRENT_REQUEST_WORK: Source = Source {
    name: "mysql-current-request-work",
    reads: culprit_model::catalog_key!("provider.mysql.source.current_request_work"),
    delivers: &[],
    needs: rights::RUNNING_STATEMENT,
};
pub const SESSION_MEMORY: Source = Source {
    name: "session memory",
    reads: culprit_model::catalog_key!("provider.mysql.source.session_memory"),
    delivers: &[],
    needs: rights::INSTRUMENTS,
};
pub const NATIVE_FAILURES: Source = Source {
    name: culprit_model::coverage::sources::NATIVE_FAILURES,
    reads: culprit_model::catalog_key!("provider.mysql.source.native_failures"),
    delivers: &[],
    needs: rights::INSTRUMENTS,
};
pub const LIVE_LOCKS: Source = Source {
    name: "live_locks",
    reads: culprit_model::catalog_key!("provider.mysql.source.live_locks"),
    delivers: &[],
    needs: rights::EVERY_SESSION,
};
pub const METADATA_LOCKS: Source = Source {
    name: "metadata_locks",
    reads: culprit_model::catalog_key!("provider.mysql.source.metadata_locks"),
    delivers: &[],
    needs: rights::INSTRUMENTS,
};
pub const REDO_PRESSURE: Source = Source {
    name: "redo_pressure",
    reads: culprit_model::catalog_key!("provider.mysql.source.redo_pressure"),
    delivers: &[],
    needs: rights::PROCESS,
};
pub const SCHEDULED_EVENTS: Source = Source {
    name: crate::jobs::SOURCE,
    reads: culprit_model::catalog_key!("provider.mysql.source.scheduled_events"),
    delivers: &[],
    needs: rights::EVENTS,
};
pub const CLUSTER_HEALTH: Source = Source {
    name: "cluster_health",
    reads: culprit_model::catalog_key!("provider.mysql.source.cluster_health"),
    delivers: &[],
    needs: rights::OPEN,
};
pub const SEQUENCE_CAPACITY: Source = Source {
    name: culprit_model::coverage::sources::SEQUENCE_CAPACITY,
    reads: culprit_model::catalog_key!("provider.mysql.source.sequence_capacity"),
    delivers: &[],
    needs: rights::TABLES,
};

/// performance_schema's statement digests (or the slow query log table): runs, time, rows per statement.
pub const STATEMENTS: Source = Source {
    name: culprit_model::coverage::sources::WORKLOAD,
    reads: culprit_model::catalog_key!("provider.mysql.source.statements"),
    delivers: &[Capability::PerformanceSchema, Capability::QueryPlans],
    needs: rights::INSTRUMENTS,
};
/// information_schema.TABLES and the engine's statistics: rows, sizes, writes.
pub const TABLES: Source = Source {
    name: culprit_model::coverage::sources::TABLES,
    reads: culprit_model::catalog_key!("provider.mysql.source.tables"),
    delivers: &[Capability::TableStats],
    needs: rights::TABLES,
};
/// performance_schema's I/O summary per table: rows inserted, updated and deleted.
pub const TABLE_WRITES: Source = Source {
    name: culprit_model::coverage::sources::TABLE_WRITES,
    reads: culprit_model::catalog_key!("provider.mysql.source.table_writes"),
    delivers: &[],
    needs: rights::INSTRUMENTS,
};
/// performance_schema's I/O summary per index, for no index: rows read by full table scans.
pub const FULL_SCANS: Source = Source {
    name: "full-scans",
    reads: culprit_model::catalog_key!("provider.mysql.source.full_scans"),
    delivers: &[],
    needs: rights::INSTRUMENTS,
};
/// mysql.innodb_table_stats and innodb_index_stats: when a table was last analyzed, and the size of each index. Many
/// logins can't read them.
pub const INNODB_STATISTICS: Source = Source {
    name: "innodb-statistics",
    reads: culprit_model::catalog_key!("provider.mysql.source.innodb_statistics"),
    delivers: &[],
    needs: rights::STORED_STATISTICS,
};
pub const COLUMNS: Source = Source {
    name: culprit_model::coverage::sources::COLUMNS,
    reads: culprit_model::catalog_key!("provider.mysql.source.columns"),
    delivers: &[],
    needs: rights::TABLES,
};
/// information_schema.STATISTICS with performance_schema's (or userstat's) index usage.
pub const INDEXES: Source = Source {
    name: culprit_model::coverage::sources::INDEXES,
    reads: culprit_model::catalog_key!("provider.mysql.source.indexes"),
    delivers: &[Capability::IndexUsage],
    needs: rights::TABLES,
};
pub const FOREIGN_KEYS: Source = Source {
    name: culprit_model::coverage::sources::FOREIGN_KEYS,
    reads: culprit_model::catalog_key!("provider.mysql.source.foreign_keys"),
    delivers: &[],
    needs: rights::FOREIGN_KEYS,
};
/// Global variables: the settings checks read.
pub const SETTINGS: Source = Source {
    name: culprit_model::coverage::sources::SETTINGS,
    reads: culprit_model::catalog_key!("provider.mysql.source.settings"),
    delivers: &[],
    needs: rights::OPEN,
};
/// performance_schema's wait summaries.
pub const WAITS: Source = Source {
    name: culprit_model::coverage::sources::WAITS,
    reads: culprit_model::catalog_key!("provider.mysql.source.waits"),
    delivers: &[],
    needs: rights::INSTRUMENTS,
};
/// SHOW GLOBAL STATUS: buffer pool, temp tables, row locks, connections, uptime.
pub const GLOBAL_STATUS: Source = Source {
    name: "global status",
    reads: culprit_model::catalog_key!("provider.mysql.source.global_status"),
    delivers: &[],
    needs: rights::OPEN,
};
/// information_schema.PROCESSLIST: the statements other sessions run at the moment.
pub const RUNNING_STATEMENTS: Source = Source {
    name: "running-statements",
    reads: culprit_model::catalog_key!("provider.mysql.source.running_statements"),
    delivers: &[],
    needs: rights::INSTRUMENTS,
};
/// @@max_connections, which the connections in use are compared with.
pub const CONNECTION_LIMIT: Source = Source {
    name: "connection-limit",
    reads: culprit_model::catalog_key!("provider.mysql.source.connection_limit"),
    delivers: &[],
    needs: rights::OPEN,
};
/// This session and the others that Culprit has open, which the connections in use are counted without.
pub const OWN_SESSIONS: Source = Source {
    name: "own-sessions",
    reads: culprit_model::catalog_key!("provider.mysql.source.own_sessions"),
    delivers: &[],
    needs: rights::OPEN,
};
/// Max_used_connections_time (MySQL 5.7.5+, newer MariaDB releases): when the most connections were open.
pub const CONNECTION_PEAK: Source = Source {
    name: "connection-peak",
    reads: culprit_model::catalog_key!("provider.mysql.source.connection_peak"),
    delivers: &[],
    needs: rights::OPEN,
};
/// information_schema.INNODB_METRICS: the undo logs that wait for purge. Needs PROCESS, which many logins don't have.
pub const UNDO_HISTORY: Source = Source {
    name: "undo-history",
    reads: culprit_model::catalog_key!("provider.mysql.source.undo_history"),
    delivers: &[],
    needs: rights::PROCESS,
};
/// information_schema.INNODB_TRX: the oldest open transaction.
pub const OPEN_TRANSACTIONS: Source = Source {
    name: culprit_model::coverage::sources::OPEN_TRANSACTIONS,
    reads: culprit_model::catalog_key!("provider.mysql.source.open_transactions"),
    delivers: &[],
    needs: rights::PROCESS,
};

/// The connection the signals below are read on.
pub const SIGNALS: Source = Source {
    name: culprit_model::coverage::sources::SIGNALS,
    reads: culprit_model::catalog_key!("provider.mysql.source.signals"),
    delivers: &[],
    needs: rights::INSTRUMENTS,
};
/// Errors and warnings per statement digest.
pub const QUERY_ERRORS: Source = Source {
    name: culprit_model::coverage::sources::QUERY_ERRORS,
    reads: culprit_model::catalog_key!("provider.mysql.source.query_errors"),
    delivers: &[],
    needs: rights::INSTRUMENTS,
};
/// performance_schema's statement history: which errors a digest ended with.
pub const ERROR_CODES: Source = Source {
    name: "error-codes",
    reads: culprit_model::catalog_key!("provider.mysql.source.error_codes"),
    delivers: &[],
    needs: rights::INSTRUMENTS,
};
/// performance_schema's statement history and the slow query log: a statement with values, to plan its digest by.
pub const SAMPLE_STATEMENTS: Source = Source {
    name: "sample-statements",
    reads: culprit_model::catalog_key!("provider.mysql.source.sample_statements"),
    delivers: &[],
    needs: rights::INSTRUMENTS,
};
/// Column histograms (MySQL 8's COLUMN_STATISTICS, MariaDB's column_stats).
pub const HISTOGRAMS: Source = Source {
    name: culprit_model::coverage::sources::HISTOGRAMS,
    reads: culprit_model::catalog_key!("provider.mysql.source.histograms"),
    delivers: &[],
    needs: rights::TABLES,
};
/// information_schema.TRIGGERS: the triggers of each table.
pub const TRIGGERS: Source = Source {
    name: culprit_model::coverage::sources::TRIGGERS,
    reads: culprit_model::catalog_key!("provider.mysql.source.triggers"),
    delivers: &[],
    needs: rights::TRIGGERS,
};
/// information_schema.ROUTINES: when each procedure and function was created and altered. No scan reads it, only the list
/// of changes that the server dates itself.
pub const ROUTINES: Source = Source {
    name: "routines",
    reads: culprit_model::catalog_key!("provider.mysql.source.routines"),
    delivers: &[],
    needs: rights::ROUTINES,
};
/// information_schema.PARTITIONS: the partitions of each table.
pub const PARTITIONS: Source = Source {
    name: culprit_model::coverage::sources::PARTITIONS,
    reads: culprit_model::catalog_key!("provider.mysql.source.partitions"),
    delivers: &[],
    needs: rights::TABLES,
};
/// performance_schema's file I/O summaries: read and write latency.
pub const FILE_LATENCY: Source = Source {
    name: culprit_model::coverage::sources::FILE_LATENCY,
    reads: culprit_model::catalog_key!("provider.mysql.source.file_latency"),
    delivers: &[],
    needs: rights::INSTRUMENTS,
};
/// Native instance connection attempts, aborted clients, connection-error buckets and thread counts.
pub const CONNECTIONS: Source = Source {
    name: "connections",
    reads: culprit_model::catalog_key!("provider.mysql.source.connections"),
    delivers: &[],
    needs: rights::INSTRUMENTS,
};
/// read_only and thread_cache_size, for replication and connection advice.
pub const SERVER_VARIABLES: Source = Source {
    name: "server variables",
    reads: culprit_model::catalog_key!("provider.mysql.source.server_variables"),
    delivers: &[],
    needs: rights::OPEN,
};
/// The variables of the audit plugins and of the general log: whether the server records who changes rights and objects.
pub const AUDIT_TRAIL: Source = Source {
    name: culprit_model::posture::AUDIT_TRAIL_SOURCE,
    reads: culprit_model::catalog_key!("provider.mysql.source.audit_trail"),
    delivers: &[],
    needs: rights::OPEN,
};
/// Uptime: when the server started, which is when its counters began.
pub const SERVER_START: Source = Source {
    name: "server-start",
    reads: culprit_model::catalog_key!("provider.mysql.source.server_start"),
    delivers: &[],
    needs: rights::OPEN,
};
/// AURORA_VERSION(): whether the server is Amazon Aurora.
pub const PLATFORM: Source = Source {
    name: "platform",
    reads: culprit_model::catalog_key!("provider.mysql.source.platform"),
    delivers: &[],
    needs: rights::OPEN,
};
/// The replication status, or read_only where a login can't read that. A replica counts only its own reads, so index use
/// says nothing while the role is unknown.
pub const SERVER_ROLE: Source = Source {
    name: "server-role",
    reads: culprit_model::catalog_key!("provider.mysql.source.server_role"),
    delivers: &[Capability::IndexUsage],
    needs: rights::OPEN,
};
/// MariaDB's userstat, which counts index reads while performance_schema is off.
pub const USERSTAT: Source = Source {
    name: "userstat",
    reads: culprit_model::catalog_key!("provider.mysql.source.userstat"),
    delivers: &[Capability::IndexUsage],
    needs: rights::PROCESS,
};
/// SHOW REPLICA STATUS (or SLAVE STATUS): asynchronous channels.
pub const REPLICATION: Source = Source {
    name: culprit_model::coverage::sources::REPLICATION,
    reads: culprit_model::catalog_key!("provider.mysql.source.replication"),
    delivers: &[],
    needs: rights::REPLICATION,
};

pub const MISC: &[Source] =
    &[SETTINGS, WAITS, GLOBAL_STATUS, RUNNING_STATEMENTS, CONNECTION_LIMIT, UNDO_HISTORY, OPEN_TRANSACTIONS];

/// Every source that a scan reads, for listings (`culprit sources`): those below, and those of the reads whose rows a check
/// looks at.
pub const ALL: &[Source] = &with_checked::<{ count_with_checked(SCANNED, CHECKED) }>(SCANNED, CHECKED);

const SCANNED: &[Source] = &[
    GROUP_REPLICATION,
    GALERA,
    SCHEDULED_EVENTS,
    CURRENT_REQUEST_WORK,
    SESSION_MEMORY,
    NATIVE_FAILURES,
    REDO_PRESSURE,
    CLUSTER_HEALTH,
    SEQUENCE_CAPACITY,
    LIVE_LOCKS,
    METADATA_LOCKS,
    STATEMENTS,
    SAMPLE_STATEMENTS,
    TABLES,
    TABLE_WRITES,
    FULL_SCANS,
    INNODB_STATISTICS,
    COLUMNS,
    INDEXES,
    FOREIGN_KEYS,
    SETTINGS,
    WAITS,
    GLOBAL_STATUS,
    RUNNING_STATEMENTS,
    CONNECTION_LIMIT,
    OWN_SESSIONS,
    CONNECTION_PEAK,
    UNDO_HISTORY,
    OPEN_TRANSACTIONS,
    SIGNALS,
    QUERY_ERRORS,
    ERROR_CODES,
    HISTOGRAMS,
    TRIGGERS,
    ROUTINES,
    PARTITIONS,
    FILE_LATENCY,
    CONNECTIONS,
    SERVER_VARIABLES,
    AUDIT_TRAIL,
    SERVER_START,
    PLATFORM,
    SERVER_ROLE,
    USERSTAT,
    REPLICATION,
];

pub const GROUP_REPLICATION: Source = Source {
    name: super::GROUP_REPLICATION_SOURCE,
    reads: culprit_model::catalog_key!("provider.mysql.source.group_replication"),
    delivers: &[],
    needs: rights::INSTRUMENTS,
};

pub const GALERA: Source = Source {
    name: super::GALERA_SOURCE,
    reads: culprit_model::catalog_key!("provider.mysql.source.galera"),
    delivers: &[],
    needs: rights::OPEN,
};

/// The cluster report carries its own coverage.
const ARCHIVE: ArchiveSources = ArchiveSources { scan: ALL, independent: &[GALERA.name], additional: &[] };

/// A capture has another name for `GLOBAL_STATUS` than a scan. Saved evidence holds both, so neither can change.
pub(crate) const NAMED: ArchiveSources = ArchiveSources { additional: &[crate::operations::GLOBAL_STATUS], ..ARCHIVE };

pub const SCAN_SOURCES: ScanSources = ScanSources {
    described: ALL,
    archive: &ARCHIVE.names::<{ ARCHIVE.count() }>(),
    others: &super::others::<{ super::count_others(&NAMED) }>(&NAMED),
    retained_plans: None,
    query_history: None,
    optional: OptionalSources {
        request_memory: &[Source::CURRENT_REQUEST_MEMORY.name],
        native_failures: &[NATIVE_FAILURES.name, SCHEDULED_EVENTS.name],
        shared_resources: &[Source::SHARED_RESOURCE_DETAILS.name],
        own: &[SESSION_MEMORY.name],
    },
    in_app: &[("MYSQL_SCHEDULED_EVENTS", SCHEDULED_EVENTS.name), ("SESSION_MEMORY", SESSION_MEMORY.name)],
};

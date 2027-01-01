//! Every source Culprit reads on PostgreSQL, in one list. A scan reads each through `Coverage::read`: a source that
//! fails becomes a note, and the capabilities it delivers are locked with why. A source without capabilities adds
//! detail some checks use (a table's HOT updates, a replica's lag); without it those checks say less, never something
//! wrong.

use crate::{
    PostgresRead,
    family::{FamilyRead, rights},
    reads::{CHECKED, LISTED},
};
use culprit_model::{Capability, Source};
use culprit_protocol::{
    declared_reads::{count_outside_archive, count_with_checked, outside_archive, with_checked},
    scan_sources::{ArchiveSources, OptionalSources, ScanSources},
};
pub const MULTIXACTS: Source = PostgresRead::Freeze.source();
pub const ARCHIVER: Source = PostgresRead::Archiver.source();
pub const SUBSCRIPTION_ERRORS: Source = Source {
    name: "subscription_errors",
    reads: culprit_model::key!("provider.postgres.source.subscription_errors"),
    delivers: &[],
    needs: rights::OPEN,
};
pub const STANDBY_CONFLICTS: Source = Source {
    name: "standby_conflicts",
    reads: culprit_model::key!("provider.postgres.source.standby_conflicts"),
    delivers: &[],
    needs: rights::OPEN,
};
pub const CHECKSUM_FAILURES: Source = Source {
    name: "checksum_failures",
    reads: culprit_model::key!("provider.postgres.source.checksum_failures"),
    delivers: &[],
    needs: rights::OPEN,
};
/// These are the independent sources of cumulative operational failures on PostgreSQL.
pub const OPERATIONAL_COUNTER_SOURCES: &[&str] =
    &[ARCHIVER.name, SUBSCRIPTION_ERRORS.name, STANDBY_CONFLICTS.name, CHECKSUM_FAILURES.name];
pub const SEQUENCE_CAPACITY: Source = FamilyRead::Sequences.source();

/// Statement statistics: runs, time, rows and buffers per normalized statement.
pub const STATEMENTS: Source = FamilyRead::StatementCounters.source();
/// pg_stat_user_tables and the catalog's sizes: rows, scans, writes, dead rows, analyze and vacuum times.
pub const TABLES: Source = FamilyRead::Tables.source();
/// pg_index with pg_stat_user_indexes: keys, kinds, sizes and reads per index.
pub const INDEXES: Source = Source { delivers: &[Capability::IndexUsage], ..FamilyRead::Indexes.source() };
/// pg_total_relation_size and pg_relation_size: what tables and indexes take on disk.
pub const SIZES: Source = Source {
    name: culprit_model::coverage::sources::SIZES,
    reads: culprit_model::key!("provider.postgres.source.sizes"),
    delivers: &[],
    needs: rights::OPEN,
};
pub const COLUMNS: Source = FamilyRead::Columns.source();
pub const FOREIGN_KEYS: Source = FamilyRead::ForeignKeys.source();
/// pg_settings: the settings checks read, and what changed them.
pub const SETTINGS: Source = Source {
    name: culprit_model::coverage::sources::SETTINGS,
    reads: culprit_model::key!("provider.postgres.source.settings"),
    delivers: &[],
    needs: rights::OPEN,
};
/// pg_stat_database: cache hits, temp files, commits and rollbacks, deadlocks, and how long they have counted.
pub const DATABASE_STATS: Source = Source {
    name: "database statistics",
    reads: culprit_model::key!("provider.postgres.source.database_stats"),
    delivers: &[],
    needs: rights::OPEN,
};
/// pg_stat_checkpointer (17+) or pg_stat_bgwriter: checkpoints timed and requested.
pub const CHECKPOINTS: Source = PostgresRead::Checkpoints.source();
/// pg_stat_activity and max_connections: how much of the connection limit is used.
pub const CONNECTIONS: Source = Source {
    name: "connection-use",
    reads: culprit_model::key!("provider.postgres.source.connections"),
    delivers: &[],
    needs: rights::ALL_STATS,
};
/// pg_stat_wal: how often the WAL buffers were full (14+).
pub const WAL_BUFFERS: Source = Source {
    name: "wal-buffers",
    reads: culprit_model::key!("provider.postgres.source.wal_buffers"),
    delivers: &[],
    needs: rights::OPEN,
};
/// pg_stat_statements_info: when the statement statistics began, and how often statements were dropped (14+).
pub const STATEMENT_RESET: Source = Source {
    name: "statement-reset",
    reads: culprit_model::key!("provider.postgres.source.statement_reset"),
    delivers: &[],
    needs: rights::OPEN,
};
/// pg_stat_ssl and pg_stat_gssapi: the sessions of this database that nothing encrypts.
pub const UNENCRYPTED_SESSIONS: Source = Source {
    name: "unencrypted-sessions",
    reads: culprit_model::key!("provider.postgres.source.unencrypted_sessions"),
    delivers: &[],
    needs: rights::ALL_STATS,
};
/// pg_settings and pg_db_role_setting: whether pgaudit or the server's log records who changes rights and objects.
pub const AUDIT_TRAIL: Source = Source {
    name: culprit_model::posture::AUDIT_TRAIL_SOURCE,
    reads: culprit_model::key!("provider.postgres.source.audit_trail"),
    delivers: &[],
    needs: rights::OPEN,
};
/// pg_stat_activity: the oldest transaction holding cleanup back.
pub const OPEN_TRANSACTIONS: Source = PostgresRead::Autovacuum.source();
pub const CLEANUP_SLOTS: Source = Source {
    name: "cleanup slots",
    reads: culprit_model::key!("provider.postgres.source.cleanup_slots"),
    delivers: &[],
    needs: rights::OPEN,
};
pub const CLEANUP_PREPARED: Source = Source {
    name: "cleanup prepared",
    reads: culprit_model::key!("provider.postgres.source.cleanup_prepared"),
    delivers: &[],
    needs: rights::OPEN,
};
/// Planning, JIT and WAL per statement (pg_stat_statements' newer columns).
pub const QUERY_COSTS: Source = Source {
    name: culprit_model::coverage::sources::QUERY_COSTS,
    reads: culprit_model::key!("provider.postgres.source.query_costs"),
    delivers: &[],
    needs: rights::ALL_STATS,
};
/// Statements that differ only in the length of their value lists.
pub const QUERY_FAMILIES: Source = Source {
    name: culprit_model::coverage::sources::QUERY_FAMILIES,
    reads: culprit_model::key!("provider.postgres.source.query_families"),
    delivers: &[],
    needs: rights::ALL_STATS,
};
/// HOT and new-page updates and fillfactor per table.
pub const TABLE_STORAGE: Source = PostgresRead::HeapStorage.source();
/// pg_control_system: when the server's data was set up. The counters of a table are never older.
pub const SET_UP: Source = PostgresRead::SetUp.source();
/// pg_stats: the estimated bloat per table.
pub const BLOAT_ESTIMATE: Source = Source {
    name: "bloat-estimate",
    reads: culprit_model::key!("provider.postgres.source.bloat_estimate"),
    delivers: &[],
    needs: rights::TABLES,
};
/// CHECK constraints added NOT VALID.
pub const CONSTRAINTS: Source = FamilyRead::Constraints.source();
/// The settings advice depends on (wal_compression, constraint_exclusion, max_slot_wal_keep_size).
pub const ADVICE_SETTINGS: Source = Source {
    name: "advice settings",
    reads: culprit_model::key!("provider.postgres.source.advice_settings"),
    delivers: &[],
    needs: rights::OPEN,
};
/// pg_stat_io, pg_stat_database and pg_stat_wal: read and write latency.
pub const FILE_LATENCY: Source = PostgresRead::Wal.source();
pub const SHARED_MEMORY_ALLOCATIONS: Source = Source {
    name: crate::scan::SHARED_MEMORY_ALLOCATIONS,
    reads: culprit_model::key!("provider.postgres.source.shared_memory_allocations"),
    delivers: &[],
    needs: rights::ALL_STATS,
};
/// Sessions opened and abandoned (14+).
pub const SESSIONS: Source = Source {
    name: "sessions",
    reads: culprit_model::key!("provider.postgres.source.sessions"),
    delivers: &[],
    needs: rights::OPEN,
};
/// Replicas, this server's own lag as a standby, and replication slots (10+).
pub const REPLICATION: Source = PostgresRead::Replication.source();

pub use crate::timescale::jobs::{CONTINUOUS_AGGREGATES, JOB_RUNS, JOBS};

pub const HYPERTABLES: Source = PostgresRead::Hypertables.source();
pub const CHUNKS: Source = PostgresRead::Chunks.source();
pub const HYPERTABLE_INDEXES: Source = PostgresRead::HypertableIndexes.source();

/// What the settings check reads besides the settings: without them it can't say that these two are fine.
pub const CONFIGURATION: &[&str] = &[WAL_BUFFERS.name, STATEMENT_RESET.name];

/// Sources sharing the auxiliary connection. A session failure accounts for all of them.
pub const MISC: &[Source] = &[
    SETTINGS,
    DATABASE_STATS,
    CHECKPOINTS,
    CONNECTIONS,
    WAL_BUFFERS,
    UNENCRYPTED_SESSIONS,
    AUDIT_TRAIL,
    OPEN_TRANSACTIONS,
    CLEANUP_SLOTS,
    CLEANUP_PREPARED,
];

/// Every source above and those of the reads whose rows a check looks at, for listings (`culprit sources`).
pub const ALL: &[Source] = {
    const SCANNED: &[Source] = &[
        JOBS,
        JOB_RUNS,
        CONTINUOUS_AGGREGATES,
        HYPERTABLES,
        CHUNKS,
        HYPERTABLE_INDEXES,
        MULTIXACTS,
        ARCHIVER,
        SUBSCRIPTION_ERRORS,
        STANDBY_CONFLICTS,
        CHECKSUM_FAILURES,
        SEQUENCE_CAPACITY,
        STATEMENTS,
        TABLES,
        INDEXES,
        SIZES,
        COLUMNS,
        FOREIGN_KEYS,
        SETTINGS,
        DATABASE_STATS,
        CHECKPOINTS,
        CONNECTIONS,
        WAL_BUFFERS,
        UNENCRYPTED_SESSIONS,
        AUDIT_TRAIL,
        OPEN_TRANSACTIONS,
        CLEANUP_SLOTS,
        CLEANUP_PREPARED,
        STATEMENT_RESET,
        QUERY_COSTS,
        QUERY_FAMILIES,
        TABLE_STORAGE,
        SET_UP,
        BLOAT_ESTIMATE,
        CONSTRAINTS,
        ADVICE_SETTINGS,
        FILE_LATENCY,
        SHARED_MEMORY_ALLOCATIONS,
        SESSIONS,
        REPLICATION,
    ];
    &with_checked::<{ count_with_checked(SCANNED, CHECKED) }>(SCANNED, CHECKED)
};

const ARCHIVE: ArchiveSources =
    ArchiveSources { scan: ALL, independent: &[], additional: &[culprit_protocol::READABLE_SECONDARY_RECOVERY_SOURCE] };

/// Two captures whose rows come from several sources. A saved report names the capture.
const CAPTURES: [&str; 2] = [crate::paged_capture::POSTGRES_CLEANUP_SOURCE, crate::replication::SOURCE];
const OUTSIDE: usize = count_outside_archive(&LISTED, &ARCHIVE);
const OTHERS: [&str; CAPTURES.len() + OUTSIDE] = {
    let outside = outside_archive::<OUTSIDE>(&LISTED, &ARCHIVE);
    let mut all = [""; CAPTURES.len() + OUTSIDE];
    let mut at = 0;
    while at < all.len() {
        all[at] = if at < CAPTURES.len() { CAPTURES[at] } else { outside[at - CAPTURES.len()] };
        at += 1;
    }
    all
};

pub const SCAN_SOURCES: ScanSources = ScanSources {
    described: ALL,
    archive: &ARCHIVE.names::<{ ARCHIVE.count() }>(),
    others: &OTHERS,
    retained_plans: None,
    query_history: None,
    optional: OptionalSources {
        request_memory: &[Source::CURRENT_REQUEST_MEMORY.name],
        native_failures: &[JOBS.name, JOB_RUNS.name, CONTINUOUS_AGGREGATES.name],
        shared_resources: &[SHARED_MEMORY_ALLOCATIONS.name],
        own: &[],
    },
    in_app: &[
        ("TIMESCALE_CONTINUOUS_AGGREGATES", CONTINUOUS_AGGREGATES.name),
        ("TIMESCALE_JOBS", JOBS.name),
        ("TIMESCALE_JOB_RUNS", JOB_RUNS.name),
    ],
};

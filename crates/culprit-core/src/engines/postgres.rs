//! PostgreSQL, including the managed services (RDS, Aurora, Azure, Cloud SQL).

use super::*;

use culprit_postgres_portable as portable;
pub use culprit_postgres_portable::ID;
#[cfg(feature = "telemetry")]
pub(super) use portable::PRIMARY_PRODUCT;

/// Source-owned token bytes shared by PostgreSQL Activity and selected current-request readers.
/// The caller validates native PID and generation facts; no SQL text or query hash establishes this token.
#[cfg(feature = "telemetry")]
pub fn activity_statement_identity(
    pid: &str,
    backend_start: &str,
    query_start: &str,
) -> crate::telemetry::NativeIdentity {
    use crate::telemetry::{NativeIdentity, digest};
    NativeIdentity::new(digest(format!("{pid}|{backend_start}|{query_start}").as_bytes()))
        .qualified("source", "pg_stat_activity")
        .qualified("basis", "backend-query-start")
}

pub(super) struct Postgres;

#[cfg(feature = "telemetry")]
pub(super) fn postgres_wait_class(
    mechanism: Option<crate::telemetry::WaitMechanism>,
    native_type: &str,
) -> Option<crate::telemetry::WaitClass> {
    use crate::telemetry::WaitClass;
    if let Some(mechanism) = mechanism {
        return Some(mechanism.class());
    }
    let upper = native_type.to_ascii_uppercase();
    if upper.starts_with("LOCK:") {
        Some(WaitClass::Lock)
    } else if upper.starts_with("IO:") {
        if upper.contains("WAL") { Some(WaitClass::Log) } else { Some(WaitClass::Io) }
    } else if upper.starts_with("LWLOCK:") {
        if upper.contains("WAL") { Some(WaitClass::Log) } else { Some(WaitClass::Latch) }
    } else if upper.starts_with("BUFFERPIN:") {
        Some(WaitClass::Latch)
    } else if upper.starts_with("CLIENT:") {
        Some(WaitClass::Network)
    } else if upper.starts_with("IPC:") {
        Some(WaitClass::Parallelism)
    } else {
        None
    }
}

/// Settings of context `user` in pg_settings: a database's owner sets them for that database (`ALTER DATABASE … SET`),
/// no superuser needed, so they work on a managed service too. Settings of context `superuser` (track_io_timing,
/// pg_stat_statements.track, wal_compression) are left out: a managed service's admin role isn't a superuser.
const USER_SETTINGS: &[&str] = &[
    "random_page_cost",
    "seq_page_cost",
    "cpu_tuple_cost",
    "cpu_index_tuple_cost",
    "cpu_operator_cost",
    "parallel_setup_cost",
    "parallel_tuple_cost",
    "min_parallel_table_scan_size",
    "min_parallel_index_scan_size",
    "effective_cache_size",
    "effective_io_concurrency",
    "work_mem",
    "maintenance_work_mem",
    "hash_mem_multiplier",
    "temp_buffers",
    "max_parallel_workers_per_gather",
    "jit",
    "jit_above_cost",
    "jit_inline_above_cost",
    "jit_optimize_above_cost",
    "default_statistics_target",
    "from_collapse_limit",
    "join_collapse_limit",
    "plan_cache_mode",
    "statement_timeout",
    "lock_timeout",
    "idle_in_transaction_session_timeout",
];

pub(super) const EDITOR_CATALOG: EditorCatalogQueries = EditorCatalogQueries {
    columns: "/* culprit */ SELECT c.table_schema, c.table_name, t.table_type, c.column_name, c.data_type
               FROM information_schema.columns c
               JOIN information_schema.tables t ON t.table_schema = c.table_schema AND t.table_name = c.table_name
              WHERE c.table_schema NOT IN ('pg_catalog', 'information_schema') AND c.table_schema NOT LIKE 'pg_toast%'
              ORDER BY c.table_schema, c.table_name, c.ordinal_position",
    databases: "/* culprit */ SELECT datname FROM pg_database WHERE NOT datistemplate ORDER BY datname",
    supplemental: None,
};

#[cfg(feature = "telemetry")]
const ARCHIVE_PLACEHOLDERS: &[&str] = crate::source_id::archive_sources![
    crate::source_id::TABLES,
    crate::source_id::INDEXES,
    crate::source_id::COLUMNS,
    crate::source_id::FOREIGN_KEYS,
    crate::source_id::TABLE_STORAGE,
    crate::source_id::CONSTRAINTS,
    crate::source_id::TIMESCALE_HYPERTABLES,
    crate::source_id::TIMESCALE_CHUNKS,
    crate::source_id::TIMESCALE_INDEXES,
    crate::telemetry::TIMESCALE_JOBS_SOURCE,
    crate::telemetry::TIMESCALE_JOB_RUNS_SOURCE,
    crate::telemetry::TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE,
    crate::source_id::WORKLOAD,
    crate::source_id::QUERY_COSTS,
    crate::source_id::SETTINGS,
    crate::source_id::ADVICE_SETTINGS,
    crate::source_id::SHARED_MEMORY_ALLOCATIONS,
    crate::source_id::READABLE_SECONDARY_RECOVERY,
    crate::source_id::DATABASE_STATS,
    crate::source_id::CHECKPOINTS,
    crate::source_id::OPEN_TRANSACTIONS,
    crate::source_id::CLEANUP_SLOTS,
    crate::source_id::CLEANUP_PREPARED,
    crate::source_id::FILE_LATENCY,
    crate::source_id::SESSIONS,
    crate::source_id::REPLICATION,
    crate::source_id::SEQUENCE_CAPACITY,
    crate::source_id::MULTIXACTS,
    crate::source_id::ARCHIVER,
    crate::source_id::SUBSCRIPTION_ERRORS,
    crate::source_id::STANDBY_CONFLICTS,
];

impl NativeEngineSpec for Postgres {
    #[cfg(feature = "telemetry")]
    fn archive_placeholder_sources(&self) -> &'static [&'static str] {
        ARCHIVE_PLACEHOLDERS
    }
    #[cfg(feature = "telemetry")]
    fn snapshot_opt_in_sources(&self, opt_in: crate::SnapshotOptIn) -> &'static [&'static str] {
        use crate::telemetry::{
            TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE, TIMESCALE_JOB_RUNS_SOURCE, TIMESCALE_JOBS_SOURCE,
        };
        use crate::{SnapshotOptIn::*, source_id};

        match opt_in {
            SharedResources => &[source_id::SHARED_MEMORY_ALLOCATIONS],
            RequestMemory => &[source_id::CURRENT_REQUEST_MEMORY],
            SessionMemory => &[],
            PageWaitTargets => &[],
            TaskSpace => &[],
            MemoryFailures => &[],
            NativeFailures => {
                &[TIMESCALE_JOBS_SOURCE, TIMESCALE_JOB_RUNS_SOURCE, TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE]
            }
        }
    }

    #[cfg(feature = "telemetry")]
    fn snapshot_opt_in_has_evidence(&self, opt_in: crate::SnapshotOptIn, snapshot: &crate::Snapshot) -> bool {
        use crate::{SnapshotOptIn::*, facts::postgres};
        match opt_in {
            NativeFailures => {
                postgres::log_failures(snapshot).is_some() || postgres::timescale_jobs(snapshot).is_some()
            }
            RequestMemory | SessionMemory | PageWaitTargets | TaskSpace | MemoryFailures | SharedResources => false,
        }
    }

    fn editor_catalog_queries(&self) -> Option<EditorCatalogQueries> {
        Some(EDITOR_CATALOG)
    }

    #[cfg(feature = "telemetry")]
    fn commit_counter_kind(
        &self,
        source: &str,
        set: &crate::telemetry::NativeCounterSet,
        counter: &crate::telemetry::NativeCounterSample,
    ) -> Option<crate::CommitPipelineCounterKind> {
        commit_pipeline::counter_kind(source, set, counter)
    }

    #[cfg(feature = "telemetry")]
    fn commit_wait_stage(&self, native_type: &str) -> Option<crate::CommitPipelineStage> {
        commit_pipeline::wait_stage(native_type).or_else(|| match self.native_wait_mechanism(native_type) {
            Some(crate::telemetry::WaitMechanism::LogRateGovernance(component)) => {
                Some(crate::CommitPipelineStage::RateGovernance { component: Some(component) })
            }
            _ => None,
        })
    }

    #[cfg(feature = "telemetry")]
    fn client_result_output_wait_type(&self) -> Option<&'static str> {
        Some("Client: ClientWrite")
    }

    #[cfg(feature = "telemetry")]
    fn native_wait_class(&self, native_type: &str) -> Option<crate::telemetry::WaitClass> {
        postgres_wait_class(self.native_wait_mechanism(native_type), native_type)
    }

    #[cfg(feature = "telemetry")]
    fn operational_dashboard(&self) -> OperationalDashboard {
        OperationalDashboard::ReplicaLag {
            empty_status: crate::TileStatus::Good,
            empty_message: key!("view.dashboard.replication.none_postgres"),
        }
    }

    #[cfg(feature = "telemetry")]
    fn missing_wait_evidence(&self) -> MissingWaitEvidence {
        MissingWaitEvidence::SampledSessions
    }

    #[cfg(feature = "telemetry")]
    fn normalize_native_settings_version(
        &self,
        format: crate::telemetry::NativeSettingsFormat,
        raw_version: &str,
    ) -> Option<String> {
        if format != crate::telemetry::NativeSettingsFormat::PostgresSettings {
            return None;
        }
        const MIN_POSTGRES_SETTINGS_VERSION_NUM: u32 = 90_600;
        let version = raw_version.parse::<u32>().ok().filter(|n| n.to_string() == raw_version)?;
        if version < MIN_POSTGRES_SETTINGS_VERSION_NUM {
            return None;
        }
        Some(if version >= 100_000 {
            format!("{}.{}", version / 10_000, version % 10_000)
        } else {
            format!("{}.{}.{}", version / 10_000, version / 100 % 100, version % 100)
        })
    }

    #[cfg(feature = "telemetry")]
    fn connection_outcome_profile(
        &self,
        source: &str,
        counters: &crate::telemetry::NativeCounterSet,
    ) -> Option<crate::ConnectionOutcomeProfile> {
        use crate::{
            ConnectionOutcomeAvailability as Availability, ConnectionOutcomeMetricKind as Kind,
            ConnectionOutcomeMetricSpec as Metric,
        };
        const METRICS: &[(&str, Kind)] = &[
            ("sessions", Kind::SessionsEstablished),
            ("sessions_abandoned", Kind::SessionsLostClient),
            ("sessions_fatal", Kind::SessionsFatal),
            ("sessions_killed", Kind::SessionsOperatorTerminated),
            ("session_time", Kind::SessionTime),
            ("active_time", Kind::ActiveTime),
            ("idle_in_transaction_time", Kind::IdleInTransactionTime),
        ];
        if source != "pg_stat_database" || counters.identity.id != "pg_stat_database" {
            return None;
        }
        let metrics = METRICS
            .iter()
            .map(|(native_key, kind)| {
                let availability = match counters.properties.get(&format!("has_{native_key}")).map(String::as_str) {
                    Some("true") => Availability::Supported,
                    Some("false") => Availability::Unsupported,
                    _ if counters.counters.iter().any(|counter| counter.key == *native_key) => Availability::Supported,
                    _ => Availability::Unknown,
                };
                Metric { native_key, kind: *kind, availability }
            })
            .collect();
        Some(crate::ConnectionOutcomeProfile {
            scope: crate::MeasurementScope::Database,
            metrics,
            observed_at: counters.properties.get("counter_observed_at").cloned(),
        })
    }

    #[cfg(feature = "telemetry")]
    fn modify_existing_index(&self, change: &ExistingIndexChange<'_>) -> ExistingIndexAdvice {
        if !change.index.is_disabled {
            return change.separate_index(|| t!("common.widen_index.postgres", index = &change.index.name));
        }
        let name = change.qualified_name(portable::PROFILE.dialect());
        let index = &change.index.name;
        if crate::version_at_least(&change.server.version, [12, 0, 0]) {
            change.restore(
                Some(format!("REINDEX INDEX CONCURRENTLY {name};")),
                t!("common.bring_back.postgres", index = index),
            )
        } else {
            change.restore(
                Some(format!("REINDEX INDEX {name};")),
                t!("common.bring_back.postgres_not_concurrently", index = index),
            )
        }
    }

    #[cfg(feature = "telemetry")]
    fn wait_report_notes(
        &self,
        _snapshot: &crate::Snapshot,
        _scope: crate::WaitScope,
        io_timing_change: Option<&SettingChange>,
    ) -> Vec<String> {
        let mut notes = vec![t!("view.waits.note.postgres", now = t!("core.dashboard.tile.now"))];
        if let Some(change) = io_timing_change {
            notes.push(match &change.sql {
                Some(sql) => t!("view.waits.note.track_io_timing_sql", how = &change.how, sql = sql.replace('\n', " ")),
                None => t!("view.waits.note.track_io_timing", how = &change.how),
            });
        }
        notes
    }
}

#[cfg(feature = "telemetry")]
mod commit_pipeline;

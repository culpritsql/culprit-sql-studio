//! PostgreSQL, including the managed services (RDS, Aurora, Azure, Cloud SQL).

use super::*;
use crate::retained_synthesis::collected_evidence::catalogs;

use culprit_postgres_portable as portable;
pub use culprit_postgres_portable::ID;
pub(super) use portable::PRIMARY_PRODUCT;

/// Source-owned token bytes shared by PostgreSQL Activity and selected current-request readers.
/// The caller validates native PID and generation facts; no SQL text or query hash establishes this token.
pub fn activity_statement_identity(
    pid: &str,
    backend_start: &str,
    query_start: &str,
) -> crate::telemetry::NativeIdentity {
    culprit_postgres_knowledge::family::activity::statement_identity(pid, backend_start, query_start)
}

pub(super) struct Postgres;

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

pub(super) const EDITOR_CATALOG: EditorCatalogQueries = EditorCatalogQueries {
    columns: "/* culprit */ SELECT c.table_schema, c.table_name, t.table_type, c.column_name, c.data_type
               FROM information_schema.columns c
               JOIN information_schema.tables t ON t.table_schema = c.table_schema AND t.table_name = c.table_name
              WHERE c.table_schema NOT IN ('pg_catalog', 'information_schema') AND c.table_schema NOT LIKE 'pg_toast%'
              ORDER BY c.table_schema, c.table_name, c.ordinal_position",
    databases: "/* culprit */ SELECT datname FROM pg_database WHERE NOT datistemplate ORDER BY datname",
    supplemental: None,
};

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
    fn replica_lag_advice(&self) -> culprit_checks::replica_lag::NativeAdvice {
        culprit_checks::replica_lag::NativeAdvice {
            inspect_slot: Some(culprit_postgres_family_knowledge::replica_view::slot_inspection_sql),
            ..Default::default()
        }
    }

    fn prepared_owner_checks<'a>(
        &self,
        source: crate::ResolvedSnapshot<'a>,
        base: &'a crate::SnapshotBase,
    ) -> crate::Result<Vec<Box<dyn culprit_check_kit::Check + 'a>>> {
        use crate::analysis::checks::postgres::{
            dead_rows, jit_overhead, multixact_age, parallel_worker_shortfall, table_bloat, xid_age,
        };
        Ok(vec![
            Box::new(xid_age::bind(source, base)),
            Box::new(jit_overhead::bind(source, base)),
            Box::new(hot_updates::bind(source, base)),
            Box::new(table_bloat::bind(source, base)),
            Box::new(multixact_age::bind(source, base)),
            Box::new(dead_rows::bind(source, base)),
            Box::new(parallel_worker_shortfall::bind(source, base)),
        ])
    }

    fn retained_catalog(&self) -> Box<dyn catalogs::CatalogProjection> {
        Box::new(catalogs::PgFamilyCatalog::postgres())
    }

    fn jobs_declaration(&self) -> Option<&'static culprit_check_kit::sections::JobsDecl> {
        Some(&culprit_postgres_knowledge::timescale::jobs::JOBS_SECTION)
    }

    fn configuration_check<'s>(
        &self,
        snapshot: &'s crate::SnapshotDraft,
        access: crate::EngineAccess,
        _plans: crate::CheckPlans<'_>,
    ) -> crate::Result<Option<Box<dyn culprit_check_kit::Check + 's>>> {
        Ok(Some(Box::new(crate::analysis::checks::postgres::config::PostgresConfigDiagnosis::from_snapshot(
            snapshot, access,
        )?)))
    }

    fn stale_statistics(&self, snapshot: &crate::SnapshotDraft) -> Vec<culprit_check_kit::statistics::StaleStatistics> {
        snapshot
            .tables
            .iter()
            .filter_map(|table| {
                let rows = table.rows?;
                use culprit_postgres_knowledge::dead_rows::{AutovacuumTask, autovacuum_trigger};
                let disabled = table.storage.as_ref().is_some_and(|storage| storage.autovacuum_off())
                    || snapshot
                        .setting("autovacuum")
                        .is_some_and(|setting| !matches!(setting.value.trim(), "on" | "true" | "1"));
                let trigger = autovacuum_trigger(AutovacuumTask::Analyze, rows, disabled, |name| {
                    table
                        .storage
                        .as_ref()
                        .and_then(|storage| storage.option(name))
                        .or_else(|| snapshot.setting(name).and_then(|setting| setting.value.trim().parse().ok()))
                });
                culprit_postgres_knowledge::stale_statistics::assess(
                    &table.schema,
                    &table.name,
                    rows,
                    table.modifications_since_analyze?,
                    table.last_analyze.as_deref(),
                    trigger,
                )
            })
            .collect()
    }

    fn record_profile(&self) -> Option<&'static super::Profile> {
        Some(&culprit_postgres_portable::PROFILE)
    }

    fn archive_placeholder_sources(&self) -> &'static [&'static str] {
        ARCHIVE_PLACEHOLDERS
    }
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

    fn snapshot_opt_in_has_evidence(&self, opt_in: crate::SnapshotOptIn, snapshot: &crate::SnapshotDraft) -> bool {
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

    fn commit_counter_kind(
        &self,
        source: &str,
        set: &crate::telemetry::NativeCounterSet,
        counter: &crate::telemetry::NativeCounterSample,
    ) -> Option<crate::CommitPipelineCounterKind> {
        commit_pipeline::counter_kind(source, set, counter)
    }

    fn commit_wait_stage(&self, native_type: &str) -> Option<crate::CommitPipelineStage> {
        commit_pipeline::wait_stage(native_type).or_else(|| match self.native_wait_mechanism(native_type) {
            Some(crate::telemetry::WaitMechanism::LogRateGovernance(component)) => {
                Some(crate::CommitPipelineStage::RateGovernance { component: Some(component) })
            }
            _ => None,
        })
    }

    fn client_result_output_wait_type(&self) -> Option<&'static str> {
        Some("Client: ClientWrite")
    }

    fn native_wait_class(&self, native_type: &str) -> Option<crate::telemetry::WaitClass> {
        postgres_wait_class(self.native_wait_mechanism(native_type), native_type)
    }

    fn operational_dashboard(&self) -> OperationalDashboard {
        OperationalDashboard::ReplicaLag {
            empty_status: crate::TileStatus::Good,
            empty_message: key!("view.dashboard.replication.none_postgres"),
        }
    }

    fn missing_wait_evidence(&self) -> MissingWaitEvidence {
        MissingWaitEvidence::SampledSessions
    }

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

    fn modify_existing_index(&self, change: &ExistingIndexChange<'_>) -> ExistingIndexAdvice {
        if !change.index.is_disabled {
            return change.separate_index(|| t!("common.widen_index.postgres", index = &change.index.name));
        }
        let name = change.qualified_name(portable::PROFILE.dialect());
        let index = &change.index.name;
        if crate::version_at_least(&change.server().version, [12, 0, 0]) {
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

    fn wait_report_notes(
        &self,
        _snapshot: &crate::SnapshotDraft,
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

mod commit_pipeline;

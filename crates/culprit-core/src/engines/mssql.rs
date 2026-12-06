//! SQL Server and Azure SQL.

use super::*;
use crate::retained_synthesis::collected_evidence::catalogs;
mod execution_profile;
mod performance_counters;
use culprit_mssql_portable as portable;
pub use culprit_mssql_portable::ID;
pub(super) use portable::PRIMARY_PRODUCT;

pub(super) struct Mssql;

const EDITOR_CATALOG: EditorCatalogQueries = EditorCatalogQueries {
    columns: "/* culprit */ SELECT c.TABLE_SCHEMA, c.TABLE_NAME, t.TABLE_TYPE, c.COLUMN_NAME, c.DATA_TYPE
               FROM INFORMATION_SCHEMA.COLUMNS c
               JOIN INFORMATION_SCHEMA.TABLES t ON t.TABLE_SCHEMA = c.TABLE_SCHEMA AND t.TABLE_NAME = c.TABLE_NAME
              ORDER BY c.TABLE_SCHEMA, c.TABLE_NAME, c.ORDINAL_POSITION",
    databases: "/* culprit */ SELECT name FROM sys.databases WHERE state = 0 ORDER BY name",
    supplemental: None,
};

const ARCHIVE_PLACEHOLDERS: &[&str] = crate::source_id::archive_sources![
    crate::source_id::TABLES,
    crate::source_id::INDEXES,
    crate::source_id::COLUMNS,
    crate::source_id::FOREIGN_KEYS,
    crate::source_id::STATISTICS,
    crate::source_id::CONSTRAINTS,
    crate::source_id::CHECK_CONSTRAINTS,
    crate::source_id::OBJECTS,
    crate::source_id::TRIGGERS,
    crate::source_id::PARTITIONS,
    crate::source_id::RETAINED_PLANS,
    crate::telemetry::MSSQL_AGENT_JOBS_SOURCE,
    crate::telemetry::MSSQL_AGENT_STEPS_SOURCE,
    crate::telemetry::MSSQL_AGENT_HISTORY_SOURCE,
    crate::telemetry::MSSQL_AGENT_CONTEXT_SOURCE,
    crate::telemetry::MSSQL_BACKUP_HISTORY_SOURCE,
    crate::telemetry::MSSQL_TABLE_MEMORY_SOURCE,
    crate::telemetry::MSSQL_COLUMNSTORE_ROWGROUPS_SOURCE,
    crate::telemetry::MSSQL_FULL_TEXT_POPULATIONS_SOURCE,
    crate::telemetry::MSSQL_CHANGE_FEED_STATUS_SOURCE,
    crate::telemetry::MSSQL_CHANGE_FEED_SCANS_SOURCE,
    crate::telemetry::MSSQL_CHANGE_FEED_ERRORS_SOURCE,
    crate::telemetry::MSSQL_CDC_STATUS_SOURCE,
    crate::telemetry::MSSQL_CDC_SCANS_SOURCE,
    crate::telemetry::MSSQL_CDC_ERRORS_SOURCE,
    crate::telemetry::MSSQL_MANAGED_INSTANCE_RESOURCES_SOURCE,
    crate::telemetry::MSSQL_CPU_NODES_SOURCE,
    crate::telemetry::MSSQL_MEMORY_NODES_SOURCE,
    crate::telemetry::MSSQL_POOL_SETTINGS_SOURCE,
    crate::telemetry::INSTANCE_RESOURCES_SOURCE,
    crate::telemetry::MSSQL_CPU_POOLS_SOURCE,
    crate::telemetry::MSSQL_CPU_HISTORY_SOURCE,
    crate::source_id::WORKLOAD,
    crate::source_id::QUERY_STORE,
    crate::source_id::QUERY_WAITS,
    crate::source_id::PLAN_CACHE,
    crate::source_id::QUERY_COSTS,
    crate::source_id::QUERY_COMPILATION,
    crate::telemetry::CONFIGURED_LOG_RATES_SOURCE,
    crate::telemetry::HYPERSCALE_LOG_COMPONENTS_SOURCE,
    crate::telemetry::DATABASE_PROPERTIES_SOURCE,
    crate::source_id::QUERY_FAMILIES,
    crate::source_id::PLAN_CACHE_USE,
    crate::source_id::MISSING_INDEXES,
    crate::source_id::FORWARDED_FETCHES,
    crate::source_id::TUNING,
    crate::source_id::INDEX_CONTENTION,
    crate::source_id::INDEX_OPERATIONS,
    crate::source_id::SETTINGS,
    crate::source_id::DATABASE_SETTINGS,
    crate::source_id::SCOPED_SETTINGS,
    crate::source_id::SERVER_SETTINGS,
    crate::source_id::QUERY_STORE_SETTINGS,
    crate::source_id::WAITS,
    crate::source_id::WAIT_TOTALS,
    crate::source_id::PROCESSOR_TOPOLOGY,
    crate::source_id::MEMORY_CLERKS,
    crate::source_id::TEMPDB_METADATA_MEMORY,
    crate::source_id::MEMORY_FAILURES,
    crate::source_id::NATIVE_FAILURES,
    crate::source_id::SCHEDULERS,
    crate::source_id::CURRENT_REQUEST_MEMORY,
    crate::source_id::MSSQL_CURRENT_REQUEST_WORK,
    crate::source_id::CURRENT_EXECUTION_PROFILE,
    crate::source_id::READABLE_SECONDARY_RECOVERY,
    crate::source_id::CACHE_ENTRY_MEMORY,
    crate::source_id::PAGE_WAIT_TARGETS,
    crate::source_id::TASK_SPACE,
    crate::source_id::PERFORMANCE_COUNTERS,
    crate::source_id::RESOURCES,
    crate::source_id::POOL_RESOURCES,
    crate::source_id::RESOURCE_USE,
    crate::source_id::OPEN_TRANSACTIONS,
    crate::source_id::PENDING_GRANTS,
    crate::source_id::WORKER_QUEUE,
    crate::source_id::COMPILATION_QUEUE,
    crate::source_id::COMPILATION_GATEWAYS,
    crate::source_id::VERSION_STORE,
    crate::source_id::PERSISTENT_VERSION_STORE,
    crate::source_id::TUNING_OPTIONS,
    crate::source_id::TUNING_RECOMMENDATIONS,
    crate::source_id::FORCED_PLANS,
    crate::source_id::QUERY_HINTS,
    crate::source_id::GRANTS,
    crate::source_id::FILE_LATENCY,
    crate::source_id::SESSIONS,
    crate::source_id::LOGINS,
    crate::source_id::REPLICATION,
    crate::source_id::LOG_CAPACITY,
    crate::source_id::FILE_CAPACITY,
    crate::source_id::TEMP_CAPACITY,
    crate::source_id::SEQUENCE_CAPACITY,
    crate::source_id::SUSPECT_PAGES,
    crate::source_id::DEADLOCKS,
];

impl NativeEngineSpec for Mssql {
    fn prepared_owner_checks<'a>(
        &self,
        source: crate::ResolvedSnapshot<'a>,
        base: &'a crate::SnapshotBase,
    ) -> crate::Result<Vec<Box<dyn culprit_check_kit::Check + 'a>>> {
        use crate::analysis::checks::mssql::{
            compilation_policy, compile_pressure, compile_queue, heap_table, hot_rows, last_page_insert,
            lock_escalations, log_reuse_blocked, memory_grant, memory_queue, optimizer_checks, storage_capacity,
            sync_stats_refresh, tier_limit,
        };
        let mut checks: Vec<_> = optimizer_checks(source, base)?.into();
        checks.extend([
            Box::new(heap_table::bind(source, base)) as Box<dyn culprit_check_kit::Check>,
            Box::new(compile_pressure::bind()),
            Box::new(compile_queue::bind(source, base)),
            Box::new(compilation_policy::bind(source, base)),
            Box::new(sync_stats_refresh::bind(source, base)),
            Box::new(tier_limit::bind()),
            Box::new(last_page_insert::bind(source, base)),
            Box::new(log_reuse_blocked::bind(source, base)),
            Box::new(storage_capacity::bind(source, base)),
            Box::new(memory_grant::bind(source, base).0),
            Box::new(memory_queue::bind(source, base)),
            Box::new(hot_rows::bind(source, base)),
            Box::new(lock_escalations::bind(source, base)),
        ]);
        Ok(checks)
    }

    fn key_lookup_rule(&self) -> Option<culprit_model::plan::PlanRuleId> {
        Some(culprit_mssql_portable::plan::MssqlPlanRule::KeyLookups.id())
    }

    fn check_plan_warnings(
        &self,
        plan: culprit_plans::insights::PlanInput<'_>,
        query: &crate::QueryStat,
        insights: &[culprit_model::plan::PlanInsight],
        statistics: &[culprit_model::catalog::StatisticsInfo],
        tables: &[culprit_model::catalog::TableStat],
    ) -> culprit_check_kit::plan_warnings::NativeWarnings {
        culprit_mssql::plan_warnings::read(
            plan.wire(),
            &query.id,
            &query.text,
            query.parameters.as_deref(),
            insights,
            statistics,
            tables,
        )
    }

    fn retained_catalog(&self) -> Box<dyn catalogs::CatalogProjection> {
        Box::new(catalogs::SqlServerRelations::default())
    }

    fn jobs_declaration(&self) -> Option<&'static culprit_check_kit::sections::JobsDecl> {
        Some(&culprit_mssql::agent_jobs::JOBS_SECTION)
    }

    fn read_committed_snapshot_off(&self, snapshot: &crate::SnapshotDraft) -> bool {
        culprit_mssql::optimizer_requests::read_committed_snapshot_off(crate::analysis::config::value(
            snapshot,
            &["is_read_committed_snapshot_on"],
        ))
    }

    fn permits_table_index_advice(&self, snapshot: &crate::SnapshotDraft, schema: &str, table: &str) -> bool {
        crate::analysis::indexes::permits_table_index_advice_in(snapshot, crate::engine_ids::MSSQL, schema, table)
    }

    fn check_contributions(
        &self,
        source: crate::ResolvedSnapshot<'_>,
        origin: culprit_model::SectionProvenance,
    ) -> crate::Result<Option<culprit_check_kit::Contributions>> {
        let snapshot = source.wire();
        let access = crate::EngineAccess::admitted(source.engine());
        let config_cases = crate::analysis::config::query_store::query_store_contribution(snapshot, access)?;
        let automatic_plan_correction = crate::analysis::tuning::automatic_plan_correction(snapshot)
            .map(|enabled| culprit_check_kit::Contributed::new(origin, enabled));
        Ok(Some(culprit_check_kit::Contributions { config_cases, automatic_plan_correction, ..Default::default() }))
    }

    fn configuration_check<'s>(
        &self,
        snapshot: &'s crate::SnapshotDraft,
        access: crate::EngineAccess,
        plans: crate::CheckPlans<'_>,
    ) -> crate::Result<Option<Box<dyn culprit_check_kit::Check + 's>>> {
        Ok(Some(Box::new(crate::analysis::checks::mssql::config::MssqlConfigDiagnosis::from_snapshot(
            snapshot, access, plans,
        )?)))
    }

    fn worker_queue(
        &self,
        snapshot: &crate::SnapshotDraft,
        access: crate::EngineAccess,
    ) -> Option<culprit_check_kit::worker_queue::WorkerQueue> {
        use crate::analysis::pressure::{app_queries_in, signal};
        use culprit_mssql::worker_queue::{QUALIFYING_WAIT_MS, assess};
        let waiting = signal(snapshot, crate::signal_id::THREADPOOL_WAITING).unwrap_or(0.0);
        let total = signal(snapshot, crate::signal_id::THREADPOOL_WAIT_MS);
        let database_history = snapshot.server.on(crate::Platform::AzureSqlDatabase)
            || app_queries_in(snapshot, access).any(|query| {
                query
                    .observed_wait_ms(crate::telemetry::WaitClass::Workers)
                    .is_some_and(|wait_ms| wait_ms >= QUALIFYING_WAIT_MS)
            });
        assess(waiting, total, snapshot.pressure.as_ref().and_then(|pressure| pressure.uptime_hours), database_history)
    }

    fn stale_statistics(&self, snapshot: &crate::SnapshotDraft) -> Vec<culprit_check_kit::statistics::StaleStatistics> {
        let level = snapshot.setting("compatibility_level").and_then(|setting| setting.value.trim().parse().ok());
        culprit_mssql::stale_statistics::assess(&snapshot.statistics, level, |schema, table| {
            snapshot.table(schema, table).and_then(|table| table.rows)
        })
    }

    fn automatic_statistics_updates(&self, snapshot: &crate::SnapshotDraft) -> bool {
        culprit_mssql::stale_statistics::automatic_updates(
            snapshot.setting("is_auto_update_stats_on").map(|setting| setting.value.as_str()),
        )
    }

    fn record_profile(&self) -> Option<&'static super::Profile> {
        Some(&culprit_mssql_portable::PROFILE)
    }

    fn archive_placeholder_sources(&self) -> &'static [&'static str] {
        ARCHIVE_PLACEHOLDERS
    }
    fn snapshot_opt_in_sources(&self, opt_in: crate::SnapshotOptIn) -> &'static [&'static str] {
        use crate::telemetry::{
            INSTANCE_RESOURCES_SOURCE, MSSQL_AGENT_CONTEXT_SOURCE, MSSQL_AGENT_HISTORY_SOURCE, MSSQL_AGENT_JOBS_SOURCE,
            MSSQL_AGENT_STEPS_SOURCE,
        };
        use crate::{SnapshotOptIn::*, source_id};

        match opt_in {
            SharedResources => &[source_id::MEMORY_CLERKS, source_id::SCHEDULERS, INSTANCE_RESOURCES_SOURCE],
            RequestMemory => &[source_id::CURRENT_REQUEST_MEMORY],
            SessionMemory => &[],
            PageWaitTargets => &[source_id::PAGE_WAIT_TARGETS],
            TaskSpace => &[source_id::TASK_SPACE],
            MemoryFailures => &[source_id::MEMORY_FAILURES],
            NativeFailures => &[
                source_id::NATIVE_FAILURES,
                MSSQL_AGENT_JOBS_SOURCE,
                MSSQL_AGENT_STEPS_SOURCE,
                MSSQL_AGENT_HISTORY_SOURCE,
                MSSQL_AGENT_CONTEXT_SOURCE,
            ],
        }
    }

    fn snapshot_opt_in_has_evidence(&self, opt_in: crate::SnapshotOptIn, snapshot: &crate::SnapshotDraft) -> bool {
        use crate::{SnapshotOptIn::*, facts::mssql};
        match opt_in {
            RequestMemory => {
                snapshot.pressure.as_ref().is_some_and(|pressure| pressure.native.request_memory.is_some())
            }
            PageWaitTargets => mssql::page_waits(snapshot).is_some(),
            TaskSpace => mssql::task_space(snapshot).is_some(),
            MemoryFailures => mssql::memory_failures(snapshot).is_some(),
            NativeFailures => mssql::extended_events(snapshot).is_some() || mssql::agent_jobs(snapshot).is_some(),
            SharedResources => {
                let answers = |source: &str| self.snapshot_opt_in_sources(SharedResources).contains(&source);
                snapshot
                    .pressure
                    .as_ref()
                    .and_then(|pressure| pressure.native.instance_resources.as_deref())
                    .is_some_and(|read| answers(&read.source.source) && read.is_valid())
                    || mssql::memory_clerks(snapshot).is_some_and(|read| {
                        read.description.target.engine() == snapshot.server.engine
                            && read.memory_clerk_source().is_ok_and(|coverage| answers(&coverage.source))
                    })
            }
            SessionMemory => false,
        }
    }

    fn editor_catalog_queries(&self) -> Option<EditorCatalogQueries> {
        Some(EDITOR_CATALOG)
    }

    fn execution_task_wait(&self, native_type: &str) -> Option<crate::telemetry::ExecutionTaskWaitKind> {
        execution_profile::wait_kind(native_type)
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

    fn operational_dashboard(&self) -> OperationalDashboard {
        OperationalDashboard::ReplicaLag {
            empty_status: crate::TileStatus::Good,
            empty_message: key!("view.dashboard.replication.none_mssql"),
        }
    }

    fn missing_wait_evidence(&self) -> MissingWaitEvidence {
        MissingWaitEvidence::WaitCounters
    }

    fn normalize_native_settings_version(
        &self,
        format: crate::telemetry::NativeSettingsFormat,
        raw_version: &str,
    ) -> Option<String> {
        use crate::telemetry::NativeSettingsFormat;
        use std::ops::RangeInclusive;
        // SQL Server 2016 (13) through SQL Server 2025 (17); Azure SQL Managed Instance starts at v12 (12).
        const SUPPORTED_MSSQL_SETTINGS_MAJOR: RangeInclusive<u32> = 13..=17;
        const SUPPORTED_MANAGED_INSTANCE_SETTINGS_MAJOR: RangeInclusive<u32> = 12..=17;
        let major = raw_version.parse::<u32>().ok().filter(|n| n.to_string() == raw_version)?;
        match format {
            NativeSettingsFormat::MssqlSettings => {
                SUPPORTED_MSSQL_SETTINGS_MAJOR.contains(&major).then(|| format!("{major}.0"))
            }
            NativeSettingsFormat::AzureSqlManagedInstanceSettings => {
                SUPPORTED_MANAGED_INSTANCE_SETTINGS_MAJOR.contains(&major).then(|| format!("{major}.0"))
            }
            _ => None,
        }
    }

    fn performance_counters(&self) -> Option<&'static crate::telemetry::PerformanceCounterProfile> {
        Some(&performance_counters::PROFILE)
    }

    fn client_result_output_wait_type(&self) -> Option<&'static str> {
        // https://learn.microsoft.com/troubleshoot/sql/database-engine/performance/troubleshoot-query-async-network-io
        Some("ASYNC_NETWORK_IO")
    }

    fn native_wait_mechanism(&self, native_type: &str) -> Option<crate::telemetry::WaitMechanism> {
        use crate::telemetry::{LogRateGovernanceReason as Reason, WaitMechanism};
        if self.client_result_output_wait_type() == Some(native_type) {
            return Some(WaitMechanism::ClientResultOutput);
        }
        // Native role mapping, not translated role_desc. Keep DESTAGE (long-term log storage) separate from
        // LOCALDESTAGE (log service). https://learn.microsoft.com/sql/relational-databases/system-functions/sys-dm-hs-database-log-rate
        let reason = match native_type {
            "RBIO_RG_STORAGE" => Reason::PageServerLogApply,
            "RBIO_RG_REPLICA" => Reason::ReplicaLogApply,
            "RBIO_RG_LOCALDESTAGE" => Reason::LogServiceDestage,
            "RBIO_RG_DESTAGE" => Reason::LogStorageDestage,
            "RBIO_RG_GEOREPLICA" => Reason::GeoReplicaLogApply,
            "RBIO_RG_STORAGE_CHECKPOINT" => Reason::PageServerCheckpoint,
            "RBIO_RG_MIGRATION_TARGET" => Reason::MigrationTargetLogApply,
            _ => return None,
        };
        Some(WaitMechanism::LogRateGovernance(reason))
    }

    fn native_wait_class(&self, native_type: &str) -> Option<crate::telemetry::WaitClass> {
        use crate::telemetry::{WaitClass, mssql_lock_wait_type};
        if let Some(mechanism) = self.native_wait_mechanism(native_type) {
            return Some(mechanism.class());
        }
        let upper = native_type.to_ascii_uppercase();
        Some(match upper.as_str() {
            "ASYNC_IO_COMPLETION" | "IO_COMPLETION" => WaitClass::Io,
            "WRITELOG" => WaitClass::Log,
            "THREADPOOL" => WaitClass::Workers,
            "SOS_SCHEDULER_YIELD" => WaitClass::Cpu,
            // Only the exact compiler wait takes precedence over the memory semaphore family.
            "RESOURCE_SEMAPHORE_QUERY_COMPILE" | "WAIT_ON_SYNC_STATISTICS_REFRESH" => WaitClass::Compilation,
            "CMEMTHREAD" => WaitClass::Memory,
            "ASYNC_NETWORK_IO" => WaitClass::Network,
            wait if mssql_lock_wait_type(wait) => WaitClass::Lock,
            wait if wait.starts_with("PAGEIOLATCH") || wait.starts_with("BACKUPIO") => WaitClass::Io,
            wait if wait.starts_with("PAGELATCH") || wait.starts_with("LATCH_") => WaitClass::Latch,
            wait if wait.contains("LOG_RATE_GOVERNOR")
                || wait.starts_with("LOGBUFFER")
                || wait.starts_with("HADR_SYNC_COMMIT") =>
            {
                WaitClass::Log
            }
            // Resource Governor uses an idle consumer to enforce the pool's CPU cap.
            "RESOURCE_GOVERNOR" | "RESOURCE_GOVERNOR_IDLE" => WaitClass::Cpu,
            "HTBUILD" | "HTBUILD_AGG" | "HTBUILD_JOIN" | "HTDELETE" | "HTDELETE_AGG" | "HTDELETE_JOIN" | "HTMEMO"
            | "HTREINIT" | "HTREPARTITION" => WaitClass::Parallelism,
            wait if ["CXPACKET", "CXCONSUMER", "CXSYNC", "EXCHANGE", "BMP"]
                .iter()
                .any(|prefix| wait.starts_with(prefix)) =>
            {
                WaitClass::Parallelism
            }
            wait if wait.starts_with("RESOURCE_SEMAPHORE") => WaitClass::Memory,
            wait if wait.starts_with("NET_") => WaitClass::Network,
            _ => return None,
        })
    }

    fn requires_local_catalog_owner_without_incarnation(&self) -> bool {
        true
    }

    fn modify_existing_index(&self, change: &ExistingIndexChange<'_>) -> ExistingIndexAdvice {
        match mssql_widening(change) {
            Ok(advice) => advice,
            Err(_) => change.separate_index(|| t!("view.plan_advice.index.definitions_unavailable")),
        }
    }

    fn wait_report_notes(
        &self,
        snapshot: &crate::SnapshotDraft,
        scope: crate::WaitScope,
        _io_timing_change: Option<&SettingChange>,
    ) -> Vec<String> {
        use crate::SourceState::{Collected, Empty, Unavailable};

        if scope != crate::WaitScope::SinceStartup {
            return Vec::new();
        }
        let totals = if snapshot.server.platform().is_some_and(|p| p.is_azure_sql_database()) {
            t!("view.waits.query_store.database_totals")
        } else {
            t!("view.waits.query_store.totals")
        };
        let state = snapshot.setting("query_store_options.actual_state_desc").map(|s| s.value.to_ascii_uppercase());
        let mode = state.as_deref().and_then(super::QueryStoreReadMode::from_native);
        let options = snapshot.source_outcome(crate::source_id::QUERY_STORE_SETTINGS);
        let saved_reason =
            |source: &crate::SourceOutcome| source.reason.as_ref().map(|reason| reason.message().render());
        let azure = snapshot.server.platform().is_some_and(|p| p.is_azure_sql());
        let major: u32 = snapshot.server.version.split('.').next().and_then(|v| v.parse().ok()).unwrap_or(0);
        let sentences = if let Some(source) = options.filter(|source| source.state == Unavailable) {
            let reason = saved_reason(source).unwrap_or_else(|| t!("provider.mssql.capability.query_store_options"));
            vec![totals, reason]
        } else if !azure && major > 0 && major < 14 {
            vec![totals, t!("view.waits.query_store.old_version", product = &snapshot.server.product)]
        } else if state.as_deref() == Some("OFF") {
            let sql = "ALTER DATABASE CURRENT SET QUERY_STORE = ON (OPERATION_MODE = READ_WRITE, WAIT_STATS_CAPTURE_MODE = ON);";
            vec![totals, t!("view.waits.query_store.off", sql = sql)]
        } else if mode.is_none() {
            let reason = match state {
                Some(native) => t!("provider.mssql.capability.query_store_state", state = &native, native = &native),
                None => t!("provider.mssql.capability.query_store_options"),
            };
            vec![totals, reason]
        } else {
            let capture = snapshot.setting("query_store_options.wait_stats_capture_mode_desc");
            match capture.map(|setting| setting.value.to_ascii_uppercase()).as_deref() {
                Some("ON") => match snapshot.source_outcome(crate::source_id::QUERY_WAITS) {
                    Some(source) if matches!(source.state, Collected | Empty) => {
                        vec![t!("view.waits.query_store.no_waits"), totals]
                    }
                    Some(source) if let Some(reason) = saved_reason(source) => vec![totals, reason],
                    _ => vec![totals],
                },
                Some("OFF") if mode == Some(super::QueryStoreReadMode::ReadCaptureSecondary) => {
                    vec![totals, t!("common.query_store.primary_configuration")]
                }
                Some("OFF") => {
                    let sql = "ALTER DATABASE CURRENT SET QUERY_STORE (WAIT_STATS_CAPTURE_MODE = ON);";
                    vec![
                        t!("view.waits.query_store.not_capturing"),
                        totals,
                        t!("view.waits.query_store.turn_on", sql = sql),
                    ]
                }
                _ => {
                    let reason =
                        options.and_then(saved_reason).unwrap_or_else(|| t!("provider.mssql.query_waits.not_captured"));
                    vec![totals, reason]
                }
            }
        };
        vec![sentences.join(" ")]
    }
}

pub use culprit_mssql::query_store::QueryStoreReadMode;

mod commit_pipeline;

const MIN_NEVER_CHECKED_DB_AGE_DAYS: f64 = 14.0;

/// Derive conservative `DBCC CHECKDB` age in days for SQL Server / Azure SQL Managed Instance writable primaries.
/// Azure SQL Database manages physical page verification in cloud storage and reports `1900-01-01`, so it stays `None`.
pub fn integrity_check_age_days(
    properties: &crate::telemetry::DatabasePropertiesObservation,
    is_azure_sql_database: bool,
) -> Option<f64> {
    if is_azure_sql_database
        || properties.in_standby == Some(true)
        || properties.catalog_read_only == Some(true)
        || properties.updateability.as_deref().is_some_and(|u| u.eq_ignore_ascii_case("READ_ONLY"))
        || matches!(
            &properties.local_replica_role,
            Some(crate::telemetry::MssqlDatabaseReplicaRole::LocalAvailabilityGroup { is_primary: Some(false), .. })
        )
    {
        return None;
    }
    let raw = properties.last_good_checkdb_without_offset.as_deref()?.trim();
    if raw.starts_with("1900-01-01") {
        let created = properties.catalog_created_without_offset.as_deref()?;
        let created_age = crate::posture::conservative_offset_free_age_days(created, &properties.observed_at)?;
        return (created_age > MIN_NEVER_CHECKED_DB_AGE_DAYS).then_some(created_age);
    }
    crate::posture::conservative_offset_free_age_days(raw, &properties.observed_at)
}

fn mssql_widening(change: &ExistingIndexChange<'_>) -> crate::Result<ExistingIndexAdvice> {
    use culprit_model::SqlIdent;
    use culprit_mssql::index_widening::{
        ExistingIndex, IndexFilter, IndexKey, IndexTarget, WideningDecision, assess_widening,
    };

    let index = change.index;
    let schema = SqlIdent::new(&index.schema)?;
    let table = SqlIdent::new(&index.table)?;
    let name = SqlIdent::new(&index.name)?;
    let target = IndexTarget { schema: &schema, table: &table, name: &name };
    let keys = index
        .columns
        .iter()
        .map(|key| {
            let (column, descending) = key.strip_suffix(" DESC").map_or((key.as_str(), false), |column| (column, true));
            Ok(IndexKey { column: SqlIdent::new(column)?, descending })
        })
        .collect::<crate::Result<Vec<_>>>()?;
    let identifiers = |names: &[String]| names.iter().map(SqlIdent::new).collect::<crate::Result<Vec<_>>>();
    let includes = identifiers(&index.include)?;
    let requested = identifiers(change.requested)?;
    let existing = ExistingIndex {
        target,
        keys: &keys,
        includes: &includes,
        filter: index.filter.as_deref().map_or(IndexFilter::Unfiltered, IndexFilter::CatalogPredicate),
        unique: index.is_unique,
        clustered: index.is_clustered,
        primary_key: index.is_primary_key,
        disabled: index.is_disabled,
        size_bytes: index.size_bytes,
    };
    Ok(match assess_widening(change.admitted_server(), &existing, &requested)? {
        WideningDecision::Applicable(assessment) => ExistingIndexAdvice::Applicable(assessment.word()),
        WideningDecision::Refused(refusal) => ExistingIndexAdvice::Refused(refusal.word(target, &requested)),
    })
}

#[cfg(test)]
mod posture_tests {
    use super::integrity_check_age_days;
    use crate::telemetry::{
        DatabasePropertiesObservation, DatabasePropertyCode, MssqlDatabaseReplicaRole, MssqlDatabaseReplicaRoleSource,
    };

    fn sample_properties() -> DatabasePropertiesObservation {
        DatabasePropertiesObservation {
            database: "orders".into(),
            native_database_id: "7".into(),
            catalog_database_id: "7".into(),
            catalog_created_without_offset: Some("2025-01-01T00:00:00".into()),
            local_replica_role: Some(MssqlDatabaseReplicaRole::NotInAvailabilityGroup {
                observed_at: "2026-03-20T12:00:00Z".into(),
            }),
            observed_at: "2026-03-20T12:00:00Z".into(),
            catalog_state: DatabasePropertyCode { code: Some(0), description: Some("ONLINE".into()) },
            user_access: DatabasePropertyCode { code: Some(0), description: Some("MULTI_USER".into()) },
            updateability: Some("READ_WRITE".into()),
            catalog_read_only: Some(false),
            in_standby: Some(false),
            collation: None,
            compatibility_level: Some(160),
            snapshot_isolation: DatabasePropertyCode { code: None, description: None },
            read_committed_snapshot: None,
            auto_shrink: None,
            auto_create_statistics: None,
            auto_update_statistics: None,
            auto_update_statistics_async: None,
            forced_parameterization: None,
            query_store_enabled: None,
            broker_enabled: None,
            page_verify: DatabasePropertyCode { code: Some(2), description: Some("CHECKSUM".into()) },
            recovery_model: DatabasePropertyCode { code: Some(1), description: Some("FULL".into()) },
            delayed_durability: DatabasePropertyCode { code: None, description: None },
            containment: DatabasePropertyCode { code: None, description: None },
            encrypted: None,
            ledger_enabled: None,
            change_feed_enabled: None,
            published: None,
            subscribed: None,
            merge_published: None,
            distributor: None,
            accelerated_recovery_enabled: None,
            last_good_checkdb_without_offset: Some("2026-02-18T12:00:00".into()),
            target_recovery_time_seconds: Some(60),
        }
    }

    #[test]
    fn mssql_integrity_check_skips_azure_sql_db_and_replicas_and_handles_never_checked_databases() {
        let props = sample_properties();
        assert!(integrity_check_age_days(&props, true).is_none(), "Azure SQL DB must stay None");

        let mut secondary = props.clone();
        secondary.local_replica_role = Some(MssqlDatabaseReplicaRole::LocalAvailabilityGroup {
            source: MssqlDatabaseReplicaRoleSource::HadrDatabaseReplicaStates,
            observed_at: "2026-03-20T12:00:00Z".into(),
            replica_id: "11111111-2222-3333-4444-555555555555".into(),
            group_database_id: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".into(),
            is_primary: Some(false),
        });
        assert!(integrity_check_age_days(&secondary, false).is_none());

        let age = integrity_check_age_days(&props, false).unwrap();
        assert!(age > 29.0 && age < 30.0);

        let mut never_checked_young = props.clone();
        never_checked_young.last_good_checkdb_without_offset = Some("1900-01-01T00:00:00".into());
        never_checked_young.catalog_created_without_offset = Some("2026-03-15T12:00:00".into());
        assert!(integrity_check_age_days(&never_checked_young, false).is_none());

        let mut never_checked_old = props;
        never_checked_old.last_good_checkdb_without_offset = Some("1900-01-01T00:00:00".into());
        assert!(integrity_check_age_days(&never_checked_old, false).unwrap() > 400.0);
    }
}

//! PostgreSQL, including the managed services (RDS, Aurora, Azure, Cloud SQL).

use super::*;
use crate::dialect::{IndexKeys, NewIndex, included, unique};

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

pub(super) fn session_reset_advice(command: &str) -> Option<String> {
    matches!(command, "discard" | "reset").then(|| t!("core.engines.postgres.session_reset"))
}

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

impl EngineSpec for Postgres {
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

    fn connection_option(&self, normalized: &str) -> Option<&'static str> {
        (normalized == "culpritaggregatefreshness").then_some(crate::telemetry::TIMESCALE_FRESHNESS_OPTION)
    }
    fn plan_work_threshold(&self, _is_mariadb: bool, _has_row_cost_basis: bool) -> Option<f64> {
        Some(250.0)
    }
    fn parallel_thread_rows_include_leader(&self) -> Option<bool> {
        Some(false)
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
    fn native_wait_mechanism(&self, native_type: &str) -> Option<crate::telemetry::WaitMechanism> {
        (native_type == "Client: ClientWrite").then_some(crate::telemetry::WaitMechanism::ClientResultOutput)
    }

    #[cfg(feature = "telemetry")]
    fn native_wait_class(&self, native_type: &str) -> Option<crate::telemetry::WaitClass> {
        postgres_wait_class(self.native_wait_mechanism(native_type), native_type)
    }
    fn deadlock_retry_detail(&self) -> Option<String> {
        Some(t!("core.deadlock.fix.retry.detail_code", code = "SQLSTATE 40P01"))
    }
    fn index_write_accounting(&self) -> IndexWriteAccounting {
        IndexWriteAccounting::NonHotRows
    }
    fn query_family_grouping(&self) -> Option<QueryFamilyGrouping> {
        Some(QueryFamilyGrouping::NormalizedValueLists)
    }
    fn lock_history(&self, _server: &ServerInfo) -> LockHistory {
        LockHistory { capture: LockCapture::LogLockWaits, label: key!("support.lock_holder.log.postgres") }
    }
    fn uuid_storage(&self) -> Option<UuidStorage> {
        Some(UuidStorage { data_type: "uuid", cost_context: "postgres" })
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
    fn default_database(&self) -> &'static str {
        "postgres"
    }
    fn system_databases(&self) -> &'static [&'static str] {
        &["template0", "template1"]
    }
    fn default_port(&self) -> Option<u16> {
        Some(5432)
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
    fn session_id_format(&self) -> SessionIdFormat {
        SessionIdFormat::NativeId
    }
    fn cleanup_evidence(&self) -> CleanupEvidence {
        CleanupEvidence::TransactionHorizons
    }
    fn evidence_presentation(&self) -> EvidencePresentation {
        EvidencePresentation {
            storage_about: key!("ui.beyond_time.storage.about_postgres").into(),
            storage_untimed: key!("ui.beyond_time.storage.untimed_postgres").into(),
            health_empty: key!("ui.health.empty_hint").into(),
            generic_plan_context: key!("ui.plan_surface.generic_settings").into(),
            statistics_freshness: StatisticsFreshness::PerTable,
            statistics_absence_known: true,
            workload_windowed_by_default: false,
            deadlock_source: key!("ui.deadlocks.source.postgres").into(),
            wait_history: key!("ui.waits_panel.no_history.postgres").into(),
            deadlock_time_window: false,
            retained_actual_plans: false,
        }
    }

    fn connection_security(&self) -> Option<crate::ConnectionSecuritySpec> {
        Some(connection_security())
    }

    fn partition_tail(&self) -> PartitionTail {
        PartitionTail::FromCatalog
    }
    fn products(&self) -> &'static [ProductSpec] {
        const PRODUCTS: &[ProductSpec] = &[
            ProductSpec::primary(DatabaseProduct::Postgres, "PostgreSQL", key!("core.engines.postgres.plan_format")),
            ProductSpec::variant(
                DatabaseProduct::Timescale,
                "TimescaleDB",
                "TimescaleDB",
                key!("core.engines.postgres.timescale_plan_format"),
            ),
        ];
        PRODUCTS
    }
    fn unused_index_advice(&self, _server: &ServerInfo, table_kind: Option<&str>) -> String {
        if matches!(table_kind, Some("hypertable" | "timescale-chunk" | "timescale-unresolved")) {
            t!("core.engines.postgres.unused_index.hypertable")
        } else {
            t!("core.engines.postgres.unused_index.concurrently")
        }
    }
    fn session_advice(&self, command: &str) -> Option<String> {
        session_reset_advice(command)
    }
    fn constraint_validation(&self) -> ConstraintValidation {
        ConstraintValidation::CheckExclusion
    }
    fn statement_metrics(&self) -> StatementMetrics {
        StatementMetrics::pg_stat_statements(WriteLog::Wal)
    }
    fn signal_scope(&self, _server: &ServerInfo, key: &str) -> crate::MeasurementScope {
        if matches!(key, "connections" | "checkpoints" | "checkpoints-requested") {
            crate::MeasurementScope::Server
        } else {
            crate::MeasurementScope::Database
        }
    }

    fn wait_sampling(&self) -> Option<WaitSampling> {
        Some(WaitSampling::Sessions)
    }
    fn sql_syntax(&self) -> SqlSyntax {
        SqlSyntax::Postgres
    }
    fn deadlock_limitation(&self) -> Option<String> {
        Some(t!("core.engines.postgres.deadlocks"))
    }
    fn inactive_index_state(&self, _server: &ServerInfo) -> crate::IndexState {
        crate::IndexState::Invalid
    }
    fn page_size_kb(&self) -> Option<u32> {
        Some(8)
    }
    fn limitation_keys(&self) -> &'static [CatalogKey<'static>] {
        &[
            catalog_key!("core.engines.postgres.limitation.pg_stat_statements"),
            catalog_key!("core.engines.postgres.limitation.generic_plan"),
            catalog_key!("core.engines.postgres.limitation.logs"),
        ]
    }

    fn connect(&self) -> Connect {
        Connect::server("PostgreSQL", "postgres://app@db.example.com:5432/shop", key!("core.engines.postgres.accepts"))
    }

    fn abilities(&self) -> EngineAbilities {
        SERVER
    }

    fn estimated_plans_label(&self) -> CatalogKey<'static> {
        catalog_key!("core.engines.estimated_plans.explain")
    }

    fn session_actions(&self) -> Vec<SessionAction> {
        vec![SessionAction::Cancel, SessionAction::Terminate]
    }

    fn refusal(&self, ability: Ability) -> Refusal {
        match ability {
            Ability::LastActualPlan => Refusal::new(
                catalog_key!("core.engines.postgres.refusal.last_actual_plan"),
                Some(catalog_key!("core.engines.postgres.refusal.last_actual_plan_hint")),
            ),
            Ability::OperatorProgress => Refusal::new(
                catalog_key!("core.engines.postgres.refusal.operator_progress"),
                Some(catalog_key!("core.engines.refusal.operator_progress_hint")),
            ),
            _ => Refusal::cant(),
        }
    }

    fn is_reserved_identifier(&self, token: &str) -> bool {
        super::pg_identifiers::is_reserved(token, super::pg_identifiers::POSTGRES)
    }

    fn dialect(&self) -> &'static dyn Dialect {
        &Postgres
    }

    fn table_dialect(&self, kind: Option<&str>) -> &'static dyn Dialect {
        match kind {
            Some("hypertable" | "timescale-chunk") => &super::timescale::Timescale { per_chunk: true },
            Some("timescale-unresolved") => &super::timescale::Timescale { per_chunk: false },
            _ => self.dialect(),
        }
    }

    fn change_setting(&self, _server: &ServerInfo, name: &str, value: &str) -> SettingChange {
        // ALTER SYSTEM writes postgresql.auto.conf, whose grammar rejects embedded line feeds.
        let literal = self.sql_syntax().setting_literal(value).filter(|_| !value.contains('\n'));
        SettingChange {
            how: t!("core.engines.postgres.change_setting", name = name, value = value),
            sql: literal.map(|literal| format!("ALTER SYSTEM SET {name} = {literal};\nSELECT pg_reload_conf();")),
        }
    }

    fn database_setting(&self, server: &ServerInfo, name: &str, value: &str) -> Option<SettingChange> {
        if !USER_SETTINGS.iter().any(|s| s.eq_ignore_ascii_case(name)) {
            return None;
        }
        Some(SettingChange {
            how: t!("core.engines.postgres.database_setting", name = name, value = value),
            sql: self.sql_syntax().setting_literal(value).map(|literal| {
                format!("ALTER DATABASE {} SET {name} = {literal};", Dialect::quote(self, &server.database))
            }),
        })
    }

    #[cfg(feature = "telemetry")]
    fn modify_existing_index(&self, change: &ExistingIndexChange<'_>) -> ExistingIndexAdvice {
        if !change.index.is_disabled {
            return change.separate_index(|| t!("common.widen_index.postgres", index = &change.index.name));
        }
        let name = change.qualified_name();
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
    fn refresh_statistics(&self, target: &str) -> Fix {
        Fix {
            summary: t!("core.engines.postgres.refresh_statistics.summary"),
            sql: self.dialect().refresh_statistics(target).map(|analyze| {
                format!("{analyze}\nALTER TABLE {target} SET (autovacuum_analyze_scale_factor = 0.02);")
            }),
            cost: Some(t!("core.engines.postgres.refresh_statistics.cost")),
        }
    }

    fn wait_not_per_statement(&self, _server: &ServerInfo, category: &str) -> String {
        match category {
            "io" => t!("core.engines.postgres.wait_not_per_statement.io"),
            _ => t!("core.engines.postgres.wait_not_per_statement.other", now = t!("core.dashboard.tile.now")),
        }
    }

    fn index_advice_sources(&self, _server: &ServerInfo, _has_workload: bool) -> Option<String> {
        Some(t!("core.engines.postgres.index_advice_sources"))
    }

    #[cfg(feature = "telemetry")]
    fn storage_file_label(&self, kind: crate::FileKind, _database: Option<&str>, _name: &str) -> String {
        match kind {
            crate::FileKind::Log => t!("view.dashboard.storage.file.wal"),
            crate::FileKind::Temp => t!("view.dashboard.storage.file.temp"),
            _ => t!("view.dashboard.storage.file.data"),
        }
    }

    fn missing_storage_latency_reason(
        &self,
        track_io_timing_off: bool,
        _has_performance_schema: bool,
        _family: &str,
    ) -> String {
        if track_io_timing_off {
            t!("view.dashboard.storage.postgres_untimed")
        } else {
            t!("view.dashboard.storage.none")
        }
    }

    fn missing_connection_signal_reason(&self, version: &str) -> String {
        if !crate::version_at_least(version, [14, 0, 0]) {
            t!("view.dashboard.connections.postgres_old")
        } else {
            t!("view.dashboard.connections.none")
        }
    }

    fn missing_unfinished_runs_reason(&self, _is_slow_log: bool, _app_log: Option<&str>, _family: &str) -> String {
        t!("view.dashboard.failures.postgres")
    }

    fn workload_window_start_is_exact_reset(&self) -> bool {
        true
    }

    fn online_index_ddl(&self) -> super::OnlineIndexDdlKind {
        super::OnlineIndexDdlKind::PostgresConcurrently
    }

    fn supports_vacuum_and_not_valid_constraints(&self) -> bool {
        true
    }

    fn check_support(&self) -> CheckSupport {
        CheckSupport {
            deadlocks: true,
            over_indexed: true,
            index_usage_or_filtered: true,
            scan_heavy: true,
            btree_duplicate_or_fk: true,
            stale_stats: true,
            config: true,
            server_posture: true,
            network_and_backup_posture: true,
            operational_signals: true,
            chatty_query: true,
            query_plans_or_regression: true,
            failing_query: false,
            large_rows_or_log_or_planning: true,
            untrusted_or_query_family: true,
        }
    }

    fn counter_reset_basis(&self) -> CounterResetBasis {
        CounterResetBasis::CompareWithServerStart
    }
    fn many_keys_phrase(&self, verb: &str) -> String {
        t!("queries.many_keys.postgres", verb = verb)
    }
    fn bulk_insert_phrase(&self) -> String {
        t!("queries.bulk_insert.postgres")
    }
    fn sequence_allocation_advice(&self, _server: &ServerInfo) -> SequenceAllocationAdvice {
        SequenceAllocationAdvice::CounterSequence(t!("check.chatty_query.sequence.postgres"))
    }
    fn plans_may_be_generic(&self) -> bool {
        true
    }
    fn tracks_heap_hot_updates(&self) -> bool {
        true
    }
    fn is_large_value_column_type(&self, data_type: &str) -> bool {
        let lower = data_type.to_ascii_lowercase();
        matches!(lower.as_str(), "text" | "bytea" | "json" | "jsonb" | "xml" | "varchar" | "character varying")
    }
    fn compresses_large_values_out_of_line(&self) -> bool {
        true
    }
    fn unstable_query_guidance(&self) -> UnstableQueryGuidance {
        UnstableQueryGuidance {
            verify_log_key: key!("check.unstable_query.verify.server_log"),
            storage_wait_key: key!("check.unstable_query.wait.storage_checkpoint"),
            referenced_lock: ReferencedKeyLockKind::KeyShare,
            query_store_waits_only: false,
            can_log_slow_waits: true,
            storage_comparison: StorageWaitComparison::Checkpoint,
        }
    }
    fn connection_churn_spec(&self, _server: &ServerInfo) -> Option<ConnectionChurnSpec> {
        Some(ConnectionChurnSpec {
            min_per_second: 2.0,
            check_long_session_length: true,
            check_high_pooled_reuse: false,
            check_thread_cache: false,
            detail: ConnectionChurnDetail::PostgresSessionLength,
            fix: ConnectionChurnFix::Static(key!("check.connection_churn.fix.postgres")),
        })
    }
    fn replica_lag_kind(&self) -> ReplicaLagKind {
        ReplicaLagKind::WalSlots
    }
    fn storage_file_grouping(&self) -> StorageFileGrouping {
        StorageFileGrouping::PostgresClusterFiles
    }
    fn connection_slot_uses_processes(&self) -> Option<bool> {
        Some(true)
    }
    fn supports_plan_trigger_timings(&self) -> bool {
        true
    }
    fn idle_in_transaction_prevention_advice(&self) -> String {
        t!("core.blocking.advice.prevent.postgres")
    }
    fn entra_allowed_host_suffixes(&self) -> &'static [&'static str] {
        &[".postgres.database.azure.com", ".postgres.database.usgovcloudapi.net", ".postgres.database.chinacloudapi.cn"]
    }
    fn azure_database_label(&self) -> &'static str {
        "Azure Database for PostgreSQL"
    }
    fn wait_log_category_meaning(&self) -> String {
        t!("core.waits.category.log.meaning.postgres")
    }
    fn wait_log_category_gist(&self) -> String {
        t!("core.waits.category.log.gist.postgres")
    }
    #[cfg(feature = "telemetry")]
    fn accepts_native_settings_format(&self, format: crate::telemetry::NativeSettingsFormat) -> bool {
        format == crate::telemetry::NativeSettingsFormat::PostgresSettings
    }
    #[cfg(feature = "telemetry")]
    fn native_failures_from_observations(
        &self,
        source: String,
        observed_from: String,
        observed_until: String,
        resource: Option<crate::telemetry::SharedResourceIdentity>,
        observations: &[crate::Observation],
    ) -> crate::Result<crate::facts::EngineFact> {
        use crate::ObservationBody;
        use crate::facts::{EngineFact, PostgresFact};
        use crate::telemetry::{CollectionStop, PostgresLogFailuresSnapshot};
        let invalid = || CollectionStop::InvalidPage.error();
        let mut rows = observations
            .iter()
            .map(|obs| match &obs.body {
                ObservationBody::Engine(EngineFact::Postgres(PostgresFact::PostgresLog(row))) => {
                    Ok(row.as_ref().clone())
                }
                _ => Err(invalid()),
            })
            .collect::<crate::Result<Vec<_>>>()?;
        rows.sort_by_key(|row| row.position);
        let snapshot =
            PostgresLogFailuresSnapshot { source, observed_from, observed_until, resource, observations: rows };
        snapshot
            .is_valid()
            .then(|| EngineFact::Postgres(PostgresFact::LogFailures(Box::new(snapshot))))
            .ok_or_else(invalid)
    }
    #[cfg(feature = "telemetry")]
    fn table_ddl_generated_column_clauses(&self, nullability: &str, default: Option<&str>) -> Option<Vec<String>> {
        Some(match default {
            Some(expr) if expr.starts_with("nextval(") => vec![nullability.into(), format!("DEFAULT {expr}")],
            Some(expr) => vec![format!("GENERATED ALWAYS AS ({expr}) STORED"), nullability.into()],
            None => vec!["GENERATED BY DEFAULT AS IDENTITY".into(), nullability.into()],
        })
    }

    fn metadata_only_type_widening(
        &self,
        old_base: &str,
        old_params: Option<(u32, Option<u32>)>,
        new_base: &str,
        new_params: Option<(u32, Option<u32>)>,
    ) -> bool {
        postgres_compatible_type_widening(old_base, old_params, new_base, new_params)
    }

    #[cfg(feature = "telemetry")]
    fn wait_report_scope_and_source(
        &self,
        snapshot: &crate::Snapshot,
        _attributed: bool,
    ) -> (crate::WaitScope, String) {
        let hours = snapshot.workload.as_ref().map(|w| w.measurement_hours());
        (
            crate::WaitScope::Statements,
            match hours {
                Some(hours) => {
                    t!("view.waits.source.pg_stat_statements_since_reset", window = crate::since_reset_span(hours))
                }
                None => t!("view.waits.source.pg_stat_statements"),
            },
        )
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

pub(super) fn postgres_compatible_type_widening(
    old_base: &str,
    old_params: Option<(u32, Option<u32>)>,
    new_base: &str,
    new_params: Option<(u32, Option<u32>)>,
) -> bool {
    match (old_base, new_base) {
        ("varchar", "varchar") => match (old_params, new_params) {
            (Some((old_len, None)), Some((new_len, None))) => new_len >= old_len,
            (_, None) => true,
            _ => false,
        },
        ("varchar" | "text", "text") => new_params.is_none(),
        ("numeric", "numeric") => match (old_params, new_params) {
            (Some((old_p, old_s)), Some((new_p, new_s))) => new_p >= old_p && old_s.unwrap_or(0) == new_s.unwrap_or(0),
            (_, None) => true,
            _ => false,
        },
        ("varbit", "varbit") => match (old_params, new_params) {
            (Some((old_len, None)), Some((new_len, None))) => new_len >= old_len,
            (_, None) => true,
            _ => false,
        },
        _ => false,
    }
}

impl Dialect for Postgres {
    fn quote(&self, ident: &str) -> String {
        pg_identifiers::quote(ident, pg_identifiers::POSTGRES)
    }

    fn create_index_with_keys(&self, index: &NewIndex, key_source: IndexKeys<'_>) -> Option<String> {
        let mut sql = format!(
            "CREATE {}INDEX CONCURRENTLY {}\n    ON {} ({})",
            unique(index),
            self.quote(index.name),
            index.target,
            key_source.render(self, index, false)
        );
        let include = included(self, index);
        if !include.is_empty() {
            sql.push_str(&format!("\n    INCLUDE ({})", include.join(", ")));
        }
        if let Some(filter) = index.filter {
            sql.push_str(&format!("\n    WHERE {filter}"));
        }
        sql.push(';');
        Some(sql)
    }

    fn drop_index(&self, schema: &str, _table: &str, index: &str) -> String {
        format!("DROP INDEX CONCURRENTLY {};", self.qualified(&[schema, index]))
    }

    fn refresh_statistics(&self, target: &str) -> Option<String> {
        Some(format!("ANALYZE {target};"))
    }

    fn end_session(&self, session: &str) -> Option<String> {
        Some(format!("SELECT pg_terminate_backend({session});"))
    }
}

pub(super) fn connection_security() -> crate::ConnectionSecuritySpec {
    crate::ConnectionSecuritySpec {
        modes: vec![
            crate::ConnectionSecurityMode::new(
                "disable",
                key!("ui.connection_security.mode.disabled"),
                key!("ui.connection_security.description.disabled"),
            )
            .aliases(&["disabled"])
            .permits_plaintext()
            .without_certificates(),
            crate::ConnectionSecurityMode::new(
                "prefer",
                key!("ui.connection_security.mode.preferred"),
                key!("ui.connection_security.description.preferred"),
            )
            .aliases(&["allow"])
            .permits_plaintext(),
            crate::ConnectionSecurityMode::new(
                "require",
                key!("ui.connection_security.mode.required"),
                key!("ui.connection_security.description.required"),
            )
            .ca_verifies_certificate(),
            crate::ConnectionSecurityMode::new(
                "verify-ca",
                key!("ui.connection_security.mode.verify_ca"),
                key!("ui.connection_security.description.verify_ca"),
            ),
            crate::ConnectionSecurityMode::new(
                "verify-full",
                key!("ui.connection_security.mode.verify_identity"),
                key!("ui.connection_security.description.verify_identity"),
            )
            .verifies_identity(),
        ],
        default_mode: "verify-full".into(),
        local_default_mode: "prefer".into(),
        mode_aliases: vec!["sslmode".into()],
        ca_aliases: vec!["sslrootcert".into()],
        mode_option: "sslmode".into(),
        ca_option: "sslrootcert".into(),
        trust_certificate_option: None,
        hostname_option: None,
    }
}

#[cfg(feature = "telemetry")]
mod commit_pipeline;

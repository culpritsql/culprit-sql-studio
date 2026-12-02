//! ClickHouse describes logged executions and MergeTree parts. Conventional B-tree index advice does not apply.
use super::*;
use crate::dialect::NewIndex;

pub(super) struct ClickHouse;

const PRIMARY_PRODUCT: ProductDescriptor = ProductDescriptor {
    id: "clickhouse",
    label: "ClickHouse",
    plan_format: key!("core.engines.clickhouse.plan_format"),
    prefix: None,
    wait_history_override: None,
    index_visibility: None,
    allows_set_persist: false,
    sequence_advice: None,
    histogram: None,
    slow_log_table_lock_time_counts_run: false,
    has_userstat_index_counters: false,
};

const PRODUCTS: &[ProductDescriptor] = &[PRIMARY_PRODUCT];

const EDITOR_CATALOG: EditorCatalogQueries = EditorCatalogQueries {
    columns: "/* culprit */ SELECT c.database, c.table, if(t.engine = 'View', 'VIEW', 'BASE TABLE'), c.name, c.type FROM system.columns AS c INNER JOIN system.tables AS t ON (t.database,t.name)=(c.database,c.table) WHERE c.database=currentDatabase() ORDER BY c.table,c.position",
    databases: "/* culprit */ SELECT name FROM system.databases ORDER BY name",
    supplemental: None,
};

impl NativeEngineSpec for ClickHouse {
    #[cfg(feature = "telemetry")]
    fn snapshot_opt_in_sources(&self, opt_in: crate::SnapshotOptIn) -> &'static [&'static str] {
        use crate::SnapshotOptIn::*;

        match opt_in {
            SharedResources => &[],
            RequestMemory => &[],
            SessionMemory => &[],
            PageWaitTargets => &[],
            TaskSpace => &[],
            MemoryFailures => &[],
            NativeFailures => &[],
        }
    }

    fn editor_catalog_queries(&self) -> Option<EditorCatalogQueries> {
        Some(EDITOR_CATALOG)
    }

    #[cfg(feature = "telemetry")]
    fn operational_dashboard(&self) -> OperationalDashboard {
        OperationalDashboard::ClickHouseSystemTables
    }

    #[cfg(feature = "telemetry")]
    fn missing_wait_evidence(&self) -> MissingWaitEvidence {
        MissingWaitEvidence::Unavailable { explanation: key!("core.engines.clickhouse.waits"), source: None }
    }

    #[cfg(feature = "telemetry")]
    fn modify_existing_index(&self, _change: &ExistingIndexChange<'_>) -> ExistingIndexAdvice {
        ExistingIndexAdvice::Refused(t!("core.engines.clickhouse.sort_key"))
    }

    #[cfg(feature = "telemetry")]
    fn table_ddl_captured_only(&self) -> Option<crate::i18n::Message> {
        Some(crate::message!("provider.clickhouse.ddl"))
    }
}

impl EngineSpec for ClickHouse {
    fn index_write_accounting(&self) -> IndexWriteAccounting {
        IndexWriteAccounting::Changes
    }
    fn lock_history(&self, _server: &ServerInfo) -> LockHistory {
        LockHistory {
            capture: LockCapture::Existing(key!("core.engines.clickhouse.inspect_query")),
            label: key!("core.engines.clickhouse.inspect_query"),
        }
    }
    fn connection_option(&self, normalized: &str) -> Option<&'static str> {
        match normalized {
            "culpritendpoints" => Some("culprit_endpoints"),
            "sslmode" => Some("sslmode"),
            "sslrootcert" | "sslca" => Some("sslrootcert"),
            _ => None,
        }
    }
    fn default_database(&self) -> &'static str {
        "default"
    }
    fn system_databases(&self) -> &'static [&'static str] {
        &["system", "information_schema"]
    }
    fn default_port(&self) -> Option<u16> {
        Some(8443)
    }
    fn products(&self) -> &'static [ProductDescriptor] {
        PRODUCTS
    }
    fn connect(&self) -> Connect {
        Connect::server(
            "ClickHouse",
            "clickhouse://reader@db.example.com:8443/analytics",
            key!("core.engines.clickhouse.accepts"),
        )
        .without_ssh()
    }
    fn connection_security(&self) -> Option<crate::ConnectionSecuritySpec> {
        use crate::ConnectionSecurityMode as Mode;
        Some(crate::ConnectionSecuritySpec {
            modes: vec![
                Mode::new(
                    "verify-full",
                    key!("ui.connection_security.mode.verify_identity"),
                    key!("ui.connection_security.description.verify_identity"),
                )
                .verifies_identity(),
                Mode::new(
                    "disable",
                    key!("ui.connection_security.mode.disabled"),
                    key!("ui.connection_security.description.disabled"),
                )
                .permits_plaintext()
                .without_certificates(),
            ],
            default_mode: "verify-full".into(),
            local_default_mode: "verify-full".into(),
            mode_aliases: vec!["sslmode".into()],
            mode_option: "sslmode".into(),
            ca_aliases: vec!["sslrootcert".into(), "sslca".into()],
            ca_option: "sslrootcert".into(),
            trust_certificate_option: None,
            hostname_option: None,
        })
    }
    fn abilities(&self) -> EngineAbilities {
        EngineAbilities {
            sessions: true,
            periods: true,
            sign_in: true,
            deadlocks: false,
            measures_runs: false,
            writes: false,
            wait_sample: false,
            last_actual_plan: false,
            operator_progress: false,
            plan_estimates: false,
        }
    }
    fn sql_syntax(&self) -> SqlSyntax {
        SqlSyntax::Clickhouse
    }
    fn dialect(&self) -> &'static dyn Dialect {
        &ClickHouse
    }
    fn evidence_presentation(&self) -> EvidencePresentation {
        EvidencePresentation {
            storage_about: key!("ui.beyond_time.storage.about").into(),
            storage_untimed: key!("ui.beyond_time.storage.untimed").into(),
            health_empty: key!("ui.health.empty_hint").into(),
            generic_plan_context: key!("ui.plan_surface.generic_settings").into(),
            statistics_freshness: StatisticsFreshness::Unavailable,
            statistics_absence_known: false,
            workload_windowed_by_default: true,
            deadlock_source: key!("core.engines.clickhouse.inspect_query").into(),
            wait_history: key!("core.engines.clickhouse.waits").into(),
            deadlock_time_window: false,
            retained_actual_plans: false,
        }
    }
    fn statement_metrics(&self) -> StatementMetrics {
        StatementMetrics {
            runtime_note: key!("core.engines.clickhouse.history").into(),
            ..StatementMetrics::new(PlanningStep::Planning, ReadUnit::RowsRead, None, WriteLog::Unavailable)
        }
    }
    fn cleanup_evidence(&self) -> CleanupEvidence {
        CleanupEvidence::Unavailable
    }
    fn constraint_validation(&self) -> ConstraintValidation {
        ConstraintValidation::Unsupported
    }
    fn partition_tail(&self) -> PartitionTail {
        PartitionTail::Unsupported
    }
    fn unavailable_wait_categories(&self) -> Option<CatalogKey<'static>> {
        Some(catalog_key!("core.engines.clickhouse.waits"))
    }
    fn wait_sampling(&self) -> Option<WaitSampling> {
        None
    }
    fn session_id_format(&self) -> SessionIdFormat {
        SessionIdFormat::NativeId
    }
    fn validate_session_id(&self, id: &str) -> crate::Result<()> {
        if !id.is_empty() && id.len() <= 256 && !id.chars().any(char::is_control) {
            Ok(())
        } else {
            Err(Error::invalid(t!("core.engines.clickhouse.query_id")))
        }
    }
    fn estimated_plans_label(&self) -> CatalogKey<'static> {
        catalog_key!("core.engines.estimated_plans.explain")
    }
    fn signal_scope(&self, _: &ServerInfo, _: &str) -> crate::MeasurementScope {
        crate::MeasurementScope::Node
    }
    fn inactive_index_state(&self, _: &ServerInfo) -> crate::IndexState {
        crate::IndexState::Active
    }
    fn unused_index_advice(&self, _: &ServerInfo, _: Option<&str>) -> String {
        t!("core.engines.clickhouse.sort_key")
    }
    fn index_advice_sources(&self, _: &ServerInfo, _: bool) -> Option<String> {
        Some(t!("core.engines.clickhouse.sort_key"))
    }
    fn limitation_keys(&self) -> &'static [CatalogKey<'static>] {
        &[catalog_key!("core.engines.clickhouse.history")]
    }
    fn change_setting(&self, _: &ServerInfo, name: &str, value: &str) -> SettingChange {
        SettingChange { how: t!("core.engines.clickhouse.setting", name = name, value = value), sql: None }
    }
    fn refresh_statistics(&self, _: &str) -> Fix {
        Fix { summary: t!("core.engines.clickhouse.sort_key"), sql: None, cost: None }
    }
    fn wait_not_per_statement(&self, _: &ServerInfo, _: &str) -> String {
        t!("core.engines.clickhouse.waits")
    }

    fn check_support(&self) -> CheckSupport {
        CheckSupport {
            deadlocks: false,
            over_indexed: false,
            index_usage_or_filtered: false,
            scan_heavy: false,
            btree_duplicate_or_fk: false,
            stale_stats: false,
            config: false,
            server_posture: false,
            network_and_backup_posture: false,
            operational_signals: false,
            chatty_query: true,
            query_plans_or_regression: false,
            failing_query: false,
            large_rows_or_log_or_planning: false,
            untrusted_or_query_family: false,
        }
    }

    fn distributed_query_workers(&self) -> bool {
        true
    }
    fn many_keys_phrase(&self, _verb: &str) -> String {
        t!("provider.clickhouse.batch")
    }
    fn bulk_insert_phrase(&self) -> String {
        t!("provider.clickhouse.batch")
    }
    fn sequence_allocation_advice(&self, _server: &ServerInfo) -> SequenceAllocationAdvice {
        SequenceAllocationAdvice::BatchInserts(t!("provider.clickhouse.batch"))
    }
    fn unstable_query_guidance(&self) -> UnstableQueryGuidance {
        UnstableQueryGuidance {
            verify_log_key: key!("check.unstable_query.verify.server_log"),
            storage_wait_key: key!("core.engines.clickhouse.inspect_query"),
            referenced_lock: ReferencedKeyLockKind::InspectQuery,
            query_store_waits_only: false,
            can_log_slow_waits: false,
            storage_comparison: StorageWaitComparison::None,
        }
    }
    fn connection_churn_spec(&self, _server: &ServerInfo) -> Option<ConnectionChurnSpec> {
        Some(ConnectionChurnSpec {
            min_per_second: 10.0,
            check_long_session_length: false,
            check_high_pooled_reuse: false,
            check_thread_cache: false,
            detail: ConnectionChurnDetail::None,
            fix: ConnectionChurnFix::Static(key!("provider.clickhouse.connections")),
        })
    }

    #[cfg(feature = "telemetry")]
    fn wait_report_scope_and_source(
        &self,
        _period: WaitReportPeriod<'_>,
        _attributed: bool,
    ) -> (crate::WaitScope, String) {
        (crate::WaitScope::Statements, t!("core.engines.clickhouse.waits"))
    }
    fn idle_in_transaction_prevention_advice(&self) -> String {
        t!("core.engines.clickhouse.inspect_query")
    }
    fn entra_allowed_host_suffixes(&self) -> &'static [&'static str] {
        &[]
    }
    fn azure_database_label(&self) -> &'static str {
        "ClickHouse on Azure"
    }
    fn wait_log_category_meaning(&self) -> String {
        t!("core.engines.clickhouse.waits")
    }
    fn wait_log_category_gist(&self) -> String {
        t!("core.engines.clickhouse.waits")
    }
}

impl Dialect for ClickHouse {
    fn quote(&self, ident: &str) -> String {
        format!("`{}`", ident.replace('\\', "\\\\").replace('`', "\\`"))
    }
    fn create_index(&self, _: &NewIndex) -> Option<String> {
        None
    }
    fn drop_index(&self, schema: &str, table: &str, index: &str) -> String {
        format!("ALTER TABLE {} DROP INDEX {};", self.qualified(&[schema, table]), self.quote(index))
    }
    fn refresh_statistics(&self, _: &str) -> Option<String> {
        None
    }
    fn end_session(&self, session: &str) -> Option<String> {
        self.validate_session_id(session).is_ok().then(|| {
            format!("KILL QUERY WHERE query_id = '{}' SYNC;", session.replace('\\', "\\\\").replace('\'', "\\'"))
        })
    }
}

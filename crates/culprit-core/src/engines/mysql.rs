//! MySQL and MariaDB, told apart by the server's product where they differ.

use super::*;
use crate::dialect::{IndexKeys, NewIndex, unique};
use crate::model::Capability;

#[cfg(feature = "telemetry")]
mod connection_outcomes;

pub(super) struct Mysql;

/// One Performance Schema event belongs to a physical thread and its native timer generation.
#[cfg(feature = "telemetry")]
pub fn activity_statement_identity(
    session: &crate::telemetry::NativeActivityIdentity,
    request: &crate::telemetry::NativeActivityIdentity,
) -> Option<crate::telemetry::NativeIdentity> {
    fn canonical(value: &str, nonzero: bool) -> bool {
        value.parse::<u64>().is_ok_and(|number| (!nonzero || number > 0) && number.to_string() == value)
    }
    if !canonical(&session.id, true)
        || !canonical(&session.generation, true)
        || !canonical(&request.id, true)
        || !canonical(&request.generation, false)
    {
        return None;
    }
    Some(
        crate::telemetry::NativeIdentity::new(crate::telemetry::digest(
            format!("{}|{}|{}|{}", session.id, session.generation, request.id, request.generation).as_bytes(),
        ))
        .qualified("source", "performance_schema.events_statements_current")
        .qualified("basis", "thread-event-start"),
    )
}

fn version_pair(server: &ServerInfo) -> Option<(u32, u32)> {
    let mut parts = server.version.split(['.', '-']);
    Some((parts.next()?.parse().ok()?, parts.next()?.parse().ok()?))
}

fn index_hiding(server: &ServerInfo) -> Option<&'static str> {
    let version = version_pair(server)?;
    if server.is_mariadb() {
        (version >= (10, 6)).then_some("IGNORED")
    } else {
        (version >= (8, 0)).then_some("INVISIBLE")
    }
}

/// Performance Schema names encode their instrument class in the path. A lock protecting a redo
/// structure measures synchronization, even when its object name contains "redo".
#[cfg(feature = "telemetry")]
fn wait_instrument(event: &str) -> Option<(crate::telemetry::WaitClass, &'static str)> {
    use crate::telemetry::WaitClass;
    let path = event.to_ascii_lowercase();
    let (class, category) = if path.starts_with("wait/synch/") {
        (WaitClass::Latch, "Latch")
    } else if path.starts_with("wait/lock/") {
        (WaitClass::Lock, "Lock")
    } else if path.starts_with("wait/io/file/innodb/innodb_log_file")
        || path.starts_with("wait/io/file/innodb/innodb_redo")
    {
        (WaitClass::Log, "Log")
    } else if path.starts_with("wait/io/file/") {
        (WaitClass::Io, "IO")
    } else if path.starts_with("wait/io/table/") {
        (WaitClass::Io, "Table IO")
    } else if path.starts_with("wait/io/socket/") {
        (WaitClass::Network, "Network")
    } else {
        return None;
    };
    Some((class, category))
}
#[cfg(feature = "telemetry")]
pub fn wait_category(event: &str) -> &'static str {
    wait_instrument(event).map_or("Other", |(_, category)| category)
}

const EDITOR_CATALOG: EditorCatalogQueries = EditorCatalogQueries {
    columns: "/* culprit */ SELECT c.TABLE_SCHEMA, c.TABLE_NAME, t.TABLE_TYPE, c.COLUMN_NAME, c.COLUMN_TYPE
               FROM information_schema.COLUMNS c
               JOIN information_schema.TABLES t ON t.TABLE_SCHEMA = c.TABLE_SCHEMA AND t.TABLE_NAME = c.TABLE_NAME
              WHERE c.TABLE_SCHEMA = DATABASE()
              ORDER BY c.TABLE_SCHEMA, c.TABLE_NAME, c.ORDINAL_POSITION",
    databases: "/* culprit */ SELECT SCHEMA_NAME FROM information_schema.SCHEMATA
              WHERE SCHEMA_NAME NOT IN ('mysql', 'sys', 'performance_schema', 'information_schema') ORDER BY SCHEMA_NAME",
    supplemental: None,
};

impl EngineSpec for Mysql {
    #[cfg(feature = "telemetry")]
    fn snapshot_opt_in_sources(&self, opt_in: crate::SnapshotOptIn) -> &'static [&'static str] {
        use crate::telemetry::MYSQL_SCHEDULED_EVENTS_SOURCE;
        use crate::{SnapshotOptIn::*, source_id};

        match opt_in {
            SharedResources => &[source_id::SHARED_RESOURCE_DETAILS],
            RequestMemory => &[source_id::CURRENT_REQUEST_MEMORY],
            SessionMemory => &[source_id::SESSION_MEMORY],
            PageWaitTargets => &[],
            TaskSpace => &[],
            MemoryFailures => &[],
            NativeFailures => &[source_id::NATIVE_FAILURES, MYSQL_SCHEDULED_EVENTS_SOURCE],
        }
    }

    #[cfg(feature = "telemetry")]
    fn snapshot_opt_in_has_evidence(&self, opt_in: crate::SnapshotOptIn, snapshot: &crate::Snapshot) -> bool {
        use crate::{SnapshotOptIn::*, facts::mysql};
        match opt_in {
            SessionMemory => mysql::session_memory(snapshot).is_some(),
            NativeFailures => mysql::error_log(snapshot).is_some() || mysql::scheduled_events(snapshot).is_some(),
            RequestMemory | PageWaitTargets | TaskSpace | MemoryFailures | SharedResources => false,
        }
    }

    fn editor_catalog_queries(&self) -> Option<EditorCatalogQueries> {
        Some(EDITOR_CATALOG)
    }
    fn plan_work_threshold(&self, is_mariadb: bool, has_row_cost_basis: bool) -> Option<f64> {
        Some(if is_mariadb && has_row_cost_basis {
            10_000.0
        } else if is_mariadb {
            1.0
        } else {
            1_000.0
        })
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

    fn deadlock_retry_detail(&self) -> Option<String> {
        Some(t!("core.deadlock.fix.retry.detail_error", error = "1213"))
    }
    fn index_write_accounting(&self) -> IndexWriteAccounting {
        IndexWriteAccounting::Changes
    }
    fn lock_history(&self, _server: &ServerInfo) -> LockHistory {
        LockHistory { capture: LockCapture::SlowQueryLog, label: key!("support.lock_holder.log.mysql") }
    }
    fn uuid_storage(&self) -> Option<UuidStorage> {
        Some(UuidStorage { data_type: "binary(16)", cost_context: "mysql" })
    }
    #[cfg(feature = "telemetry")]
    fn operational_dashboard(&self) -> OperationalDashboard {
        OperationalDashboard::ReplicaLag {
            empty_status: crate::TileStatus::Good,
            empty_message: key!("view.dashboard.replication.none_mysql"),
        }
    }
    #[cfg(feature = "telemetry")]
    fn missing_wait_evidence(&self) -> MissingWaitEvidence {
        MissingWaitEvidence::InstrumentedWaits
    }
    fn default_database(&self) -> &'static str {
        ""
    }
    fn system_databases(&self) -> &'static [&'static str] {
        &["information_schema", "mysql", "performance_schema", "sys"]
    }
    fn default_port(&self) -> Option<u16> {
        Some(3306)
    }

    #[cfg(feature = "telemetry")]
    fn normalize_native_settings_version(
        &self,
        format: crate::telemetry::NativeSettingsFormat,
        raw_version: &str,
    ) -> Option<String> {
        use crate::telemetry::NativeSettingsFormat;
        fn canonical_number(value: &str) -> Option<u32> {
            let number = value.parse::<u32>().ok()?;
            (number.to_string() == value).then_some(number)
        }
        fn numeric_triplet(value: &str) -> Option<[u32; 3]> {
            let parts = value.split('.').collect::<Vec<_>>();
            if parts.len() != 3 {
                return None;
            }
            let version = [canonical_number(parts[0])?, canonical_number(parts[1])?, canonical_number(parts[2])?];
            (version[0] > 0).then_some(version)
        }
        fn build_suffix(value: &str) -> bool {
            !value.is_empty()
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_' | b'+' | b'~'))
        }
        match format {
            NativeSettingsFormat::MysqlGlobalVariables => {
                if raw_version.to_ascii_lowercase().contains("mariadb") {
                    return None;
                }
                let (numeric, suffix) = raw_version
                    .split_once('-')
                    .map_or((raw_version, None), |(numeric, suffix)| (numeric, Some(suffix)));
                if suffix.is_some_and(|suffix| !build_suffix(suffix)) {
                    return None;
                }
                numeric_triplet(numeric).map(|_| raw_version.to_owned())
            }
            NativeSettingsFormat::MariaDbGlobalVariables => {
                let version = raw_version.strip_prefix("5.5.5-").unwrap_or(raw_version);
                let (numeric, suffix) = version.split_once("-MariaDB")?;
                numeric_triplet(numeric)?;
                if !suffix.is_empty() && (!suffix.starts_with('-') || !build_suffix(&suffix[1..])) {
                    return None;
                }
                Some(version.into())
            }
            _ => None,
        }
    }

    #[cfg(feature = "telemetry")]
    fn native_wait_class(&self, native_type: &str) -> Option<crate::telemetry::WaitClass> {
        wait_instrument(native_type).map(|(class, _)| class)
    }

    fn session_id_format(&self) -> SessionIdFormat {
        SessionIdFormat::NativeId
    }
    fn cleanup_evidence(&self) -> CleanupEvidence {
        CleanupEvidence::SharedUndoReadViews
    }
    fn evidence_presentation(&self) -> EvidencePresentation {
        EvidencePresentation {
            storage_about: key!("ui.beyond_time.storage.about").into(),
            storage_untimed: key!("ui.beyond_time.storage.untimed").into(),
            health_empty: key!("ui.health.empty_hint").into(),
            generic_plan_context: key!("ui.plan_surface.generic_settings").into(),
            statistics_freshness: StatisticsFreshness::PerTable,
            statistics_absence_known: false,
            workload_windowed_by_default: false,
            deadlock_source: key!("ui.deadlocks.source.mysql").into(),
            wait_history: key!("ui.waits_panel.no_history.mysql").into(),
            deadlock_time_window: true,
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
            ProductSpec::primary(DatabaseProduct::Mysql, "MySQL", key!("core.engines.mysql.plan_format")),
            ProductSpec::variant(
                DatabaseProduct::Mariadb,
                "MariaDB",
                "MariaDB",
                key!("core.engines.mysql.mariadb_plan_format"),
            )
            .with_wait_history(key!("ui.waits_panel.no_history.mariadb")),
        ];
        PRODUCTS
    }
    fn unused_index_advice(&self, server: &ServerInfo, _table_kind: Option<&str>) -> String {
        if version_pair(server).is_none() {
            t!("core.engines.mysql.unused_index.unknown_version")
        } else if index_hiding(server) == Some("IGNORED") {
            t!("core.engines.mysql.unused_index.ignored")
        } else if server.is_mariadb() {
            t!("core.engines.mysql.unused_index.mariadb_cant_hide")
        } else if index_hiding(server).is_none() {
            t!("core.engines.mysql.unused_index.mysql_cant_hide")
        } else {
            t!("core.engines.mysql.unused_index.invisible")
        }
    }
    fn hide_index(&self, server: &ServerInfo, schema: &str, table: &str, index: &str) -> Option<String> {
        let state = index_hiding(server)?;
        Some(format!("ALTER TABLE {} ALTER INDEX {} {state};", self.qualified(&[schema, table]), self.quote(index)))
    }
    fn constraint_validation(&self) -> ConstraintValidation {
        ConstraintValidation::Unsupported
    }
    fn statement_metrics(&self) -> StatementMetrics {
        StatementMetrics {
            lock_time: true,
            runtime_note: key!("core.engines.mysql.runtime_note").into(),
            runtime_histogram_note: Some(key!("core.engines.mysql.runtime_histogram_note").into()),
            missing_costs_note: Some(key!("core.engines.mysql.missing_costs_note").into()),
            ..StatementMetrics::new(PlanningStep::Planning, ReadUnit::RowsExamined, None, WriteLog::TransactionLog)
        }
    }
    fn signal_scope(&self, _server: &ServerInfo, key: &str) -> crate::MeasurementScope {
        if key == "oldest-transaction" { crate::MeasurementScope::Database } else { crate::MeasurementScope::Server }
    }

    #[cfg(feature = "telemetry")]
    fn connection_outcome_profile(
        &self,
        source: &str,
        counters: &crate::telemetry::NativeCounterSet,
    ) -> Option<crate::ConnectionOutcomeProfile> {
        connection_outcomes::profile(source, counters)
    }

    #[cfg(feature = "telemetry")]
    fn scoped_signal_label(&self, signal: &crate::Signal) -> Option<crate::i18n::Message> {
        Some(match signal.key.as_str() {
            "history-length" => crate::message!("provider.mysql.signal.history_length"),
            "row-lock-time" => crate::message!("provider.mysql.signal.row_lock_time"),
            "row-lock-waits" if signal.scope == crate::SignalScope::Sampled => {
                crate::message!("provider.mysql.signal.row_lock_waits_sampled")
            }
            _ => return None,
        })
    }

    fn wait_sampling(&self) -> Option<WaitSampling> {
        Some(WaitSampling::Counters)
    }
    fn sql_syntax(&self) -> SqlSyntax {
        SqlSyntax::Mysql
    }
    fn deadlock_limitation(&self) -> Option<String> {
        Some(t!("core.engines.mysql.deadlocks"))
    }
    fn inactive_index_state(&self, server: &ServerInfo) -> crate::IndexState {
        if server.is_mariadb() { crate::IndexState::Ignored } else { crate::IndexState::Invisible }
    }
    fn limitation_keys(&self) -> &'static [CatalogKey<'static>] {
        &[
            catalog_key!("core.engines.mysql.limitation.digests"),
            catalog_key!("core.engines.mysql.limitation.innodb_status"),
            catalog_key!("core.engines.mysql.limitation.products"),
        ]
    }

    fn connect(&self) -> Connect {
        Connect::server("MySQL / MariaDB", "mysql://app@db.example.com:3306/shop", key!("core.engines.mysql.accepts"))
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
                catalog_key!("core.engines.mysql.refusal.last_actual_plan"),
                Some(catalog_key!("core.engines.mysql.refusal.last_actual_plan_hint")),
            ),
            Ability::OperatorProgress => Refusal::new(
                catalog_key!("core.engines.mysql.refusal.operator_progress"),
                Some(catalog_key!("core.engines.refusal.operator_progress_hint")),
            ),
            _ => Refusal::cant(),
        }
    }

    fn dialect(&self) -> &'static dyn Dialect {
        &Mysql
    }

    fn change_setting(&self, server: &ServerInfo, name: &str, value: &str) -> SettingChange {
        let literal = self.sql_syntax().setting_literal(value);
        if !server.is_mariadb() && crate::version_at_least(&server.version, [8, 0, 0]) {
            return SettingChange {
                how: t!("core.engines.mysql.change_setting.persist", name = name, value = value),
                sql: literal.map(|literal| format!("SET PERSIST {name} = {literal};")),
            };
        }
        SettingChange {
            how: t!("core.engines.mysql.change_setting.global", name = name, value = value),
            sql: literal.map(|literal| format!("SET GLOBAL {name} = {literal};")),
        }
    }

    #[cfg(feature = "telemetry")]
    fn modify_existing_index(&self, change: &ExistingIndexChange<'_>) -> ExistingIndexAdvice {
        if !change.index.is_disabled {
            return change.separate_index(|| t!("common.widen_index.no_include", engine = change.server.name()));
        }
        let index = &change.index;
        let target = self.qualified(&[&index.schema, &index.table]);
        let name = self.quote(&index.name);
        let (visibility, summary) = if change.server.is_mariadb() {
            ("NOT IGNORED", t!("common.bring_back.mariadb", index = &index.name))
        } else {
            ("VISIBLE", t!("common.bring_back.mysql", index = &index.name))
        };
        change.restore(Some(format!("ALTER TABLE {target} ALTER INDEX {name} {visibility};")), summary)
    }
    fn refresh_statistics(&self, target: &str) -> Fix {
        Fix {
            summary: t!("core.engines.mysql.refresh_statistics"),
            sql: self.dialect().refresh_statistics(target),
            cost: None,
        }
    }

    fn wait_not_per_statement(&self, server: &ServerInfo, category: &str) -> String {
        match category {
            "lock" | "cpu" => t!("core.engines.mysql.wait_not_per_statement.unrecorded"),
            _ => t!("core.engines.mysql.wait_not_per_statement.server_wide", server = server.name()),
        }
    }

    fn index_advice_sources(&self, server: &ServerInfo, _has_workload: bool) -> Option<String> {
        Some(if server.has(Capability::PerformanceSchema) {
            t!("core.engines.mysql.index_advice_sources.performance_schema", server = server.name())
        } else {
            t!("core.engines.mysql.index_advice_sources.logged", server = server.name())
        })
    }

    fn missing_storage_latency_reason(
        &self,
        _track_io_timing_off: bool,
        has_performance_schema: bool,
        family: &str,
    ) -> String {
        if !has_performance_schema {
            t!("view.dashboard.storage.no_performance_schema", family = family)
        } else {
            t!("view.dashboard.storage.none")
        }
    }

    fn foreign_key_requires_backing_index(&self) -> bool {
        true
    }

    fn online_index_ddl(&self) -> super::OnlineIndexDdlKind {
        super::OnlineIndexDdlKind::MysqlInplaceLockNone
    }

    fn check_support(&self) -> CheckSupport {
        CheckSupport {
            deadlocks: true,
            over_indexed: true,
            index_usage_or_filtered: true,
            scan_heavy: true,
            btree_duplicate_or_fk: true,
            stale_stats: false,
            config: true,
            server_posture: true,
            network_and_backup_posture: true,
            operational_signals: true,
            chatty_query: true,
            query_plans_or_regression: true,
            failing_query: true,
            large_rows_or_log_or_planning: false,
            untrusted_or_query_family: false,
        }
    }

    fn statement_digests_reset_with_table_counters(&self) -> bool {
        true
    }
    fn unknown_counter_start_key(&self, server: &ServerInfo) -> Option<&'static str> {
        (!server.has(Capability::PerformanceSchema) && server.has(Capability::IndexUsage))
            .then_some(key!("support.since.userstat"))
    }
    fn many_keys_phrase(&self, verb: &str) -> String {
        t!("queries.many_keys.mysql", verb = verb)
    }
    fn bulk_insert_phrase(&self) -> String {
        t!("queries.bulk_insert.mysql")
    }
    fn sequence_allocation_advice(&self, server: &ServerInfo) -> SequenceAllocationAdvice {
        SequenceAllocationAdvice::CounterSequence(if server.is_mariadb() {
            t!("check.chatty_query.sequence.mariadb")
        } else {
            t!("check.chatty_query.sequence.mysql")
        })
    }
    fn deadlocks_keep_latest_only(&self) -> bool {
        true
    }
    fn unstable_query_guidance(&self) -> UnstableQueryGuidance {
        UnstableQueryGuidance {
            verify_log_key: key!("check.unstable_query.verify.slow_query_log"),
            storage_wait_key: key!("check.unstable_query.wait.storage_commit"),
            referenced_lock: ReferencedKeyLockKind::Shared,
            query_store_waits_only: false,
            can_log_slow_waits: true,
            storage_comparison: StorageWaitComparison::LogAndStorage,
        }
    }
    fn connection_churn_spec(&self, _server: &ServerInfo) -> Option<ConnectionChurnSpec> {
        Some(ConnectionChurnSpec {
            min_per_second: 10.0,
            check_long_session_length: false,
            check_high_pooled_reuse: false,
            check_thread_cache: true,
            detail: ConnectionChurnDetail::MysqlThreadCacheMisses,
            fix: ConnectionChurnFix::MysqlThreadCache,
        })
    }
    fn replica_lag_kind(&self) -> ReplicaLagKind {
        ReplicaLagKind::BinlogRelay
    }
    fn connection_slot_uses_processes(&self) -> Option<bool> {
        Some(false)
    }
    fn session_wait_reports_lock_type(&self) -> bool {
        false
    }
    fn idle_in_transaction_prevention_advice(&self) -> String {
        t!("core.blocking.advice.prevent.mysql")
    }
    fn entra_allowed_host_suffixes(&self) -> &'static [&'static str] {
        &[".mysql.database.azure.com", ".mysql.database.usgovcloudapi.net", ".mysql.database.chinacloudapi.cn"]
    }
    fn has_uncosted_plan_sort_and_temp_steps(&self) -> bool {
        true
    }
    fn azure_database_label(&self) -> &'static str {
        "Azure Database for MySQL"
    }
    fn wait_log_category_meaning(&self) -> String {
        t!("core.waits.category.log.meaning.mysql")
    }
    fn wait_log_category_gist(&self) -> String {
        t!("core.waits.category.log.gist.mysql")
    }
    #[cfg(feature = "telemetry")]
    fn ansi_quotes_enabled(&self, settings: &[crate::Setting]) -> bool {
        settings
            .iter()
            .find(|s| s.name.eq_ignore_ascii_case("sql_mode"))
            .is_some_and(|m| m.value.split(',').any(|f| f.trim().eq_ignore_ascii_case("ANSI_QUOTES")))
    }
    #[cfg(feature = "telemetry")]
    fn accepts_native_settings_format(&self, format: crate::telemetry::NativeSettingsFormat) -> bool {
        matches!(
            format,
            crate::telemetry::NativeSettingsFormat::MysqlGlobalVariables
                | crate::telemetry::NativeSettingsFormat::MariaDbGlobalVariables
        )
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
        use crate::facts::{EngineFact, MysqlFact};
        use crate::telemetry::{CollectionStop, MysqlErrorLogSnapshot};
        let invalid = || CollectionStop::InvalidPage.error();
        let mut rows = observations
            .iter()
            .map(|obs| match &obs.body {
                ObservationBody::Engine(EngineFact::Mysql(MysqlFact::MysqlErrorLog(row))) => Ok(row.as_ref().clone()),
                _ => Err(invalid()),
            })
            .collect::<crate::Result<Vec<_>>>()?;
        rows.sort_by_key(|row| row.position);
        let snapshot = MysqlErrorLogSnapshot { source, observed_from, observed_until, resource, observations: rows };
        snapshot.is_valid().then(|| EngineFact::Mysql(MysqlFact::ErrorLog(Box::new(snapshot)))).ok_or_else(invalid)
    }
    #[cfg(feature = "telemetry")]
    fn table_ddl_generated_column_clauses(&self, nullability: &str, _default: Option<&str>) -> Option<Vec<String>> {
        Some(vec!["AUTO_INCREMENT".into(), nullability.into()])
    }

    #[cfg(feature = "telemetry")]
    fn wait_report_scope_and_source(
        &self,
        snapshot: &crate::Snapshot,
        _attributed: bool,
    ) -> (crate::WaitScope, String) {
        let hours = snapshot.workload.as_ref().map(|w| w.measurement_hours());
        if !snapshot.server.has(Capability::PerformanceSchema) {
            return (
                crate::WaitScope::Statements,
                t!("view.waits.source.slow_log_last", window = crate::last_span(hours.unwrap_or_default())),
            );
        }
        let name = snapshot.server.name();
        let uptime = snapshot.pressure.as_ref().and_then(|p| p.uptime_hours);
        (
            crate::WaitScope::SinceStartup,
            match uptime {
                Some(uptime) => {
                    let keys = [
                        catalog_key!("view.waits.source.performance_schema_days_ago"),
                        catalog_key!("view.waits.source.performance_schema_hours_ago"),
                        catalog_key!("view.waits.source.performance_schema_minutes_ago"),
                    ];
                    super::wait_per_unit(uptime, keys, &[("server", crate::i18n::Arg::from(name))])
                }
                None => t!("view.waits.source.performance_schema", server = name),
            },
        )
    }

    #[cfg(feature = "telemetry")]
    fn wait_report_notes(
        &self,
        snapshot: &crate::Snapshot,
        _scope: crate::WaitScope,
        _io_timing_change: Option<&SettingChange>,
    ) -> Vec<String> {
        if !snapshot.server.has(Capability::PerformanceSchema) {
            vec![t!(
                "view.waits.note.mysql_no_performance_schema",
                server = snapshot.server.name(),
                now = t!("core.dashboard.tile.now")
            )]
        } else {
            vec![t!("view.waits.note.mysql", server = snapshot.server.name())]
        }
    }
}

impl Dialect for Mysql {
    fn quote(&self, ident: &str) -> String {
        format!("`{}`", ident.replace('`', "``"))
    }

    fn create_index_with_keys(&self, index: &NewIndex, key_source: IndexKeys<'_>) -> Option<String> {
        // InnoDB has no INCLUDE: secondary indexes already carry the primary key, so extra columns would have to become
        // keys. No partial indexes either.
        Some(format!(
            "CREATE {}INDEX {}\n    ON {} ({})\n    ALGORITHM=INPLACE LOCK=NONE;",
            unique(index),
            self.quote(index.name),
            index.target,
            key_source.render(self, index, false)
        ))
    }

    fn drop_index(&self, schema: &str, table: &str, index: &str) -> String {
        online_drop_index(&self.qualified(&[schema, table]), &self.quote(index))
    }

    fn drop_index_from_tokens(&self, table: &str, index: &str) -> Option<String> {
        Some(online_drop_index(table, index))
    }

    fn refresh_statistics(&self, target: &str) -> Option<String> {
        Some(format!("ANALYZE TABLE {target};"))
    }

    fn end_session(&self, session: &str) -> Option<String> {
        Some(format!("KILL {session};"))
    }
}

fn online_drop_index(table: &str, index: &str) -> String {
    // MariaDB's DROP INDEX takes no ALGORITHM/LOCK options; ALTER TABLE takes them on both.
    format!("ALTER TABLE {table} DROP INDEX {index}, ALGORITHM=INPLACE, LOCK=NONE;")
}

pub(super) fn connection_security() -> crate::ConnectionSecuritySpec {
    crate::ConnectionSecuritySpec {
        modes: vec![
            crate::ConnectionSecurityMode::new(
                "DISABLED",
                key!("ui.connection_security.mode.disabled"),
                key!("ui.connection_security.description.disabled"),
            )
            .aliases(&["disable", "false", "off"])
            .permits_plaintext()
            .without_certificates(),
            crate::ConnectionSecurityMode::new(
                "PREFERRED",
                key!("ui.connection_security.mode.preferred"),
                key!("ui.connection_security.description.preferred"),
            )
            .aliases(&["prefer", "allow"])
            .permits_plaintext(),
            crate::ConnectionSecurityMode::new(
                "REQUIRED",
                key!("ui.connection_security.mode.required"),
                key!("ui.connection_security.description.required"),
            )
            .aliases(&["require", "true", "on"]),
            crate::ConnectionSecurityMode::new(
                "VERIFY_CA",
                key!("ui.connection_security.mode.verify_ca"),
                key!("ui.connection_security.description.verify_ca"),
            ),
            crate::ConnectionSecurityMode::new(
                "VERIFY_IDENTITY",
                key!("ui.connection_security.mode.verify_identity"),
                key!("ui.connection_security.description.verify_identity"),
            )
            .aliases(&["verify-full"])
            .verifies_identity(),
        ],
        default_mode: "VERIFY_IDENTITY".into(),
        local_default_mode: "PREFERRED".into(),
        mode_aliases: vec!["sslmode".into(), "ssl-mode".into(), "ssl_mode".into()],
        ca_aliases: vec!["sslrootcert".into(), "ssl-ca".into(), "ssl_ca".into()],
        mode_option: "ssl-mode".into(),
        ca_option: "ssl-ca".into(),
        trust_certificate_option: None,
        hostname_option: None,
    }
}

#[cfg(feature = "telemetry")]
mod commit_pipeline;

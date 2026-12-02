//! SQLite: a file the application opens itself, which Culprit opens read-only. No server to hold sessions, waits or
//! deadlocks; EXPLAIN QUERY PLAN has the access path only; a query log is one period, with none to compare.

use super::*;
use crate::dialect::{IndexKeys, NewIndex, unique};

pub(super) struct Sqlite;

const PRIMARY_PRODUCT: ProductDescriptor = ProductDescriptor {
    id: "sqlite",
    label: "SQLite",
    plan_format: key!("core.engines.sqlite.plan_format"),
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
    columns:
        "/* culprit */ SELECT 'main', m.name, CASE m.type WHEN 'view' THEN 'VIEW' ELSE 'BASE TABLE' END, p.name, p.type
               FROM main.sqlite_schema m
               JOIN pragma_table_list t ON t.schema = 'main' AND t.name = m.name AND t.type <> 'shadow'
               JOIN pragma_table_xinfo(CASE WHEN t.type = 'virtual' THEN NULL ELSE m.name END) p
              WHERE m.type IN ('table', 'view') AND m.name NOT LIKE 'sqlite\\_%' ESCAPE '\\' AND p.hidden <> 1
              ORDER BY m.name, p.cid",
    databases: "/* culprit */ SELECT name FROM pragma_database_list ORDER BY seq",
    supplemental: Some(SupplementalCatalogQueries {
        list_tables: "/* culprit */ SELECT name FROM pragma_table_list WHERE schema = 'main' AND type = 'virtual' ORDER BY name",
        columns_for: virtual_columns,
    }),
};

fn virtual_columns(name: &str) -> String {
    let quoted = format!("'{}'", name.replace('\'', "''"));
    format!(
        "/* culprit */ SELECT 'main', {quoted}, 'BASE TABLE', name, type FROM pragma_table_xinfo({quoted}) WHERE hidden <> 1 ORDER BY cid"
    )
}

impl NativeEngineSpec for Sqlite {
    #[cfg(feature = "telemetry")]
    fn snapshot_opt_in_sources(&self, opt_in: crate::SnapshotOptIn) -> &'static [&'static str] {
        use crate::{SnapshotOptIn::*, source_id};

        match opt_in {
            SharedResources => &[source_id::SHARED_RESOURCE_DETAILS],
            RequestMemory => &[source_id::CURRENT_REQUEST_MEMORY],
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
        OperationalDashboard::ReplicaLag {
            empty_status: crate::TileStatus::Good,
            empty_message: key!("view.dashboard.replication.none_sqlite"),
        }
    }

    #[cfg(feature = "telemetry")]
    fn missing_wait_evidence(&self) -> MissingWaitEvidence {
        MissingWaitEvidence::Unavailable { explanation: key!("view.dashboard.waits.sqlite"), source: None }
    }

    #[cfg(feature = "telemetry")]
    fn modify_existing_index(&self, change: &ExistingIndexChange<'_>) -> ExistingIndexAdvice {
        if !change.index.is_disabled {
            return change.separate_index(|| t!("common.widen_index.no_include", engine = change.server.name()));
        }
        change.restore(
            Some(format!("REINDEX {};", change.qualified_name())),
            t!("common.bring_back.sqlite", index = &change.index.name),
        )
    }

    #[cfg(feature = "telemetry")]
    fn compare_engine_observations(&self, previous: &crate::Snapshot, current: &mut crate::Snapshot) {
        let previous_wal = crate::facts::sqlite::file_health(previous).and_then(|p| p.wal_bytes);
        if let Some(sqlite) = crate::facts::sqlite::file_health_mut(current) {
            sqlite.before = previous_wal.map(|count| crate::operations::CounterReading {
                at: previous.taken_at.clone(),
                count,
                reference: Some(crate::ScanReference::of(previous)),
            });
        }
    }

    #[cfg(feature = "telemetry")]
    fn snapshot_baseline_reference<'a>(
        &self,
        snapshot: &'a crate::Snapshot,
    ) -> Option<&'a crate::operations::CounterReading> {
        crate::facts::sqlite::file_health(snapshot).and_then(|s| s.before.as_ref())
    }

    #[cfg(feature = "telemetry")]
    fn table_ddl_skips_undefined_secondary_indexes(&self) -> bool {
        true
    }
}

impl EngineSpec for Sqlite {
    fn deadlock_retry_detail(&self) -> Option<String> {
        Some(t!("core.deadlock.fix.retry.detail_code", code = "SQLITE_BUSY"))
    }
    fn index_write_accounting(&self) -> IndexWriteAccounting {
        IndexWriteAccounting::Changes
    }
    fn lock_history(&self, _server: &ServerInfo) -> LockHistory {
        LockHistory {
            capture: LockCapture::Existing(key!("support.lock_holder.sqlite")),
            label: key!("support.lock_holder.log.sqlite"),
        }
    }
    fn default_database(&self) -> &'static str {
        "main"
    }
    fn default_port(&self) -> Option<u16> {
        None
    }

    fn session_id_format(&self) -> SessionIdFormat {
        SessionIdFormat::NativeId
    }
    fn cleanup_evidence(&self) -> CleanupEvidence {
        CleanupEvidence::FileLock
    }
    fn evidence_presentation(&self) -> EvidencePresentation {
        EvidencePresentation {
            storage_about: key!("ui.beyond_time.storage.about").into(),
            storage_untimed: key!("ui.beyond_time.storage.untimed").into(),
            health_empty: key!("ui.health.empty_sqlite").into(),
            generic_plan_context: key!("ui.plan_surface.generic_sqlite").into(),
            statistics_freshness: StatisticsFreshness::Unavailable,
            statistics_absence_known: false,
            workload_windowed_by_default: false,
            deadlock_source: key!("ui.deadlocks.source.sqlite").into(),
            wait_history: key!("ui.waits_panel.no_history.sqlite").into(),
            deadlock_time_window: false,
            retained_actual_plans: false,
        }
    }

    fn partition_tail(&self) -> PartitionTail {
        PartitionTail::Unsupported
    }
    fn products(&self) -> &'static [ProductDescriptor] {
        PRODUCTS
    }
    fn unused_index_advice(&self, _server: &ServerInfo, _table_kind: Option<&str>) -> String {
        t!("core.engines.sqlite.unused_index")
    }
    fn constraint_validation(&self) -> ConstraintValidation {
        ConstraintValidation::Unsupported
    }
    fn statement_metrics(&self) -> StatementMetrics {
        StatementMetrics {
            runtime_note: key!("core.engines.sqlite.runtime_note").into(),
            ..StatementMetrics::new(
                PlanningStep::Planning,
                ReadUnit::Pages,
                Some(WriteRows::Returned),
                WriteLog::TransactionLog,
            )
        }
    }
    fn signal_scope(&self, _server: &ServerInfo, _key: &str) -> crate::MeasurementScope {
        crate::MeasurementScope::Database
    }

    fn wait_sampling(&self) -> Option<WaitSampling> {
        None
    }
    fn sql_syntax(&self) -> SqlSyntax {
        SqlSyntax::Sqlite
    }
    fn inactive_index_state(&self, _server: &ServerInfo) -> crate::IndexState {
        crate::IndexState::Active
    }
    fn limitation_keys(&self) -> &'static [CatalogKey<'static>] {
        &[
            catalog_key!("core.engines.sqlite.limitation.connections"),
            catalog_key!("core.engines.sqlite.limitation.library"),
            catalog_key!("core.engines.sqlite.limitation.access_paths"),
            catalog_key!("core.engines.sqlite.limitation.wal"),
        ]
    }

    fn connect(&self) -> Connect {
        Connect {
            choice: "SQLite".into(),
            file: true,
            ssh: false,
            example: "~/code/shop/db/production.sqlite3".into(),
            accepts: key!("core.engines.sqlite.accepts").into(),
        }
    }

    fn abilities(&self) -> EngineAbilities {
        EngineAbilities {
            sessions: false,
            wait_sample: false,
            deadlocks: false,
            measures_runs: false,
            plan_estimates: false,
            writes: false,
            periods: false,
            last_actual_plan: false,
            operator_progress: false,
            sign_in: false,
        }
    }

    fn estimated_plans_label(&self) -> CatalogKey<'static> {
        catalog_key!("core.engines.estimated_plans.explain_query_plan")
    }

    fn refusal(&self, ability: Ability) -> Refusal {
        match ability {
            Ability::Sessions | Ability::OperatorProgress => Refusal::new(
                catalog_key!("core.engines.sqlite.refusal.sessions"),
                Some(catalog_key!("core.engines.sqlite.refusal.sessions_hint")),
            ),
            Ability::Deadlocks => Refusal::new(
                catalog_key!("core.engines.sqlite.refusal.deadlocks"),
                Some(catalog_key!("core.engines.sqlite.refusal.deadlocks_hint")),
            ),
            Ability::WaitSample => Refusal::new(
                catalog_key!("core.engines.sqlite.refusal.wait_sample"),
                Some(catalog_key!("core.engines.sqlite.refusal.wait_sample_hint")),
            ),
            Ability::MeasuresRuns | Ability::LastActualPlan | Ability::PlanEstimates => Refusal::new(
                catalog_key!("core.engines.sqlite.refusal.plans"),
                Some(catalog_key!("core.engines.sqlite.refusal.plans_hint")),
            ),
            Ability::Writes => Refusal::new(
                catalog_key!("core.engines.sqlite.refusal.writes"),
                Some(catalog_key!("core.engines.sqlite.refusal.writes_hint")),
            ),
            Ability::Periods => Refusal::new(
                catalog_key!("core.engines.sqlite.refusal.periods"),
                Some(catalog_key!("core.engines.sqlite.refusal.periods_hint")),
            ),
            Ability::SignIn => Refusal::new(catalog_key!("core.engines.sqlite.refusal.sign_in"), None),
        }
    }

    fn dialect(&self) -> &'static dyn Dialect {
        &Sqlite
    }

    // A pragma that lives in the file (journal_mode = WAL) is set once; one that lives in the connection (synchronous,
    // cache_size) has to be set by the application each time it opens the file.
    fn change_setting(&self, _server: &ServerInfo, name: &str, value: &str) -> SettingChange {
        SettingChange {
            how: t!("core.engines.sqlite.change_setting", name = name, value = value),
            sql: Some(format!("PRAGMA {name} = {value};")),
        }
    }
    fn refresh_statistics(&self, target: &str) -> Fix {
        Fix {
            summary: t!("core.engines.sqlite.refresh_statistics.summary"),
            sql: self.dialect().refresh_statistics(target),
            cost: Some(t!("core.engines.sqlite.refresh_statistics.cost")),
        }
    }

    fn wait_not_per_statement(&self, _server: &ServerInfo, _category: &str) -> String {
        t!("core.engines.sqlite.wait_not_per_statement")
    }

    fn index_advice_sources(&self, _server: &ServerInfo, has_workload: bool) -> Option<String> {
        Some(if has_workload {
            t!("core.engines.sqlite.index_advice_sources.logged")
        } else {
            t!("core.engines.sqlite.index_advice_sources.no_history")
        })
    }

    fn check_support(&self) -> CheckSupport {
        CheckSupport {
            deadlocks: false,
            over_indexed: false,
            index_usage_or_filtered: false,
            scan_heavy: false,
            btree_duplicate_or_fk: true,
            stale_stats: false,
            config: true,
            server_posture: false,
            network_and_backup_posture: false,
            operational_signals: false,
            chatty_query: false,
            query_plans_or_regression: false,
            failing_query: false,
            large_rows_or_log_or_planning: false,
            untrusted_or_query_family: false,
        }
    }

    fn many_keys_phrase(&self, verb: &str) -> String {
        t!("queries.many_keys.mysql", verb = verb)
    }
    fn bulk_insert_phrase(&self) -> String {
        t!("queries.bulk_insert.sqlite")
    }
    fn sequence_allocation_advice(&self, _server: &ServerInfo) -> SequenceAllocationAdvice {
        SequenceAllocationAdvice::CounterSequence(t!("check.chatty_query.sequence.sqlite"))
    }
    fn plan_omits_filter_predicates(&self) -> bool {
        true
    }
    fn foreign_keys_opt_in_per_connection(&self) -> bool {
        true
    }
    fn enforces_integer_column_bounds(&self) -> bool {
        false
    }
    fn fk_type_affinity(&self, lower_trimmed: &str) -> Option<&'static str> {
        Some(if lower_trimmed.contains("int") {
            "integer"
        } else if lower_trimmed.contains("char") || lower_trimmed.contains("clob") || lower_trimmed.contains("text") {
            "text"
        } else if lower_trimmed.contains("blob") {
            "blob"
        } else if lower_trimmed.contains("real") || lower_trimmed.contains("floa") || lower_trimmed.contains("doub") {
            "real"
        } else {
            "numeric"
        })
    }
    fn unstable_query_guidance(&self) -> UnstableQueryGuidance {
        UnstableQueryGuidance {
            verify_log_key: key!("check.unstable_query.verify.server_log"),
            storage_wait_key: key!("check.unstable_query.wait.storage_commit"),
            referenced_lock: ReferencedKeyLockKind::Shared,
            query_store_waits_only: false,
            can_log_slow_waits: false,
            storage_comparison: StorageWaitComparison::LogAndStorage,
        }
    }
    fn connection_churn_spec(&self, _server: &ServerInfo) -> Option<ConnectionChurnSpec> {
        Some(ConnectionChurnSpec {
            min_per_second: 10.0,
            check_long_session_length: false,
            check_high_pooled_reuse: false,
            check_thread_cache: false,
            detail: ConnectionChurnDetail::Static(key!("check.connection_churn.detail.sqlite")),
            fix: ConnectionChurnFix::Static(key!("check.connection_churn.fix.sqlite")),
        })
    }

    #[cfg(feature = "telemetry")]
    fn wait_report_scope_and_source(
        &self,
        _period: WaitReportPeriod<'_>,
        _attributed: bool,
    ) -> (crate::WaitScope, String) {
        (crate::WaitScope::SinceStartup, t!("view.waits.source.sqlite"))
    }
    fn idle_in_transaction_prevention_advice(&self) -> String {
        t!("core.blocking.advice.prevent.sqlite")
    }
    fn entra_allowed_host_suffixes(&self) -> &'static [&'static str] {
        &[]
    }
    fn azure_database_label(&self) -> &'static str {
        "Azure SQL"
    }
    fn wait_log_category_meaning(&self) -> String {
        t!("core.waits.category.log.meaning.sqlite")
    }
    fn wait_log_category_gist(&self) -> String {
        t!("core.waits.category.log.gist.sqlite")
    }
}

impl Dialect for Sqlite {
    fn quote(&self, ident: &str) -> String {
        format!("\"{}\"", ident.replace('"', "\"\""))
    }

    fn create_index_with_keys(&self, index: &NewIndex, key_source: IndexKeys<'_>) -> Option<String> {
        // No INCLUDE and no online build: SQLite builds an index under the database's write lock, so writers wait.
        // A SQLite index lives in its table's schema, which is written before the index name.
        let qualified = crate::dialect::identifier_token_end(crate::SqlSyntax::Sqlite, index.target).and_then(|at| {
            let leaf = index.target[at..].trim_start().strip_prefix('.')?.trim_start();
            Some((index.target[..at].trim_end(), leaf))
        });
        let (name, target) = match qualified {
            Some((schema, leaf)) => (format!("{schema}.{}", self.quote(index.name)), leaf),
            None => {
                if let IndexKeys::Statement { table_schema, .. } = key_source
                    && !table_schema.eq_ignore_ascii_case("main")
                {
                    return None;
                }
                (self.quote(index.name), index.target)
            }
        };
        let mut sql = format!(
            "CREATE {}INDEX IF NOT EXISTS {}\n    ON {} ({})",
            unique(index),
            name,
            target,
            key_source.render(self, index, false)
        );
        if let Some(filter) = index.filter {
            sql.push_str(&format!("\n    WHERE {filter}"));
        }
        sql.push_str(";\n-- SQLite builds an index under the database's write lock: writers wait until it finishes.");
        Some(sql)
    }

    fn drop_index(&self, schema: &str, _table: &str, index: &str) -> String {
        format!("DROP INDEX IF EXISTS {};", self.qualified(&[schema, index]))
    }

    fn refresh_statistics(&self, target: &str) -> Option<String> {
        Some(format!("ANALYZE {target};"))
    }

    fn end_session(&self, _session: &str) -> Option<String> {
        None
    }
}

//! YugabyteDB: PostgreSQL's SQL grammar over DocDB's distributed LSM storage.
use super::*;
use crate::dialect::{IndexKeys, NewIndex, included, unique};

pub(super) struct Yugabyte;

const PRIMARY_PRODUCT: ProductDescriptor = ProductDescriptor {
    id: "yugabyte",
    label: "YugabyteDB",
    plan_format: key!("core.engines.yugabyte.plan_format"),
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

/// Native TServer identity shared by YSQL read contexts and statement-counter qualification. This is a member
/// identifier, not a process generation, database identity or proof of cluster-wide visibility.
pub fn node_member(node: &str) -> Option<crate::telemetry::SharedResourceIdentity> {
    use crate::telemetry::{NativeIdentity, SharedResourceIdentity, SharedResourceKind};
    (node.len() == 32
        && node.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        && node.bytes().any(|byte| byte != b'0'))
    .then(|| SharedResourceIdentity {
        engine: Engine::Yugabyte,
        kind: SharedResourceKind::Node,
        namespace: NativeIdentity::new("yugabyte-tserver-uuid"),
        native: NativeIdentity::new(node),
    })
}

/// Parse the node, physical backend and start time that together identify a direct YSQL session. The same parser
/// guards Workspace routing, provider operations and suggested SQL; a plain PID never identifies a cluster session.
pub fn session_target(session: &str) -> crate::Result<(String, i32, String)> {
    let invalid = || crate::Error::invalid(t!("core.engines.yugabyte.session_target"));
    if session.len() > 160 {
        return Err(invalid());
    }
    let mut parts = session.split('/');
    let node = parts.next().ok_or_else(invalid)?.replace('-', "").to_ascii_lowercase();
    let pid = parts.next().and_then(|p| p.parse::<i32>().ok()).filter(|p| *p > 0).ok_or_else(invalid)?;
    let started = parts.next().ok_or_else(invalid)?;
    if parts.next().is_some()
        || node.len() != 32
        || !node.bytes().all(|b| b.is_ascii_hexdigit())
        || chrono::DateTime::parse_from_rfc3339(started)
            .or_else(|_| chrono::DateTime::parse_from_str(started, "%Y-%m-%d %H:%M:%S%.f%#z"))
            .is_err()
    {
        return Err(invalid());
    }
    Ok((node, pid, started.to_string()))
}

impl NativeEngineSpec for Yugabyte {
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
        Some(super::postgres::EDITOR_CATALOG)
    }

    #[cfg(feature = "telemetry")]
    fn operational_dashboard(&self) -> OperationalDashboard {
        OperationalDashboard::ReplicaLag {
            empty_status: crate::TileStatus::Unavailable,
            empty_message: key!("view.dashboard.replication.yugabyte"),
        }
    }

    #[cfg(feature = "telemetry")]
    fn missing_wait_evidence(&self) -> MissingWaitEvidence {
        MissingWaitEvidence::Unavailable {
            explanation: key!("view.dashboard.waits.yugabyte"),
            source: Some(crate::source_id::DOCDB_ACTIVITY_HISTORY),
        }
    }

    #[cfg(feature = "telemetry")]
    fn native_wait_class(&self, native_type: &str) -> Option<crate::telemetry::WaitClass> {
        super::postgres::postgres_wait_class(self.native_wait_mechanism(native_type), native_type)
    }

    fn shares_cluster_catalog_across_nodes(&self) -> bool {
        true
    }

    fn statement_counter_member(
        &self,
        identity: &crate::telemetry::NativeQueryIdentity,
    ) -> Option<crate::telemetry::SharedResourceIdentity> {
        fn oid(value: &str) -> bool {
            value.parse::<u32>().ok().is_some_and(|number| number > 0 && number.to_string() == value)
        }
        if !identity.is_valid()
            || !identity.query_id.parse::<i64>().ok().is_some_and(|value| value.to_string() == identity.query_id)
            || !identity.qualifiers.get("database_oid").is_some_and(|value| oid(value))
            || !identity.qualifiers.get("userid").is_some_and(|value| oid(value))
            || identity.qualifiers.get("toplevel").is_some_and(|value| !matches!(value.as_str(), "true" | "false"))
        {
            return None;
        }
        node_member(identity.qualifiers.get("node")?)
    }

    #[cfg(feature = "telemetry")]
    fn statement_retries(
        &self,
        source: &str,
        sample: &crate::telemetry::StatementCounterSample,
    ) -> Option<crate::statement_work_report::StatementRetryCounts> {
        use crate::telemetry::{RuntimeMetricKey, RuntimeMetricUnit};
        if !sample.is_valid()
            || source != "ysql-node-pg-stat-statements"
            || sample.scope != crate::MeasurementScope::Node
            || sample.member.as_ref()? != &self.statement_counter_member(&sample.identity)?
        {
            return None;
        }
        let count = |name: &str| {
            let point = sample.totals.iter().find(|counter| {
                matches!(&counter.key, RuntimeMetricKey::Native(native) if native == name)
                    && counter.unit == RuntimeMetricUnit::Count
            })?;
            point.total.integer().map(|value| value.to_string())
        };
        crate::statement_work_report::StatementRetryCounts::recorded(
            count("ysql.total_retries"),
            count("ysql.conflict_retries"),
            count("ysql.read_restart_retries"),
        )
    }

    #[cfg(feature = "telemetry")]
    fn query_retries(
        &self,
        query: &crate::QueryStat,
    ) -> Option<(crate::telemetry::SharedResourceIdentity, crate::statement_work_report::StatementRetryCounts)> {
        let identity = query.native_identity.as_ref()?;
        let member = self.statement_counter_member(identity)?;
        if query.id != identity.query_id {
            return None;
        }
        let costs = query.costs.as_ref()?.docdb.as_ref()?;
        let count = |value: Option<f64>| {
            let value = value?;
            (value.fract() == 0.0 && (0.0..(1u64 << 53) as f64).contains(&value)).then(|| (value as u64).to_string())
        };
        let counts = crate::statement_work_report::StatementRetryCounts::recorded(
            count(costs.retries),
            count(costs.conflict_retries),
            count(costs.read_restarts),
        )?;
        Some((member, counts))
    }

    #[cfg(feature = "telemetry")]
    fn modify_existing_index(&self, change: &ExistingIndexChange<'_>) -> ExistingIndexAdvice {
        if !change.index.is_disabled {
            return change.separate_index(|| t!("common.widen_index.yugabyte", index = &change.index.name));
        }
        change.restore(None, t!("common.bring_back.yugabyte", index = &change.index.name))
    }

    #[cfg(feature = "telemetry")]
    fn wait_report_notes(
        &self,
        _snapshot: &crate::Snapshot,
        _scope: crate::WaitScope,
        _io_timing_change: Option<&SettingChange>,
    ) -> Vec<String> {
        vec![t!("view.waits.note.yugabyte")]
    }

    #[cfg(feature = "telemetry")]
    fn table_ddl_primary_key_columns(&self, pk: &crate::IndexStat, quote: &dyn Fn(&str) -> String) -> String {
        ysql_native_keys(pk, quote)
    }

    #[cfg(feature = "telemetry")]
    fn table_ddl_table_suffix(&self, table: &crate::TableStat) -> String {
        let Some(native) = table.storage.as_ref().and_then(|s| s.docdb.as_ref()) else {
            return String::new();
        };
        let split = if !native.colocated && native.hash_key_columns.unwrap_or(0) > 0 && native.tablets.unwrap_or(0) > 1
        {
            format!(" SPLIT INTO {} TABLETS", native.tablets.unwrap_or(0))
        } else {
            String::new()
        };
        format!(" WITH (colocation = {}){split}", if native.colocated { "true" } else { "false" })
    }

    #[cfg(feature = "telemetry")]
    fn table_ddl_leading_note(&self, table: &crate::TableStat) -> Option<crate::i18n::Message> {
        table.storage.as_ref().and_then(|s| s.docdb.as_ref()).map(|_| crate::message!("ui.schema_model.logical_ysql"))
    }
}

impl EngineSpec for Yugabyte {
    fn deadlock_retry_detail(&self) -> Option<String> {
        Some(t!("core.deadlock.fix.retry.detail_code", code = "SQLSTATE 40P01"))
    }
    fn index_write_accounting(&self) -> IndexWriteAccounting {
        IndexWriteAccounting::Changes
    }
    fn query_family_grouping(&self) -> Option<QueryFamilyGrouping> {
        Some(QueryFamilyGrouping::NormalizedValueLists)
    }
    fn lock_history(&self, _server: &ServerInfo) -> LockHistory {
        LockHistory {
            capture: LockCapture::Existing(key!("support.lock_holder.yugabyte")),
            label: key!("support.lock_holder.log.yugabyte"),
        }
    }
    fn uuid_storage(&self) -> Option<UuidStorage> {
        Some(UuidStorage { data_type: "uuid", cost_context: "yugabyte" })
    }
    fn default_database(&self) -> &'static str {
        "yugabyte"
    }
    fn default_port(&self) -> Option<u16> {
        Some(5433)
    }

    fn session_id_format(&self) -> SessionIdFormat {
        SessionIdFormat::NativeIdAndGeneration
    }
    fn cleanup_evidence(&self) -> CleanupEvidence {
        CleanupEvidence::Unavailable
    }
    fn evidence_presentation(&self) -> EvidencePresentation {
        EvidencePresentation {
            storage_about: key!("ui.beyond_time.storage.about").into(),
            storage_untimed: key!("ui.beyond_time.storage.untimed").into(),
            health_empty: key!("ui.health.empty_hint").into(),
            generic_plan_context: key!("ui.plan_surface.generic_settings").into(),
            statistics_freshness: StatisticsFreshness::Unavailable,
            statistics_absence_known: false,
            workload_windowed_by_default: false,
            deadlock_source: key!("ui.deadlocks.source.yugabyte").into(),
            wait_history: key!("ui.waits_panel.no_history.yugabyte").into(),
            deadlock_time_window: false,
            retained_actual_plans: false,
        }
    }

    fn connection_security(&self) -> Option<crate::ConnectionSecuritySpec> {
        Some(super::postgres::connection_security())
    }

    fn partition_tail(&self) -> PartitionTail {
        PartitionTail::FromCatalog
    }
    fn products(&self) -> &'static [ProductDescriptor] {
        PRODUCTS
    }
    fn unused_index_advice(&self, _server: &ServerInfo, _table_kind: Option<&str>) -> String {
        t!("core.engines.yugabyte.unused_index")
    }
    fn session_advice(&self, command: &str) -> Option<String> {
        super::postgres::session_reset_advice(command)
    }
    fn constraint_validation(&self) -> ConstraintValidation {
        ConstraintValidation::Deferred
    }
    fn statement_metrics(&self) -> StatementMetrics {
        StatementMetrics {
            runtime_note: key!("core.engines.yugabyte.runtime_note").into(),
            ..StatementMetrics::pg_stat_statements(WriteLog::TransactionLog)
        }
    }
    fn signal_scope(&self, _server: &ServerInfo, key: &str) -> crate::MeasurementScope {
        if key == "oldest-transaction" { crate::MeasurementScope::Database } else { crate::MeasurementScope::Server }
    }

    fn wait_sampling(&self) -> Option<WaitSampling> {
        Some(WaitSampling::Sessions)
    }
    fn sql_syntax(&self) -> SqlSyntax {
        SqlSyntax::Postgres
    }
    fn inactive_index_state(&self, _: &ServerInfo) -> crate::IndexState {
        crate::IndexState::Invalid
    }
    fn abilities(&self) -> EngineAbilities {
        EngineAbilities { deadlocks: false, ..SERVER }
    }
    // YSQL asks for one with EXPLAIN, as PostgreSQL does.
    fn estimated_plans_label(&self) -> CatalogKey<'static> {
        catalog_key!("core.engines.estimated_plans.explain")
    }
    fn session_actions(&self) -> Vec<SessionAction> {
        vec![SessionAction::Cancel, SessionAction::Terminate]
    }
    fn validate_session_id(&self, session: &str) -> crate::Result<()> {
        session_target(session).map(|_| ())
    }
    fn connect(&self) -> Connect {
        Connect::server(
            "YugabyteDB",
            "yugabyte://yugabyte@db.example.com:5433/yugabyte",
            key!("core.engines.yugabyte.accepts"),
        )
    }
    fn is_reserved_identifier(&self, token: &str) -> bool {
        super::pg_identifiers::is_reserved(token, super::pg_identifiers::YSQL)
    }

    fn dialect(&self) -> &'static dyn Dialect {
        &Yugabyte
    }
    fn limitation_keys(&self) -> &'static [CatalogKey<'static>] {
        &[
            catalog_key!("core.engines.yugabyte.limitation.storage"),
            catalog_key!("core.engines.yugabyte.limitation.nodes"),
            catalog_key!("core.engines.yugabyte.limitation.generic_plans"),
            catalog_key!("core.engines.yugabyte.limitation.sharding"),
        ]
    }
    fn deadlock_limitation(&self) -> Option<String> {
        Some(t!("core.engines.yugabyte.deadlocks"))
    }
    fn refusal(&self, ability: Ability) -> Refusal {
        match ability {
            Ability::Deadlocks => Refusal::new(
                catalog_key!("core.engines.yugabyte.deadlocks"),
                Some(catalog_key!("core.engines.yugabyte.refusal.deadlocks_hint")),
            ),
            Ability::LastActualPlan => Refusal::new(
                catalog_key!("core.engines.yugabyte.refusal.last_actual_plan"),
                Some(catalog_key!("core.engines.yugabyte.refusal.last_actual_plan_hint")),
            ),
            Ability::OperatorProgress => Refusal::new(
                catalog_key!("core.engines.yugabyte.refusal.operator_progress"),
                Some(catalog_key!("core.engines.yugabyte.refusal.operator_progress_hint")),
            ),
            _ => Refusal::new(catalog_key!("core.engines.yugabyte.refusal.other"), None),
        }
    }
    fn mutating_function(&self, name: &str) -> bool {
        name.starts_with("yb_")
            && !matches!(
                name,
                "yb_servers"
                    | "yb_servers_metrics"
                    | "yb_lock_status"
                    | "yb_table_properties"
                    | "yb_is_local_table"
                    | "yb_get_local_tserver_uuid"
                    | "yb_server_region"
                    | "yb_server_cloud"
                    | "yb_server_zone"
                    | "yb_hash_code"
                    | "yb_is_database_colocated"
            )
    }
    fn database_setting(&self, server: &ServerInfo, name: &str, value: &str) -> Option<SettingChange> {
        let name = [
            "work_mem",
            "statement_timeout",
            "lock_timeout",
            "idle_in_transaction_session_timeout",
            "default_statistics_target",
        ]
        .into_iter()
        .find(|n| n.eq_ignore_ascii_case(name))?;
        Some(SettingChange {
            how: t!("core.engines.yugabyte.database_setting", name = name),
            sql: Some(format!(
                "ALTER DATABASE {} SET {name} = '{}';",
                self.quote(&server.database),
                value.replace('\'', "''")
            )),
        })
    }
    fn change_setting(&self, server: &ServerInfo, name: &str, value: &str) -> SettingChange {
        self.database_setting(server, name, value).unwrap_or_else(|| SettingChange {
            how: t!("core.engines.yugabyte.change_setting", name = name),
            sql: None,
        })
    }
    fn refresh_statistics(&self, target: &str) -> Fix {
        Fix {
            summary: t!("core.engines.yugabyte.refresh_statistics.summary"),
            sql: self.dialect().refresh_statistics(target),
            cost: Some(t!("core.engines.yugabyte.refresh_statistics.cost")),
        }
    }
    fn wait_not_per_statement(&self, _: &ServerInfo, _: &str) -> String {
        t!("core.engines.yugabyte.wait_not_per_statement")
    }
    fn index_advice_sources(&self, _: &ServerInfo, has_workload: bool) -> Option<String> {
        Some(if has_workload {
            t!("core.engines.yugabyte.index_advice_sources.workload")
        } else {
            t!("core.engines.yugabyte.index_advice_sources.no_workload")
        })
    }

    fn requires_native_index_definition(&self) -> bool {
        true
    }

    fn check_support(&self) -> CheckSupport {
        CheckSupport {
            deadlocks: false,
            over_indexed: false,
            index_usage_or_filtered: true,
            scan_heavy: false,
            btree_duplicate_or_fk: true,
            stale_stats: false,
            config: false,
            server_posture: false,
            network_and_backup_posture: true,
            operational_signals: false,
            chatty_query: true,
            query_plans_or_regression: true,
            failing_query: false,
            large_rows_or_log_or_planning: false,
            untrusted_or_query_family: true,
        }
    }

    fn primary_key_size_note(&self) -> Option<&'static str> {
        Some(key!("ui.indexes.yugabyte_pk_size"))
    }
    fn per_node_index_usage_resets(&self) -> bool {
        true
    }
    fn counter_reset_basis(&self) -> CounterResetBasis {
        CounterResetBasis::AlwaysResetTimestamp
    }
    fn unknown_counter_start_key(&self, _server: &ServerInfo) -> Option<&'static str> {
        Some(key!("support.since.cluster_nodes"))
    }
    fn requires_docdb_sharding_for_index_catalog(&self) -> bool {
        true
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
    fn is_large_value_column_type(&self, data_type: &str) -> bool {
        let lower = data_type.to_ascii_lowercase();
        matches!(lower.as_str(), "text" | "bytea" | "json" | "jsonb" | "xml" | "varchar" | "character varying")
    }
    fn unstable_query_guidance(&self) -> UnstableQueryGuidance {
        UnstableQueryGuidance {
            verify_log_key: key!("check.unstable_query.verify.server_log"),
            storage_wait_key: key!("check.unstable_query.wait.storage_commit"),
            referenced_lock: ReferencedKeyLockKind::KeyShare,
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
            check_thread_cache: false,
            detail: ConnectionChurnDetail::Static(key!("check.connection_churn.detail.yugabyte")),
            fix: ConnectionChurnFix::Static(key!("check.connection_churn.fix.yugabyte")),
        })
    }

    fn metadata_only_type_widening(
        &self,
        old_base: &str,
        old_params: Option<(u32, Option<u32>)>,
        new_base: &str,
        new_params: Option<(u32, Option<u32>)>,
    ) -> bool {
        super::postgres::postgres_compatible_type_widening(old_base, old_params, new_base, new_params)
    }

    #[cfg(feature = "telemetry")]
    fn wait_report_scope_and_source(
        &self,
        _period: WaitReportPeriod<'_>,
        _attributed: bool,
    ) -> (crate::WaitScope, String) {
        (crate::WaitScope::Statements, t!("view.waits.source.yugabyte"))
    }
    fn idle_in_transaction_prevention_advice(&self) -> String {
        t!("core.blocking.advice.prevent.postgres")
    }
    fn entra_allowed_host_suffixes(&self) -> &'static [&'static str] {
        &[]
    }
    fn azure_database_label(&self) -> &'static str {
        "YugabyteDB on Azure"
    }
    fn wait_log_category_meaning(&self) -> String {
        t!("core.waits.category.log.meaning.yugabyte")
    }
    fn wait_log_category_gist(&self) -> String {
        t!("core.waits.category.log.gist.yugabyte")
    }
}

#[cfg(feature = "telemetry")]
fn ysql_native_keys(index: &crate::IndexStat, quote: &dyn Fn(&str) -> String) -> String {
    let bare_column = |column: &str| {
        crate::model::strip_direction(column)
            .trim_end_matches(|c: char| c.is_ascii_whitespace())
            .strip_suffix(" ASC")
            .or_else(|| crate::model::strip_direction(column).strip_suffix(" asc"))
            .unwrap_or_else(|| crate::model::strip_direction(column))
            .replace(['[', ']', '"', '`'], "")
            .to_ascii_lowercase()
    };
    let hashes = index.docdb.as_ref().map(|d| d.hash_columns.as_slice()).unwrap_or(&[]);
    let mut parts = Vec::new();
    if hashes.len() == 1 {
        parts.push(format!("{} HASH", quote(&hashes[0])));
    } else if hashes.len() > 1 {
        let group = hashes.iter().map(|h| quote(h)).collect::<Vec<_>>().join(", ");
        parts.push(format!("({group}) HASH"));
    }
    for col in &index.columns {
        let col_bare = bare_column(col);
        if hashes.iter().any(|h| bare_column(h) == col_bare) {
            continue;
        }
        let (name, desc) = crate::dialect::strip_asc_desc(col);
        parts.push(format!("{} {}", quote(name), if desc { "DESC" } else { "ASC" }));
    }
    parts.join(", ")
}

impl Dialect for Yugabyte {
    fn quote(&self, name: &str) -> String {
        pg_identifiers::quote(name, pg_identifiers::YSQL)
    }
    fn create_index_with_keys(&self, index: &NewIndex, key_source: IndexKeys<'_>) -> Option<String> {
        // A bare first key defaults to HASH outside enhanced compatibility mode, and cannot serve a range filter.
        let keys = key_source.render(self, index, true);
        let mut sql =
            format!("CREATE {}INDEX {}\n    ON {} ({keys})", unique(index), self.quote(index.name), index.target);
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
    fn drop_index(&self, schema: &str, _: &str, name: &str) -> String {
        format!("DROP INDEX {};", self.qualified(&[schema, name]))
    }
    fn refresh_statistics(&self, target: &str) -> Option<String> {
        Some(format!("ANALYZE {target};"))
    }
    fn end_session(&self, session: &str) -> Option<String> {
        let (node, pid, started) = session_target(session).ok()?;
        Some(format!(
            "SELECT pg_catalog.pg_terminate_backend(a.pid) FROM pg_catalog.pg_stat_activity a\nWHERE a.pid = {pid} AND a.datname = pg_catalog.current_database()\n  AND a.backend_type = 'client backend' AND a.pid <> pg_catalog.pg_backend_pid()\n  AND COALESCE(a.application_name, '') <> 'culprit' AND a.backend_start = '{}'::timestamptz\n  AND pg_catalog.replace(pg_catalog.yb_get_local_tserver_uuid()::text, '-', '') = '{}';",
            started.replace('\'', "''"),
            node
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn session_identity_validation_keeps_native_scope_and_rejects_malformed_targets() {
        let node = "3d2d9e10-555b-4ae2-a683-a8402505e416";
        for started in ["2026-10-23T21:00:00.123456Z", "2026-10-23T21:00:00+03:00", "2026-10-23 21:00:00.123456+00"] {
            let id = format!("{node}/42/{started}");
            assert!(Yugabyte.validate_session_id(&id).is_ok());
            let (parsed, pid, at) = session_target(&id).unwrap();
            assert_eq!(parsed, node.replace('-', ""));
            assert_eq!(pid, 42);
            assert_eq!(at, started);
            for other in [Engine::Postgres, Engine::Mssql, Engine::Mysql] {
                assert!(other.spec().validate_session_id(&id).is_err());
                assert!(other.spec().validate_session_id("42").is_ok());
            }
        }
        for id in [
            "42".to_string(),
            format!("{node}/0/2026-10-23T21:00:00Z"),
            format!("{node}/-1/2026-10-23T21:00:00Z"),
            format!("{node}/2147483648/2026-10-23T21:00:00Z"),
            format!("{node}/42/2026-02-31T21:00:00Z"),
            format!("{node}/42/2026-10-23T21:00:00Z/extra"),
            format!("{node}/42/2026-10-23T21:00:00Z'; SELECT 1;--"),
            "x/42/2026-10-23T21:00:00Z".into(),
            "x/".repeat(1000),
        ] {
            assert!(Yugabyte.validate_session_id(&id).is_err(), "{id}");
            assert!(Yugabyte.end_session(&id).is_none());
        }
    }
    #[test]
    fn indexes_preserve_range_access_and_session_actions_require_node_identity() {
        let keys = vec!["created_at".into(), "id DESC".into()];
        let sql = Yugabyte
            .create_index(&NewIndex {
                target: "public.orders",
                unique: false,
                name: "by_time",
                keys: &keys,
                include: &[],
                filter: None,
                online: crate::Online::Unknown,
            })
            .unwrap();
        assert!(sql.contains("(created_at ASC, id DESC)"));
        assert!(!sql.contains("CONCURRENTLY"));
        assert!(Yugabyte.end_session("42").is_none());
        let sql = Yugabyte.end_session("3d2d9e10-555b-4ae2-a683-a8402505e416/42/2026-10-23T21:00:00Z").unwrap();
        assert!(
            sql.contains("yb_get_local_tserver_uuid")
                && sql.contains("backend_start")
                && sql.contains("client backend")
        );
    }
}

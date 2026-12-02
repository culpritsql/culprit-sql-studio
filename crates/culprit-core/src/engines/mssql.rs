//! SQL Server and Azure SQL.

use super::*;
#[cfg(feature = "telemetry")]
mod execution_profile;
#[cfg(feature = "telemetry")]
mod performance_counters;
use crate::dialect::{IndexKeys, NewIndex, Online, included, unique};
use crate::model::Capability;

pub(super) struct Mssql;

const EDITOR_CATALOG: EditorCatalogQueries = EditorCatalogQueries {
    columns: "/* culprit */ SELECT c.TABLE_SCHEMA, c.TABLE_NAME, t.TABLE_TYPE, c.COLUMN_NAME, c.DATA_TYPE
               FROM INFORMATION_SCHEMA.COLUMNS c
               JOIN INFORMATION_SCHEMA.TABLES t ON t.TABLE_SCHEMA = c.TABLE_SCHEMA AND t.TABLE_NAME = c.TABLE_NAME
              ORDER BY c.TABLE_SCHEMA, c.TABLE_NAME, c.ORDINAL_POSITION",
    databases: "/* culprit */ SELECT name FROM sys.databases WHERE state = 0 ORDER BY name",
    supplemental: None,
};

#[cfg(feature = "telemetry")]
impl Mssql {
    fn shared_resources_assessed(&self, snapshot: &crate::Snapshot) -> bool {
        let answers =
            |source: &str| self.snapshot_opt_in_sources(crate::SnapshotOptIn::SharedResources).contains(&source);
        snapshot
            .pressure
            .as_ref()
            .and_then(|pressure| pressure.instance_resources.as_deref())
            .is_some_and(|read| answers(&read.source.source) && read.is_valid())
            || crate::facts::mssql::memory_clerks(snapshot).is_some_and(|read| {
                read.description.target.engine() == snapshot.server.engine
                    && read.memory_clerk_source().is_ok_and(|coverage| answers(&coverage.source))
            })
    }
}

impl EngineSpec for Mssql {
    #[cfg(feature = "telemetry")]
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

    #[cfg(feature = "telemetry")]
    fn snapshot_opt_in_has_evidence(&self, opt_in: crate::SnapshotOptIn, snapshot: &crate::Snapshot) -> bool {
        use crate::{SnapshotOptIn::*, facts::mssql};
        match opt_in {
            RequestMemory => snapshot.pressure.as_ref().is_some_and(|pressure| pressure.request_memory.is_some()),
            PageWaitTargets => mssql::page_waits(snapshot).is_some(),
            TaskSpace => mssql::task_space(snapshot).is_some(),
            MemoryFailures => mssql::memory_failures(snapshot).is_some(),
            NativeFailures => mssql::extended_events(snapshot).is_some() || mssql::agent_jobs(snapshot).is_some(),
            SharedResources => self.shared_resources_assessed(snapshot),
            SessionMemory => false,
        }
    }

    fn editor_catalog_queries(&self) -> Option<EditorCatalogQueries> {
        Some(EDITOR_CATALOG)
    }

    #[cfg(feature = "telemetry")]
    fn execution_task_wait(&self, native_type: &str) -> Option<crate::telemetry::ExecutionTaskWaitKind> {
        execution_profile::wait_kind(native_type)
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

    fn deadlock_retry_detail(&self) -> Option<String> {
        Some(t!("core.deadlock.fix.retry.detail_error", error = "1205"))
    }
    fn index_write_accounting(&self) -> IndexWriteAccounting {
        IndexWriteAccounting::Statements
    }
    fn query_family_grouping(&self) -> Option<QueryFamilyGrouping> {
        Some(QueryFamilyGrouping::CachedStatements)
    }
    fn lock_history(&self, server: &ServerInfo) -> LockHistory {
        let (capture, label) = if server.platform().is_some_and(|p| p.is_azure_sql_database()) {
            (key!("support.lock_holder.azure_sql_database"), key!("support.lock_holder.log.azure_sql_database"))
        } else {
            (key!("support.lock_holder.mssql"), key!("support.lock_holder.log.mssql"))
        };
        LockHistory { capture: LockCapture::Existing(capture), label }
    }
    fn uuid_storage(&self) -> Option<UuidStorage> {
        Some(UuidStorage { data_type: "uniqueidentifier", cost_context: "mssql" })
    }
    #[cfg(feature = "telemetry")]
    fn operational_dashboard(&self) -> OperationalDashboard {
        OperationalDashboard::ReplicaLag {
            empty_status: crate::TileStatus::Good,
            empty_message: key!("view.dashboard.replication.none_mssql"),
        }
    }
    #[cfg(feature = "telemetry")]
    fn missing_wait_evidence(&self) -> MissingWaitEvidence {
        MissingWaitEvidence::WaitCounters
    }
    fn default_database(&self) -> &'static str {
        "master"
    }
    fn system_databases(&self) -> &'static [&'static str] {
        &["master"]
    }
    fn default_port(&self) -> Option<u16> {
        Some(1433)
    }
    fn plan_work_threshold(&self, _is_mariadb: bool, _has_row_cost_basis: bool) -> Option<f64> {
        Some(0.1)
    }
    fn parallel_thread_rows_include_leader(&self) -> Option<bool> {
        Some(true)
    }

    #[cfg(feature = "telemetry")]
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

    #[cfg(feature = "telemetry")]
    fn performance_counters(&self) -> Option<&'static crate::telemetry::PerformanceCounterProfile> {
        Some(&performance_counters::PROFILE)
    }

    fn session_id_format(&self) -> SessionIdFormat {
        SessionIdFormat::NativeId
    }
    fn cleanup_evidence(&self) -> CleanupEvidence {
        CleanupEvidence::LoggedAndVersionedTransactions
    }
    fn integrity_history_note(&self) -> Option<&'static str> {
        Some(key!("core.engines.mssql.integrity_history"))
    }
    fn evidence_presentation(&self) -> EvidencePresentation {
        EvidencePresentation {
            storage_about: key!("ui.beyond_time.storage.about").into(),
            storage_untimed: key!("ui.beyond_time.storage.untimed").into(),
            health_empty: key!("ui.health.empty_hint").into(),
            generic_plan_context: key!("ui.plan_surface.generic_settings").into(),
            statistics_freshness: StatisticsFreshness::PerObject,
            statistics_absence_known: false,
            workload_windowed_by_default: true,
            deadlock_source: key!("ui.deadlocks.source.mssql").into(),
            wait_history: key!("ui.waits_panel.no_history.mssql").into(),
            deadlock_time_window: true,
            retained_actual_plans: true,
        }
    }

    fn connection_security(&self) -> Option<crate::ConnectionSecuritySpec> {
        Some(connection_security())
    }

    fn partition_tail(&self) -> PartitionTail {
        PartitionTail::Unbounded
    }
    fn products(&self) -> &'static [ProductSpec] {
        const PRODUCTS: &[ProductSpec] =
            &[ProductSpec::primary(DatabaseProduct::Mssql, "SQL Server", key!("core.engines.mssql.plan_format"))];
        PRODUCTS
    }
    fn hide_index(&self, _server: &ServerInfo, schema: &str, table: &str, index: &str) -> Option<String> {
        Some(format!("ALTER INDEX {} ON {} DISABLE;", self.quote(index), self.qualified(&[schema, table])))
    }
    fn unused_index_advice(&self, _server: &ServerInfo, _table_kind: Option<&str>) -> String {
        t!("core.engines.mssql.unused_index")
    }
    fn session_advice(&self, _command: &str) -> Option<String> {
        Some(t!("core.engines.mssql.session_advice"))
    }
    fn constraint_validation(&self) -> ConstraintValidation {
        ConstraintValidation::OptimizerTrust
    }
    fn statement_metrics(&self) -> StatementMetrics {
        StatementMetrics {
            compilation_history: true,
            lock_time: true,
            runtime_note: key!("core.engines.mssql.runtime_note").into(),
            runtime_cache_note: Some(key!("core.engines.mssql.runtime_cache_note").into()),
            errors_note: Some(key!("core.engines.mssql.errors_note").into()),
            ..StatementMetrics::new(
                PlanningStep::Compiling,
                ReadUnit::Pages,
                Some(WriteRows::Rows),
                WriteLog::TransactionLog,
            )
        }
    }
    fn signal_scope(&self, server: &ServerInfo, key: &str) -> crate::MeasurementScope {
        let azure = server.on(crate::Platform::AzureSqlDatabase);
        let shared = matches!(
            key,
            "batch-requests"
                | "compiles-per-batch"
                | "recompiles-per-batch"
                | "page-life"
                | "new-connections"
                | "pooled-reuse"
        ) || (!azure
            && matches!(key, "signal-wait" | "threadpool-waits" | "threadpool-wait-ms" | "grant-wait-ms"));
        if shared { crate::MeasurementScope::Server } else { crate::MeasurementScope::Database }
    }

    #[cfg(feature = "telemetry")]
    fn scoped_signal_label(&self, signal: &crate::Signal) -> Option<crate::i18n::Message> {
        let whole = if signal.scope == crate::SignalScope::Sampled { "instance" } else { "server" };
        Some(match signal.key.as_str() {
            "batch-requests" => crate::message!("provider.mssql.signal.batch_requests", whole = "server"),
            "compiles-per-batch" => crate::message!("provider.mssql.signal.plans_compiled", whole = whole),
            "recompiles-per-batch" => crate::message!("provider.mssql.signal.plans_recompiled", whole = "server"),
            "page-life" => crate::message!("provider.mssql.signal.page_life", whole = "server"),
            "new-connections" => crate::message!("provider.mssql.signal.new_connections", whole = "server"),
            "pooled-reuse" => crate::message!("provider.mssql.signal.pooled_reuse", whole = "server"),
            "threadpool-wait-ms" => crate::message!("provider.mssql.signal.threadpool_wait_ms", whole = "instance"),
            "grant-wait-ms" => crate::message!("provider.mssql.signal.grant_wait_ms", whole = "instance"),
            _ => return None,
        })
    }

    #[cfg(feature = "telemetry")]
    fn native_wait_mechanism(&self, native_type: &str) -> Option<crate::telemetry::WaitMechanism> {
        use crate::telemetry::{LogRateGovernanceReason as Reason, WaitMechanism};
        // This wait reports result transfer, not whether client processing or transport caused the delay.
        // https://learn.microsoft.com/troubleshoot/sql/database-engine/performance/troubleshoot-query-async-network-io
        if native_type == "ASYNC_NETWORK_IO" {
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

    #[cfg(feature = "telemetry")]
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

    fn wait_sampling(&self) -> Option<WaitSampling> {
        Some(WaitSampling::Counters)
    }
    fn sql_syntax(&self) -> SqlSyntax {
        SqlSyntax::Mssql
    }
    fn inactive_index_state(&self, _server: &ServerInfo) -> crate::IndexState {
        crate::IndexState::Disabled
    }
    fn page_size_kb(&self) -> Option<u32> {
        Some(8)
    }
    fn requires_local_catalog_owner_without_incarnation(&self) -> bool {
        true
    }
    fn limitation_keys(&self) -> &'static [CatalogKey<'static>] {
        &[
            catalog_key!("core.engines.mssql.limitation.query_store"),
            catalog_key!("core.engines.mssql.limitation.estimated_plan"),
            catalog_key!("core.engines.mssql.limitation.host"),
        ]
    }

    fn connect(&self) -> Connect {
        Connect::server(
            "SQL Server",
            "Server=tcp:shop.database.windows.net;Database=shop;User ID=app",
            key!("core.engines.mssql.accepts"),
        )
    }

    fn abilities(&self) -> EngineAbilities {
        EngineAbilities { last_actual_plan: true, operator_progress: true, ..SERVER }
    }

    fn estimated_plans_label(&self) -> CatalogKey<'static> {
        catalog_key!("core.model.capability.showplan")
    }

    fn session_actions(&self) -> Vec<SessionAction> {
        vec![SessionAction::Terminate]
    }

    fn waiting_state(&self) -> &'static str {
        "suspended"
    }

    fn validates_statements_on_server(&self) -> bool {
        true
    }

    fn is_server_read_statement(&self, statement_type: &str) -> bool {
        const READ_TYPES: [&str; 4] = ["SELECT", "SELECT WITHOUT QUERY", "XML SELECT", "JSON SELECT"];
        READ_TYPES.iter().any(|r| r.eq_ignore_ascii_case(statement_type.trim()))
    }

    fn check_support(&self) -> CheckSupport {
        CheckSupport {
            deadlocks: true,
            over_indexed: true,
            index_usage_or_filtered: true,
            scan_heavy: false,
            btree_duplicate_or_fk: true,
            stale_stats: true,
            config: true,
            server_posture: true,
            network_and_backup_posture: true,
            operational_signals: true,
            chatty_query: true,
            query_plans_or_regression: true,
            failing_query: true,
            large_rows_or_log_or_planning: true,
            untrusted_or_query_family: true,
        }
    }

    fn native_plan_extension(&self) -> Option<&'static str> {
        Some("sqlplan")
    }
    fn native_plan_save_label(&self) -> &'static str {
        key!("ui.plans.share.save_sqlplan")
    }
    fn native_plan_save_hint(&self) -> &'static str {
        key!("ui.plans.share.save_sqlplan_hint")
    }
    fn at_prefixed_compiled_parameters(&self) -> bool {
        true
    }
    fn preserves_generated_index_name_case(&self) -> bool {
        true
    }
    fn strips_bracketed_database_prefix(&self) -> bool {
        true
    }
    fn rounds_windowed_workload_to_intervals(&self) -> bool {
        true
    }
    fn many_keys_phrase(&self, verb: &str) -> String {
        t!("queries.many_keys.mssql", verb = verb)
    }
    fn bulk_insert_phrase(&self) -> String {
        t!("queries.bulk_insert.mssql")
    }
    fn sequence_allocation_advice(&self, _server: &ServerInfo) -> SequenceAllocationAdvice {
        SequenceAllocationAdvice::CounterSequence(t!("check.chatty_query.sequence.mssql"))
    }
    fn counts_per_index_writes(&self) -> bool {
        true
    }
    fn force_plan_sql(&self, query_id: &str, plan_id: &str) -> Option<String> {
        let numeric = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
        (numeric(query_id) && numeric(plan_id))
            .then(|| format!("EXEC sp_query_store_force_plan @query_id = {query_id}, @plan_id = {plan_id};"))
    }
    fn is_large_value_column_type(&self, data_type: &str) -> bool {
        let lower = data_type.to_ascii_lowercase();
        lower.ends_with("(max)")
            || matches!(lower.as_str(), "xml" | "text" | "ntext" | "image" | "geography" | "geometry")
    }
    fn unstable_query_guidance(&self) -> UnstableQueryGuidance {
        UnstableQueryGuidance {
            verify_log_key: key!("check.unstable_query.verify.server_log"),
            storage_wait_key: key!("check.unstable_query.wait.storage_commit"),
            referenced_lock: ReferencedKeyLockKind::Shared,
            query_store_waits_only: true,
            can_log_slow_waits: false,
            storage_comparison: StorageWaitComparison::LogAndStorage,
        }
    }
    fn connection_churn_spec(&self, server: &ServerInfo) -> Option<ConnectionChurnSpec> {
        if server.on(crate::Platform::AzureSqlDatabase) {
            return None;
        }
        Some(ConnectionChurnSpec {
            min_per_second: 10.0,
            check_long_session_length: false,
            check_high_pooled_reuse: true,
            check_thread_cache: false,
            detail: ConnectionChurnDetail::MssqlPooledReuse,
            fix: ConnectionChurnFix::Static(key!("check.connection_churn.fix.mssql")),
        })
    }
    fn failing_query_windowed_aborts_without_codes(&self) -> bool {
        true
    }
    fn storage_file_grouping(&self) -> StorageFileGrouping {
        StorageFileGrouping::MssqlDatabaseFiles
    }
    fn idle_in_transaction_prevention_advice(&self) -> String {
        t!("core.blocking.advice.prevent.mssql")
    }
    fn reader_lock_rcsi_advice(&self) -> Option<String> {
        Some(t!("core.blocking.advice.readers_rcsi"))
    }
    fn numbers_query_store_plans(&self) -> bool {
        true
    }
    fn entra_allowed_host_suffixes(&self) -> &'static [&'static str] {
        &[
            ".database.windows.net",
            ".database.usgovcloudapi.net",
            ".database.chinacloudapi.cn",
            ".sql.azuresynapse.net",
            ".datawarehouse.fabric.microsoft.com",
        ]
    }
    fn deadlock_key_lookup_uses_rcsi(&self) -> bool {
        true
    }
    fn deadlock_write_lock_hint_sql(&self) -> &'static str {
        "SELECT … FROM … WITH (UPDLOCK, ROWLOCK) WHERE …;"
    }
    fn supports_memory_grant_feedback(&self) -> bool {
        true
    }
    fn azure_database_label(&self) -> &'static str {
        "Azure SQL"
    }
    fn wait_log_category_meaning(&self) -> String {
        t!("core.waits.category.log.meaning.mssql")
    }
    fn wait_log_category_gist(&self) -> String {
        t!("core.waits.category.log.gist.mssql")
    }
    fn plan_strips_database_qualifier(&self) -> bool {
        true
    }
    fn native_plan_is_showplan_xml(&self) -> bool {
        true
    }
    fn supports_resource_pool_subject(&self) -> bool {
        true
    }
    fn supports_resource_pool_wait_counters(&self) -> bool {
        true
    }
    #[cfg(feature = "telemetry")]
    fn accepts_native_settings_format(&self, format: crate::telemetry::NativeSettingsFormat) -> bool {
        matches!(
            format,
            crate::telemetry::NativeSettingsFormat::MssqlSettings
                | crate::telemetry::NativeSettingsFormat::AzureSqlManagedInstanceSettings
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
        use crate::facts::{EngineFact, MssqlFact};
        use crate::telemetry::{CollectionStop, MssqlExtendedEventsSnapshot};
        let invalid = || CollectionStop::InvalidPage.error();
        let mut rows = observations
            .iter()
            .map(|obs| match &obs.body {
                ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlExtendedEvent(row))) => {
                    Ok(row.as_ref().clone())
                }
                _ => Err(invalid()),
            })
            .collect::<crate::Result<Vec<_>>>()?;
        rows.sort_by_key(|row| row.position);
        let snapshot =
            MssqlExtendedEventsSnapshot { source, observed_from, observed_until, resource, observations: rows };
        snapshot
            .is_valid()
            .then(|| EngineFact::Mssql(MssqlFact::ExtendedEvents(Box::new(snapshot))))
            .ok_or_else(invalid)
    }
    #[cfg(feature = "telemetry")]
    fn table_ddl_generated_column_clauses(&self, nullability: &str, _default: Option<&str>) -> Option<Vec<String>> {
        Some(vec!["IDENTITY".into(), nullability.into()])
    }
    #[cfg(feature = "telemetry")]
    fn table_ddl_index_clustering_keyword(&self, is_clustered: bool) -> &'static str {
        if is_clustered { "CLUSTERED " } else { "NONCLUSTERED " }
    }

    fn dialect(&self) -> &'static dyn Dialect {
        &Mssql
    }

    fn change_setting(&self, _server: &ServerInfo, name: &str, value: &str) -> SettingChange {
        let literal = self.sql_syntax().setting_literal(value);
        SettingChange {
            how: t!("core.engines.mssql.change_setting", name = name, value = value),
            sql: literal.map(|literal| format!("EXEC sp_configure '{name}', {literal};\nRECONFIGURE;")),
        }
    }
    fn default_setting_value(&self, name: &str) -> Option<&'static str> {
        match name {
            "cost threshold for parallelism" => Some("5"),
            "max degree of parallelism" | "optimize for ad hoc workloads" => Some("0"),
            "max server memory (MB)" => Some("2147483647"),
            _ => None,
        }
    }

    #[cfg(feature = "telemetry")]
    fn modify_existing_index(&self, change: &ExistingIndexChange<'_>) -> ExistingIndexAdvice {
        let existing = change.index;
        let target = self.qualified(&[&existing.schema, &existing.table]);
        let name = self.quote(&existing.name);
        let add = change.missing();
        if existing.is_disabled && (add.is_empty() || existing.is_clustered || existing.is_primary_key) {
            let online = self.supports_online_rebuild(change.server) && !existing.is_clustered;
            let sql =
                format!("ALTER INDEX {name} ON {target} REBUILD{};", if online { " WITH (ONLINE = ON)" } else { "" });
            return change.restore(Some(sql), t!("common.bring_back.mssql", index = &existing.name));
        }
        if let Some(reason) = change.definition_refusal() {
            return ExistingIndexAdvice::Refused(reason);
        }
        let keys: Vec<String> = existing
            .columns
            .iter()
            .map(|k| match k.strip_suffix(" DESC") {
                Some(column) => format!("{} DESC", self.quote(column)),
                None => self.quote(k),
            })
            .collect();
        let all_include: Vec<String> = existing.include.iter().chain(add).map(|c| self.quote(c)).collect();
        let mut options = vec!["DROP_EXISTING = ON"];
        if self.supports_online_rebuild(change.server) {
            options.push("ONLINE = ON");
        }
        // The rebuild replaces the definition whole: without UNIQUE a unique index would stop enforcing it, and without its
        // filter a filtered index would take every row.
        let filter = existing.filter.as_deref().map(|f| format!("\n    WHERE {f}")).unwrap_or_default();
        let sql = format!(
            "CREATE {}NONCLUSTERED INDEX {name}\n    ON {target} ({})\n    INCLUDE ({}){filter}\n    WITH ({});",
            if existing.is_unique { "UNIQUE " } else { "" },
            keys.join(", "),
            all_include.join(", "),
            options.join(", ")
        );
        let columns = crate::format::list(add);
        let mut summary = vec![if existing.is_disabled {
            t!("common.widen_index.disabled", index = &existing.name, columns = &columns)
        } else {
            t!("common.widen_index.lookups", index = &existing.name, columns = &columns)
        }];
        summary.push(t!("common.widen_index.keeps"));
        if existing.is_unique {
            summary.push(t!("common.widen_index.unique", index = &existing.name));
        }
        ExistingIndexAdvice::Applicable(Fix {
            summary: summary.join(" "),
            sql: Some(sql),
            cost: existing.size_bytes.map(|b| t!("common.widen_index.cost", size = crate::format::bytes(b))),
        })
    }
    fn supports_online_rebuild(&self, server: &ServerInfo) -> bool {
        server.platform().is_some_and(|p| p.is_azure())
            || server
                .edition
                .as_deref()
                .is_some_and(|e| e.contains("Enterprise") || e.contains("Developer") || e.contains("Azure"))
    }
    fn refresh_statistics(&self, target: &str) -> Fix {
        Fix {
            summary: t!("core.engines.mssql.refresh_statistics.summary"),
            sql: self.dialect().refresh_statistics(target),
            cost: Some(t!("core.engines.mssql.refresh_statistics.cost")),
        }
    }

    fn wait_not_per_statement(&self, _server: &ServerInfo, _category: &str) -> String {
        t!("core.engines.mssql.wait_not_per_statement")
    }

    fn index_advice_sources(&self, server: &ServerInfo, _has_workload: bool) -> Option<String> {
        (!server.has(Capability::MissingIndexes)).then(|| t!("core.engines.mssql.index_advice_sources"))
    }

    #[cfg(feature = "telemetry")]
    fn storage_file_label(&self, kind: crate::FileKind, database: Option<&str>, name: &str) -> String {
        match (kind, database) {
            (crate::FileKind::Log, Some(db)) => t!("view.dashboard.storage.file.log", database = db),
            (_, Some(db)) if db.eq_ignore_ascii_case("tempdb") => "tempdb".into(),
            _ => name.to_owned(),
        }
    }

    fn advisor_strips_database_prefix(&self) -> bool {
        true
    }

    fn online_index_ddl(&self) -> super::OnlineIndexDdlKind {
        super::OnlineIndexDdlKind::MssqlOnlineOn
    }

    fn metadata_only_type_widening(
        &self,
        old_base: &str,
        old_params: Option<(u32, Option<u32>)>,
        new_base: &str,
        new_params: Option<(u32, Option<u32>)>,
    ) -> bool {
        match (old_base, new_base) {
            ("varchar", "varchar") => matches!(
                (old_params, new_params),
                (Some((old_len, None)), Some((new_len, None))) if new_len >= old_len && new_len <= 8000
            ),
            ("nvarchar", "nvarchar") => matches!(
                (old_params, new_params),
                (Some((old_len, None)), Some((new_len, None))) if new_len >= old_len && new_len <= 4000
            ),
            _ => false,
        }
    }

    #[cfg(feature = "telemetry")]
    fn wait_report_scope_and_source(&self, snapshot: &crate::Snapshot, attributed: bool) -> (crate::WaitScope, String) {
        let hours = snapshot.workload.as_ref().map(|w| w.measurement_hours());
        let uptime = snapshot.pressure.as_ref().and_then(|p| p.uptime_hours);
        if attributed {
            let keys = [
                key!("view.waits.source.query_store_days"),
                key!("view.waits.source.query_store_hours"),
                key!("view.waits.source.query_store_minutes"),
            ];
            return (crate::WaitScope::Window, super::wait_per_unit(hours.unwrap_or_default(), keys, &[]));
        }
        if snapshot.server.platform().is_some_and(|p| p.is_azure_sql_database()) {
            return (
                crate::WaitScope::SinceStartup,
                match uptime {
                    Some(uptime) => {
                        let keys = [
                            catalog_key!("view.waits.source.database_totals_days_ago"),
                            catalog_key!("view.waits.source.database_totals_hours_ago"),
                            catalog_key!("view.waits.source.database_totals_minutes_ago"),
                        ];
                        super::wait_per_unit(uptime, keys, &[])
                    }
                    None => t!("view.waits.source.database_totals"),
                },
            );
        }
        (
            crate::WaitScope::SinceStartup,
            match uptime {
                Some(uptime) => {
                    let keys = [
                        catalog_key!("view.waits.source.server_totals_days_ago"),
                        catalog_key!("view.waits.source.server_totals_hours_ago"),
                        catalog_key!("view.waits.source.server_totals_minutes_ago"),
                    ];
                    super::wait_per_unit(uptime, keys, &[])
                }
                None => t!("view.waits.source.server_totals"),
            },
        )
    }

    #[cfg(feature = "telemetry")]
    fn wait_report_notes(
        &self,
        snapshot: &crate::Snapshot,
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

impl Dialect for Mssql {
    fn quote(&self, ident: &str) -> String {
        format!("[{}]", ident.replace(']', "]]"))
    }

    fn create_index_with_keys(&self, index: &NewIndex, key_source: IndexKeys<'_>) -> Option<String> {
        let mut sql = format!(
            "CREATE {}NONCLUSTERED INDEX {}\n    ON {} ({})",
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
        match index.online {
            Online::Yes => sql.push_str("\n    WITH (ONLINE = ON);"),
            Online::No => sql.push(';'),
            Online::Unknown => sql.push_str(
                ";\n-- Add WITH (ONLINE = ON) on Enterprise or Azure SQL to keep the table available while it builds.",
            ),
        }
        Some(sql)
    }

    fn drop_index(&self, schema: &str, table: &str, index: &str) -> String {
        format!("DROP INDEX {} ON {};", self.quote(index), self.qualified(&[schema, table]))
    }

    fn refresh_statistics(&self, target: &str) -> Option<String> {
        Some(format!("UPDATE STATISTICS {target};"))
    }

    fn end_session(&self, session: &str) -> Option<String> {
        Some(format!("KILL {session};"))
    }
}

pub(super) fn connection_security() -> crate::ConnectionSecuritySpec {
    crate::ConnectionSecuritySpec {
        modes: vec![
            crate::ConnectionSecurityMode::new(
                "false",
                key!("ui.connection_security.mode.optional"),
                key!("ui.connection_security.description.optional"),
            )
            .aliases(&["no", "0", "optional"])
            .permits_plaintext()
            .permits_trust_override(),
            crate::ConnectionSecurityMode::new(
                "true",
                key!("ui.connection_security.mode.required"),
                key!("ui.connection_security.description.mssql_required"),
            )
            .aliases(&["yes", "1", "required", "mandatory"])
            .verifies_identity()
            .permits_trust_override(),
            crate::ConnectionSecurityMode::new(
                "strict",
                key!("ui.connection_security.mode.strict"),
                key!("ui.connection_security.description.strict"),
            )
            .verifies_identity(),
        ],
        default_mode: "true".into(),
        local_default_mode: "true".into(),
        mode_aliases: vec!["encrypt".into()],
        ca_aliases: vec!["trustServerCertificateCA".into()],
        mode_option: "encrypt".into(),
        ca_option: "trustServerCertificateCA".into(),
        trust_certificate_option: Some("trustServerCertificate".into()),
        hostname_option: Some("hostNameInCertificate".into()),
    }
}
/// Query Store being readable does not establish that the connected member records new local executions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QueryStoreReadMode {
    ReadOnly,
    ReadWrite,
    ReadCaptureSecondary,
}

impl QueryStoreReadMode {
    pub fn from_native(value: &str) -> Option<Self> {
        match value {
            "READ_ONLY" => Some(Self::ReadOnly),
            "READ_WRITE" => Some(Self::ReadWrite),
            "READ_CAPTURE_SECONDARY" => Some(Self::ReadCaptureSecondary),
            _ => None,
        }
    }

    /// Native permission to capture is separate from capture policy, retention and population coverage.
    pub fn accepts_local_capture(self) -> bool {
        matches!(self, Self::ReadWrite | Self::ReadCaptureSecondary)
    }
}

#[cfg(feature = "telemetry")]
mod commit_pipeline;

#[cfg(feature = "telemetry")]
const MIN_NEVER_CHECKED_DB_AGE_DAYS: f64 = 14.0;

/// Derive conservative `DBCC CHECKDB` age in days for SQL Server / Azure SQL Managed Instance writable primaries.
/// Azure SQL Database manages physical page verification in cloud storage and reports `1900-01-01`, so it stays `None`.
#[cfg(feature = "telemetry")]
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

#[cfg(all(test, feature = "telemetry"))]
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

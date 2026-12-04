//! SQL Server's portable policy and grammar.

use super::Mssql;
use crate::dialect::grammar::ReadSafetyProfile;
use crate::dialect::{
    Backslash::Literal,
    CompilationDirective, DashCommentRule, Dialect,
    DoubleQuote::{Identifier, String as StringQuote},
    GrammarProfile, IdentifierQuote, ImplicitStatementBoundary, PredicateCase, PreviewLimit, SettingTextLiteral,
    SqlMode, SqlToken as Token,
};
#[cfg(feature = "telemetry")]
use crate::dialect::{CreateIndexGrammar, MaintenanceGrammar};
use crate::engines::PlanCoverageWording;
use crate::engines::{
    CheckSupport, CleanupEvidence, ConnectionChurnDetail, ConnectionChurnFix, ConnectionChurnSpec,
    ConstraintValidation, CounterResetBasis, IndexWriteAccounting, LockCapture, LockHistory, OnlineIndexDdlKind,
    PartitionTail, PlanningStep, ProductDescriptor, QueryFamilyGrouping, ReadUnit, ReferencedKeyLockKind,
    ReplicaLagKind, SequenceAllocationAdvice, SessionIdFormat, SettingChange, StatisticsFreshness, StorageFileGrouping,
    StorageWaitComparison, TextSpec, UnstableQueryGuidance, UuidStorage, WaitSampling, WriteLog, WriteRows,
    profile::{
        CapabilityProfile, CatalogProfile, ConnectValues, ConnectionProfile, EvidenceValues, PlanCostInput,
        PlanProfile, Profile, RefusalKeys, ReportingProfile, ServerPolicyInput, StatementMetricValues, TlsModeValues,
        TlsValues, TypeParameters, default_missing_connection_signal_reason, default_missing_unfinished_runs_reason,
        no_storage_latency_samples, validate_numeric_session_id,
    },
};
use crate::engines::{DateCastIndexUse, ParallelWorkerRows, ParallelWorkerUnit};
#[cfg(feature = "telemetry")]
use crate::engines::{profile::WaitPolicyPeriod, wait_per_unit};
#[cfg(feature = "telemetry")]
use crate::maintenance::MaintenanceKind;
#[cfg(feature = "telemetry")]
use crate::sql::maintenance::{invalid, name_end, word};
use crate::{
    Capability, EngineAbilities, Fix, IndexState, MeasurementScope, Platform, SessionAction, catalog_key, key, t,
};
#[cfg(feature = "telemetry")]
use crate::{FileKind, Result, SignalScope, WaitScope};

pub(in crate::engines) const PRIMARY_PRODUCT: ProductDescriptor = ProductDescriptor {
    id: "mssql",
    label: "SQL Server",
    plan_format: key!("core.engines.mssql.plan_format"),
    prefix: None,
    wait_history_override: None,
    index_visibility: None,
    allows_set_persist: false,
    sequence_advice: None,
    histogram: None,
    slow_log_table_lock_time_counts_run: false,
    has_userstat_index_counters: false,
};

pub(in crate::engines) static PRODUCTS: &[ProductDescriptor] = &[PRIMARY_PRODUCT];

pub(in crate::engines) static CONNECTION: ConnectionProfile = ConnectionProfile {
    connection_options: &[],
    default_database: "master",
    system_databases: &["master"],
    default_port: Some(1433),
    connection_security: Some(TlsValues {
        raw_mode_trims_whitespace: true,
        raw_mode_ignores_separators: false,
        modes: &[
            TlsModeValues {
                value: "false",
                aliases: &["optional"],
                raw_aliases: &["optional", "no", "0"],
                label: key!("ui.connection_security.mode.optional"),
                description: key!("ui.connection_security.description.optional"),
                allows_plaintext: true,
                verifies_identity: false,
                verifies_chain: false,
                certificate_options: true,
                uses_ca: true,
                allows_trust_certificate: true,
                ca_verifies_certificate: false,
            },
            TlsModeValues {
                value: "true",
                aliases: &["mandatory"],
                raw_aliases: &["mandatory", "yes", "1"],
                label: key!("ui.connection_security.mode.required"),
                description: key!("ui.connection_security.description.mssql_required"),
                allows_plaintext: false,
                verifies_identity: true,
                verifies_chain: false,
                certificate_options: true,
                uses_ca: true,
                allows_trust_certificate: true,
                ca_verifies_certificate: false,
            },
            TlsModeValues {
                value: "strict",
                aliases: &[],
                raw_aliases: &[],
                label: key!("ui.connection_security.mode.strict"),
                description: key!("ui.connection_security.description.strict"),
                allows_plaintext: false,
                verifies_identity: true,
                verifies_chain: false,
                certificate_options: true,
                uses_ca: true,
                allows_trust_certificate: false,
                ca_verifies_certificate: false,
            },
        ],
        default_mode: "true",
        local_default_mode: "true",
        mode_option: "encrypt",
        mode_aliases: &["encrypt"],
        ca_option: "trustServerCertificateCA",
        ca_aliases: &["trustServerCertificateCA"],
        ca_is_exclusive: false,
        trust_certificate_option: Some("trustServerCertificate"),
        hostname_option: Some("hostNameInCertificate"),
    }),
    session_advice,
    connect: ConnectValues {
        choice: "SQL Server",
        file: false,
        ssh: true,
        example: "Server=tcp:shop.database.windows.net;Database=shop;User ID=app",
        accepts: key!("core.engines.mssql.accepts"),
    },
    session_actions: &[SessionAction::Terminate],
    session_id_format: SessionIdFormat::NativeId,
    #[cfg(feature = "telemetry")]
    live_session_id: SessionIdFormat::display,
    validate_session_id: validate_numeric_session_id,
    waiting_state: "suspended",
    validates_statements_on_server: true,
    server_read_statements: &["SELECT", "SELECT WITHOUT QUERY", "XML SELECT", "JSON SELECT"],
    entra_allowed_host_suffixes: &[
        ".database.windows.net",
        ".database.usgovcloudapi.net",
        ".database.chinacloudapi.cn",
        ".sql.azuresynapse.net",
        ".datawarehouse.fabric.microsoft.com",
    ],
    azure_database_label: "Azure SQL",
    azure_resource_type: Some("Microsoft.Sql/servers"),
    read_safety: &READ_SAFETY,
};

pub(in crate::engines) static PLAN: PlanProfile = PlanProfile {
    catalog_numbers: crate::engines::PlanCatalogNumbers {
        logical_table_row_estimates: false,
        parallel_settings: Some(crate::engines::ParallelCatalogSettings {
            cost_threshold: "cost threshold for parallelism",
            server_max_degree: "max degree of parallelism",
            database_max_degree: "MAXDOP",
        }),
    },
    plan_work_threshold,
    infer_unqualified_catalog_objects: true,
    date_cast_index_use: DateCastIndexUse::MaySeek,
    parallel_worker_rows: Some(ParallelWorkerRows { includes_leader: true, unit: ParallelWorkerUnit::Threads }),
    plan_export_flavor_labels: &[],
    coverage_wording: PlanCoverageWording {
        generic_override: None,
        regular: Some(|input| (!input.observed_actuals).then_some(catalog_key!("insight.note.mssql_estimated"))),
    },
    deadlock_retry_detail: Some(TextSpec {
        key: catalog_key!("core.deadlock.fix.retry.detail_error"),
        args: &[("error", "1205")],
    }),
    deadlock_limitation: None,
    dialect: &Mssql,
    table_dialects: &[],
    native_plan_extension: Some("sqlplan"),
    native_plan_save_label: key!("ui.plans.share.save_sqlplan"),
    native_plan_save_hint: key!("ui.plans.share.save_sqlplan_hint"),
    at_prefixed_compiled_parameters: true,
    primary_key_size_note: None,
    distributed_query_workers: false,
    plans_may_be_generic: false,
    plan_omits_filter_predicates: false,
    supports_plan_trigger_timings: false,
    deadlock_key_lookup_uses_rcsi: true,
    deadlock_write_lock_hint_sql: "SELECT … FROM … WITH (UPDLOCK, ROWLOCK) WHERE …;",
    has_uncosted_plan_sort_and_temp_steps: false,
    supports_memory_grant_feedback: true,
    nested_loop_conditions_support_cross_join_inference: false,
    redact_database_qualifiers: true,
    preserve_subplan_references: false,
    redact_function_to_two_parts: true,
    redact_parameter_type_schema: true,
    redact_xml_plan: true,
};

pub(in crate::engines) static CATALOG: CatalogProfile = CatalogProfile {
    tables_dataset_proves_statistics_coverage: false,
    inactive_index_state,
    hide_index,
    unused_index_advice,
    change_setting,
    default_setting_values: &[
        ("cost threshold for parallelism", "5"),
        ("max degree of parallelism", "0"),
        ("optimize for ad hoc workloads", "0"),
        ("max server memory (MB)", "2147483647"),
    ],
    database_setting: no_database_setting,
    supports_online_rebuild,
    refresh_statistics,
    index_advice_sources,
    metadata_only_type_widening,
    force_plan_sql,
    is_large_value_column_type,
    #[cfg(feature = "telemetry")]
    table_ddl_generated_column_clauses,
    #[cfg(feature = "telemetry")]
    index_clustering_keywords: ["NONCLUSTERED ", "CLUSTERED "],
    fk_type_affinity: no_fk_type_affinity,
};

pub(in crate::engines) static CAPABILITIES: CapabilityProfile = CapabilityProfile {
    index_write_accounting: IndexWriteAccounting::Statements,
    uuid_storage: Some(UuidStorage { data_type: "uniqueidentifier", cost_context: "mssql" }),
    evidence_presentation: EvidenceValues {
        storage_about: key!("ui.beyond_time.storage.about"),
        storage_untimed: key!("ui.beyond_time.storage.untimed"),
        health_empty: key!("ui.health.empty_hint"),
        generic_plan_context: key!("ui.plan_surface.generic_settings"),
        statistics_freshness: StatisticsFreshness::PerObject,
        statistics_absence_known: false,
        workload_windowed_by_default: true,
        deadlock_source: key!("ui.deadlocks.source.mssql"),
        wait_history: key!("ui.waits_panel.no_history.mssql"),
        deadlock_time_window: true,
        retained_actual_plans: true,
    },
    partition_tail: PartitionTail::Unbounded,
    constraint_validation: ConstraintValidation::OptimizerTrust,
    cleanup_evidence: CleanupEvidence::LoggedAndVersionedTransactions,
    abilities: EngineAbilities {
        sessions: true,
        wait_sample: true,
        deadlocks: true,
        measures_runs: true,
        plan_estimates: true,
        writes: true,
        periods: true,
        last_actual_plan: true,
        operator_progress: true,
        sign_in: true,
    },
    estimated_plans_label: catalog_key!("core.model.capability.showplan"),
    advisor_strips_database_prefix: true,
    foreign_key_requires_backing_index: false,
    requires_native_index_definition: false,
    online_index_ddl: OnlineIndexDdlKind::MssqlOnlineOn,
    supports_vacuum_and_not_valid_constraints: false,
    refusals: &[],
    refusal_fallback: RefusalKeys { message: catalog_key!("core.engines.refusal.cant"), hint: None },
    check_support: CheckSupport {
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
    },
    preserves_generated_index_name_case: true,
    requires_sharding_for_index_catalog: false,
    counts_per_index_writes: true,
    foreign_keys_opt_in_per_connection: false,
    enforces_integer_column_bounds: true,
    tracks_heap_hot_updates: false,
    compresses_large_values_out_of_line: false,
    character_types_share_fk_text_family: false,
};

pub(in crate::engines) static REPORTING: ReportingProfile = ReportingProfile {
    unavailable_wait_categories: None,
    query_family_grouping: Some(QueryFamilyGrouping::CachedStatements),
    lock_history,
    integrity_history_note: Some(key!("core.engines.mssql.integrity_history")),
    statement_metrics: StatementMetricValues {
        planning: PlanningStep::Compiling,
        planning_label: key!("core.engines.planning.compiling"),
        planning_setting: None,
        compilation_history: true,
        reads: ReadUnit::Pages,
        reads_label: key!("common.metric.pages_read_per_run"),
        write_rows: Some(WriteRows::Rows),
        write_rows_label: Some(TextSpec { key: catalog_key!("core.engines.write_rows.rows"), args: &[] }),
        lock_time: true,
        log: WriteLog::TransactionLog,
        log_name: key!("core.engines.log.transaction_log"),
        log_label: key!("core.engines.log_written.transaction_log"),
        missing_costs_note: None,
        errors_note: Some(key!("core.engines.mssql.errors_note")),
        runtime_note: key!("core.engines.mssql.runtime_note"),
        runtime_histogram_note: None,
        runtime_cache_note: Some(key!("core.engines.mssql.runtime_cache_note")),
    },
    wait_sampling: Some(WaitSampling::Counters),
    signal_scope,
    #[cfg(feature = "telemetry")]
    scoped_signal_label,
    page_size_kb: Some(8),
    limitation_keys: &[
        catalog_key!("core.engines.mssql.limitation.query_store"),
        catalog_key!("core.engines.mssql.limitation.estimated_plan"),
        catalog_key!("core.engines.mssql.limitation.host"),
    ],
    wait_not_per_statement,
    #[cfg(feature = "telemetry")]
    storage_file_label,
    missing_storage_latency_reason: no_storage_latency_samples,
    missing_connection_signal_reason: default_missing_connection_signal_reason,
    missing_unfinished_runs_reason: default_missing_unfinished_runs_reason,
    workload_window_start_is_exact_reset: false,
    #[cfg(feature = "telemetry")]
    wait_report_scope_and_source,
    strips_bracketed_database_prefix: true,
    rounds_windowed_workload_to_intervals: true,
    statement_digests_reset_with_table_counters: false,
    per_node_index_usage_resets: false,
    counter_reset_basis: CounterResetBasis::ServerRestart,
    unknown_counter_start_key: no_counter_start_key,
    many_keys_phrase,
    bulk_insert_phrase: TextSpec { key: catalog_key!("queries.bulk_insert.mssql"), args: &[] },
    sequence_allocation_advice,
    deadlocks_keep_latest_only: false,
    unstable_query_guidance: UnstableQueryGuidance {
        verify_log_key: key!("check.unstable_query.verify.server_log"),
        storage_wait_key: key!("check.unstable_query.wait.storage_commit"),
        referenced_lock: ReferencedKeyLockKind::Shared,
        query_store_waits_only: true,
        can_log_slow_waits: false,
        storage_comparison: StorageWaitComparison::LogAndStorage,
    },
    connection_churn_spec,
    failing_query_windowed_aborts_without_codes: true,
    replica_lag_kind: ReplicaLagKind::TransactionLogRedo,
    replica_table_write_counters_unavailable: false,
    storage_file_grouping: StorageFileGrouping::MssqlDatabaseFiles,
    connection_slot_uses_processes: None,
    session_wait_reports_lock_type: true,
    idle_in_transaction_prevention_advice: TextSpec {
        key: catalog_key!("core.blocking.advice.prevent.mssql"),
        args: &[],
    },
    reader_lock_rcsi_advice: Some(TextSpec { key: catalog_key!("core.blocking.advice.readers_rcsi"), args: &[] }),
    numbers_query_store_plans: true,
    wait_log_category_meaning: TextSpec { key: catalog_key!("core.waits.category.log.meaning.mssql"), args: &[] },
    wait_log_category_gist: TextSpec { key: catalog_key!("core.waits.category.log.gist.mssql"), args: &[] },
    explain_aggregate_run_variation: false,
    compilation_recheck_directive: Some(CompilationDirective { clause: "option", word: "recompile" }),
    retains_statement_family_entries: false,
    unqualified_monitoring_relations: &[],
};

#[cfg(feature = "telemetry")]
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

pub(in crate::engines) static PROFILE: Profile = Profile {
    products: PRODUCTS,
    connection: &CONNECTION,
    plan: &PLAN,
    grammar: &GRAMMAR,
    wire_sql_syntax: "mssql",
    catalog: &CATALOG,
    capabilities: &CAPABILITIES,
    reporting: &REPORTING,
    #[cfg(feature = "telemetry")]
    archive_placeholder_sources: ARCHIVE_PLACEHOLDERS,
};

fn session_advice(_: &str) -> Option<String> {
    Some(t!("core.engines.mssql.session_advice"))
}

fn plan_work_threshold(_: PlanCostInput<'_>) -> Option<f64> {
    Some(0.1)
}

fn inactive_index_state(_: ServerPolicyInput<'_>) -> IndexState {
    IndexState::Disabled
}

fn hide_index(_: ServerPolicyInput<'_>, schema: &str, table: &str, index: &str) -> Option<String> {
    Some(format!("ALTER INDEX {} ON {} DISABLE;", Mssql.quote(index), Mssql.qualified(&[schema, table])))
}

fn unused_index_advice(_: ServerPolicyInput<'_>, _: Option<&str>) -> String {
    t!("core.engines.mssql.unused_index")
}

fn change_setting(_: ServerPolicyInput<'_>, name: &str, value: &str) -> SettingChange {
    let literal = GRAMMAR.setting_literal(value);
    SettingChange {
        how: t!("core.engines.mssql.change_setting", name = name, value = value),
        sql: literal.map(|literal| format!("EXEC sp_configure '{name}', {literal};\nRECONFIGURE;")),
    }
}

fn no_database_setting(_: ServerPolicyInput<'_>, _: &str, _: &str) -> Option<SettingChange> {
    None
}

fn no_fk_type_affinity(_: &str) -> Option<&'static str> {
    None
}

fn no_counter_start_key(_: ServerPolicyInput<'_>) -> Option<&'static str> {
    None
}

fn supports_online_rebuild(server: ServerPolicyInput<'_>) -> bool {
    server.platform.is_some_and(Platform::is_azure)
        || server.edition.is_some_and(|edition| {
            edition.contains("Enterprise") || edition.contains("Developer") || edition.contains("Azure")
        })
}

fn refresh_statistics(dialect: &dyn Dialect, target: &str) -> Fix {
    Fix {
        summary: t!("core.engines.mssql.refresh_statistics.summary"),
        sql: dialect.refresh_statistics(target),
        cost: Some(t!("core.engines.mssql.refresh_statistics.cost")),
    }
}

fn index_advice_sources(server: ServerPolicyInput<'_>, _: bool) -> Option<String> {
    (!server.has(Capability::MissingIndexes)).then(|| t!("core.engines.mssql.index_advice_sources"))
}

fn metadata_only_type_widening(
    old_base: &str,
    old_params: TypeParameters,
    new_base: &str,
    new_params: TypeParameters,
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

fn force_plan_sql(query_id: &str, plan_id: &str) -> Option<String> {
    let numeric = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    (numeric(query_id) && numeric(plan_id))
        .then(|| format!("EXEC sp_query_store_force_plan @query_id = {query_id}, @plan_id = {plan_id};"))
}

fn is_large_value_column_type(data_type: &str) -> bool {
    let lower = data_type.to_ascii_lowercase();
    lower.ends_with("(max)") || matches!(lower.as_str(), "xml" | "text" | "ntext" | "image" | "geography" | "geometry")
}

#[cfg(feature = "telemetry")]
fn table_ddl_generated_column_clauses(nullability: &str, _: Option<&str>) -> Option<Vec<String>> {
    Some(vec!["IDENTITY".into(), nullability.into()])
}

fn lock_history(server: ServerPolicyInput<'_>) -> LockHistory {
    let (capture, label) = if server.on(Platform::AzureSqlDatabase) {
        (key!("support.lock_holder.azure_sql_database"), key!("support.lock_holder.log.azure_sql_database"))
    } else {
        (key!("support.lock_holder.mssql"), key!("support.lock_holder.log.mssql"))
    };
    LockHistory { capture: LockCapture::Existing(capture), label }
}

fn signal_scope(server: ServerPolicyInput<'_>, key: &str) -> MeasurementScope {
    let azure = server.on(Platform::AzureSqlDatabase);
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
    if shared { MeasurementScope::Server } else { MeasurementScope::Database }
}

#[cfg(feature = "telemetry")]
fn scoped_signal_label(key: &str, scope: SignalScope) -> Option<crate::i18n::Message> {
    let whole = if scope == SignalScope::Sampled { "instance" } else { "server" };
    Some(match key {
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

fn wait_not_per_statement(_: ServerPolicyInput<'_>, _: &str) -> String {
    t!("core.engines.mssql.wait_not_per_statement")
}

#[cfg(feature = "telemetry")]
fn storage_file_label(kind: FileKind, database: Option<&str>, name: &str) -> String {
    match (kind, database) {
        (FileKind::Log, Some(db)) => t!("view.dashboard.storage.file.log", database = db),
        (_, Some(db)) if db.eq_ignore_ascii_case("tempdb") => "tempdb".into(),
        _ => name.to_owned(),
    }
}

#[cfg(feature = "telemetry")]
fn wait_report_scope_and_source(period: WaitPolicyPeriod<'_>, attributed: bool) -> (WaitScope, String) {
    if attributed {
        let keys = [
            catalog_key!("view.waits.source.query_store_days"),
            catalog_key!("view.waits.source.query_store_hours"),
            catalog_key!("view.waits.source.query_store_minutes"),
        ];
        return (WaitScope::Window, wait_per_unit(period.workload_hours.unwrap_or_default(), keys, &[]));
    }
    if period.server.on(Platform::AzureSqlDatabase) {
        return (
            WaitScope::SinceStartup,
            match period.uptime_hours {
                Some(uptime) => {
                    let keys = [
                        catalog_key!("view.waits.source.database_totals_days_ago"),
                        catalog_key!("view.waits.source.database_totals_hours_ago"),
                        catalog_key!("view.waits.source.database_totals_minutes_ago"),
                    ];
                    wait_per_unit(uptime, keys, &[])
                }
                None => t!("view.waits.source.database_totals"),
            },
        );
    }
    (
        WaitScope::SinceStartup,
        match period.uptime_hours {
            Some(uptime) => {
                let keys = [
                    catalog_key!("view.waits.source.server_totals_days_ago"),
                    catalog_key!("view.waits.source.server_totals_hours_ago"),
                    catalog_key!("view.waits.source.server_totals_minutes_ago"),
                ];
                wait_per_unit(uptime, keys, &[])
            }
            None => t!("view.waits.source.server_totals"),
        },
    )
}

fn many_keys_phrase(verb: &str) -> String {
    t!("queries.many_keys.mssql", verb = verb)
}

fn sequence_allocation_advice(_: ServerPolicyInput<'_>) -> SequenceAllocationAdvice {
    SequenceAllocationAdvice::CounterSequence(t!("check.chatty_query.sequence.mssql"))
}

fn connection_churn_spec(server: ServerPolicyInput<'_>) -> Option<ConnectionChurnSpec> {
    if server.on(Platform::AzureSqlDatabase) {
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

fn mutating_function(_: &str) -> bool {
    false
}

pub(in crate::engines) static GRAMMAR: GrammarProfile = GrammarProfile {
    strict_identifier_quote: IdentifierQuote::BracketDoubling,
    modes: &[
        SqlMode { backslash: Literal, double_quote: Identifier },
        SqlMode { backslash: Literal, double_quote: StringQuote },
    ],
    default_double_quote: Identifier,
    default_string_backslash_escapes: false,
    ansi_quotes_sql_mode: false,
    accept_bracket_identifiers: true,
    accept_backtick_identifiers: false,
    unambiguous_double_quoted_identifiers: false,
    backtick_identifier_backslash_escapes: false,
    double_quoted_identifier_backslash_escapes: false,
    reject_identifier_backslashes_for_catalog_lookup: false,
    lowercase_bare_catalog_identifiers: false,
    catalog_identifier_case_may_be_ambiguous: true,
    statement_word_extra_continue: b"@#",
    predicate_case: PredicateCase::Preserve,
    bare_predicate_keywords: &[
        "and", "or", "not", "is", "null", "in", "like", "between", "case", "when", "then", "else", "end", "as",
        "collate", "exists", "distinct", "from",
    ],
    reserved_identifiers: &[],
    dollar_quote: crate::dialect::DollarQuote::Disabled,
    unicode_quotes: None,
    parenthesized_parameter_prefixes: b"",
    e_prefixed_string_escapes: false,
    escape_string_continuation_space: b"",
    hash_line_comment: crate::dialect::HashLineComment::Disabled,
    slash_line_comments: false,
    line_comment_end: crate::dialect::LineCommentEnd::CrOrLf,
    read_dash_comment: DashCommentRule::Always,
    span_dash_comment: DashCommentRule::Always,
    nested_block_comments: true,
    executable_comments: false,
    unclosed_quote_after_separator_is_error: false,
    fingerprint_named_parameters: b"@",
    fingerprint_dollar_number_parameters: true,
    fingerprint_fold_unary_sign: true,
    fingerprint_interval_unit_prefix: None,
    insert_format_has_raw_payload: false,
    setting_text_literal: SettingTextLiteral::UnicodePrefix,
    preview_limit: PreviewLimit::Top,
    limit_offset_comma: false,
    counter_update_last_insert_id: false,
    implicit_statement_boundary: Some(ImplicitStatementBoundary {
        second_statement: mssql_second_statement,
        error_hint: catalog_key!("core.sql.mssql_second_statement_hint"),
    }),
    #[cfg(feature = "telemetry")]
    maintenance: MaintenanceGrammar {
        classify_non_create,
        create_index: Some(CreateIndexGrammar {
            modifiers: &["UNIQUE", "CLUSTERED", "NONCLUSTERED", "COLUMNSTORE", "SPATIAL"],
            or_replace: false,
            concurrently: false,
            if_not_exists: false,
            omitted_name: false,
            using_before_on: false,
            only_after_on: false,
        }),
    },
};

pub(in crate::engines) static READ_SAFETY: ReadSafetyProfile = ReadSafetyProfile {
    mutating_function,
    read_starts: &["SELECT", "WITH"],
    side_effect_functions: &["openrowset", "opendatasource", "openquery"],
    side_effect_family: mssql_side_effect_family,
    deny_advisory_function_names: false,
    deny_explain_pragma: false,
    deny_next_value_for: true,
};

fn mssql_side_effect_family(n: &str) -> bool {
    n.starts_with("open") && matches!(n, "openrowset" | "opendatasource" | "openquery" | "openxml")
}

#[cfg(feature = "telemetry")]
fn classify_non_create(tokens: &[Token<'_>]) -> Result<Option<MaintenanceKind>> {
    if word(tokens, 0, "ALTER") && word(tokens, 1, "INDEX") {
        let at = name_end(tokens, 2).ok_or_else(invalid)?;
        if !word(tokens, at, "ON") {
            return Err(invalid());
        }
        let at = name_end(tokens, at + 1).ok_or_else(invalid)?;
        return Ok(if word(tokens, at, "REBUILD") {
            Some(MaintenanceKind::IndexRebuild)
        } else if word(tokens, at, "REORGANIZE") {
            Some(MaintenanceKind::IndexReorganize)
        } else {
            None
        });
    }
    if word(tokens, 0, "UPDATE") && word(tokens, 1, "STATISTICS") {
        name_end(tokens, 2).ok_or_else(invalid)?;
        return Ok(Some(MaintenanceKind::Statistics));
    }
    Ok(None)
}

/// Keywords that can only start a T-SQL statement: at the top level after the first word they begin a second one.
const MSSQL_STATEMENTS: &[&str] = &[
    "EXEC",
    "EXECUTE",
    "COMMIT",
    "ROLLBACK",
    "BEGIN",
    "SAVE",
    "GRANT",
    "REVOKE",
    "DENY",
    "DBCC",
    "KILL",
    "SHUTDOWN",
    "BACKUP",
    "RESTORE",
    "USE",
    "DECLARE",
    "WAITFOR",
    "RAISERROR",
    "THROW",
    "PRINT",
    "GO",
    "CHECKPOINT",
    "RECONFIGURE",
    "DEALLOCATE",
    "WHILE",
    "RETURN",
    "GOTO",
    "TRUNCATE",
    "CREATE",
    "ALTER",
    "DROP",
    "IF",
    "SET",
    "SELECT",
    "INSERT",
    "UPDATE",
    "DELETE",
    "MERGE",
    "WITH",
    "OPEN",
    "CLOSE",
    "BULK",
    "SETUSER",
    "REVERT",
    "ENABLE",
    "DISABLE",
    "RECEIVE",
    "SEND",
    "MOVE",
    "GET",
    "UPDATETEXT",
    "WRITETEXT",
    "READTEXT",
    "FETCH",
    "BREAK",
    "CONTINUE",
    "LINENO",
    "END",
    "ADD",
];

#[cfg(all(test, feature = "telemetry"))]
pub(crate) fn mssql_statement_keywords() -> &'static [&'static str] {
    MSSQL_STATEMENTS
}

/// The keyword that starts a second statement in one T-SQL text, if any. Conservative: a word SQL Server might read
/// as a new statement counts unless the first statement's grammar clearly allows it there (UNION SELECT, a CTE's main
/// query, MERGE's THEN UPDATE, ALTER TABLE … DROP COLUMN, DROP … IF EXISTS, a table hint's WITH (…)).
fn mssql_second_statement<'a>(tokens: &[Token<'a>]) -> Option<&'a str> {
    second_statement_at(tokens, 0)
}

/// IFs nested deeper than this count as more than one statement: the check recurses once per IF, and text from an
/// editor or an agent can nest them without end.
const MAX_IF_NESTING: u8 = 8;

fn second_statement_at<'a>(tokens: &[Token<'a>], nesting: u8) -> Option<&'a str> {
    // Query Store's parameterized text starts with the parameter declarations: `(@P1 nvarchar(4000))SELECT …`.
    let tokens = match tokens {
        [Token::Punct('('), Token::Word(w), ..] if w.starts_with('@') => {
            let mut depth = 0i32;
            let close = tokens.iter().position(|t| {
                match t {
                    Token::Punct('(') => depth += 1,
                    Token::Punct(')') => depth -= 1,
                    _ => {}
                }
                depth == 0
            });
            match close {
                Some(at) => &tokens[at + 1..],
                None => tokens,
            }
        }
        _ => tokens,
    };
    let upper = |t: &Token| match t {
        Token::Word(w) => Some(w.to_ascii_uppercase()),
        _ => None,
    };
    let first = tokens.iter().find_map(upper)?;
    let words: Vec<String> = tokens.iter().filter_map(upper).collect();
    // A module body (procedure, function, trigger) is a batch of its own: Culprit never runs one as a read, and a
    // production change asks first with the full text shown.
    let module = |w: &str| matches!(w, "PROC" | "PROCEDURE" | "FUNCTION" | "TRIGGER");
    if (first == "CREATE" || first == "ALTER") && words.iter().take(4).any(|w| module(w)) {
        return None;
    }
    // The main query a statement may still introduce: a CTE's or INSERT's SELECT (or a CTE's DML), one each.
    let mut main_query = matches!(first.as_str(), "WITH" | "INSERT");
    // The statement a CTE introduces (`WITH c AS (…) UPDATE …`): its clauses are read as that statement's.
    let mut cte_main: Option<String> = None;
    // An UPDATE (a statement's, or a MERGE's `THEN UPDATE`) whose SET clause hasn't come yet. That SET is
    // the UPDATE's; any other SET starts a statement (`UPDATE t SET x = 1 SET NOCOUNT ON` is two).
    let mut update_awaits_set = first == "UPDATE";
    let mut depth = 0i32;
    let mut seen_first = false;
    let mut previous: Option<String> = None;
    let mut seen_select = false;
    // GRANT/REVOKE/DENY name permissions (SELECT, EXECUTE, ALTER…) before ON or TO: words, not statements.
    let mut permissions = matches!(first.as_str(), "GRANT" | "REVOKE" | "DENY");
    for (i, token) in tokens.iter().enumerate() {
        match token {
            Token::Punct('(') => depth += 1,
            Token::Punct(')') => depth = (depth - 1).max(0),
            _ => {}
        }
        let Token::Word(raw) = token else {
            if !matches!(token, Token::Punct(_)) {
                previous = None;
            }
            continue;
        };
        let word = raw.to_ascii_uppercase();
        if permissions {
            if matches!(word.as_str(), "ON" | "TO" | "FROM") {
                permissions = false;
            }
            previous = Some(word);
            seen_first = true;
            continue;
        }
        if !seen_first {
            seen_first = true;
            previous = Some(word);
            continue;
        }
        // `t.exec`, `[t].exec`, `@begin`, `#tmp` and the like are names. A number before the dot is not: SQL Server reads
        // `1.EXEC` as the literal `1.` and then a new statement, and `1e.EXEC` likewise.
        let digit = |t: Option<&Token>| matches!(t, Some(Token::Punct(c)) if c.is_ascii_digit());
        let qualified = i >= 2
            && matches!(tokens[i - 1], Token::Punct('.'))
            && match tokens[i - 2] {
                Token::Quoted(..) => true,
                Token::Word(w) => {
                    w.starts_with(|c: char| c.is_alphabetic() || c == '_' || c == '#' || c == '@')
                        && !digit(i.checked_sub(3).and_then(|k| tokens.get(k)))
                }
                _ => false,
            };
        let next_word = tokens.get(i + 1).and_then(upper);
        let next_is_paren = matches!(tokens.get(i + 1), Some(Token::Punct('(')));
        let prev = previous.clone().unwrap_or_default();
        let starts = depth <= 0
            && !qualified
            && !raw.starts_with(['@', '#'])
            && MSSQL_STATEMENTS.contains(&word.as_str())
            && match word.as_str() {
                "SELECT" => {
                    let set_op = matches!(prev.as_str(), "UNION" | "EXCEPT" | "INTERSECT" | "ALL");
                    let allowed = set_op || (main_query && !seen_select);
                    if allowed && !set_op {
                        main_query = false;
                        if first == "WITH" {
                            cte_main = Some(word.clone());
                        }
                    }
                    !allowed
                }
                "INSERT" | "UPDATE" | "DELETE" | "MERGE" => {
                    let merge_action = (first == "MERGE" || cte_main.as_deref() == Some("MERGE")) && prev == "THEN";
                    let join_hint = word == "MERGE" && next_word.as_deref() == Some("JOIN");
                    let cte_dml = first == "WITH" && main_query && !seen_select;
                    if cte_dml {
                        main_query = false;
                        cte_main = Some(word.clone());
                    }
                    if word == "UPDATE" && (merge_action || cte_dml) {
                        update_awaits_set = true;
                    }
                    !(merge_action || join_hint || cte_dml)
                }
                // Table hints and options: WITH (NOLOCK), WITH TIES, WITH CHECK, WITH GRANT OPTION…; a CTE is `WITH x AS (`.
                "WITH" => {
                    matches!(tokens.get(i + 1), Some(Token::Word(_)) | Some(Token::Quoted(..)))
                        && tokens.get(i + 2).and_then(upper).as_deref() == Some("AS")
                }
                // UPDATE … SET is a clause, after a CTE too (`WITH c AS (…) UPDATE c SET …`).
                "SET" if update_awaits_set => {
                    update_awaits_set = false;
                    false
                }
                "SET" => {
                    let statement =
                        if first == "WITH" { cte_main.as_deref().unwrap_or("WITH") } else { first.as_str() };
                    matches!(
                        statement,
                        "SELECT" | "WITH" | "INSERT" | "UPDATE" | "DELETE" | "MERGE" | "DROP" | "CREATE" | "TRUNCATE"
                    )
                }
                "DROP" => first != "ALTER",
                "ALTER" => !(first == "CREATE" && prev == "OR"),
                "IF" => !(prev == "DROP" || matches!(next_word.as_deref(), Some("EXISTS") | Some("NOT"))),
                "ROLLBACK" | "GRANT" | "REVOKE" | "DENY" => prev != "WITH",
                "EXEC" | "EXECUTE" => !(first == "INSERT" && !seen_select),
                // `OPEN`/`CLOSE`/`GET`/`MOVE` and friends are only statements when followed by a name, not a call.
                "OPEN" | "CLOSE" | "GET" | "MOVE" | "SEND" | "RECEIVE" | "ENABLE" | "DISABLE" | "BULK" => {
                    !next_is_paren && first != "ALTER"
                }
                // A cursor fetch; in a query it's `OFFSET n ROWS FETCH NEXT m ROWS ONLY`.
                "FETCH" => !matches!(prev.as_str(), "ROW" | "ROWS"),
                // CASE … END is an expression; END CONVERSATION is a statement.
                "END" => next_word.as_deref() == Some("CONVERSATION"),
                // ALTER TABLE … ADD is a clause; ADD SIGNATURE / COUNTERSIGNATURE is a statement.
                "ADD" => matches!(next_word.as_deref(), Some("SIGNATURE") | Some("COUNTERSIGNATURE")),
                _ => true,
            };
        if word == "SELECT" && depth <= 0 {
            seen_select = true;
        }
        // `IF <condition> <statement>` is one statement: the first one after the condition is its body, checked as a
        // statement of its own. An ELSE branch or a BEGIN … END block of several still counts as more than one.
        if starts && first == "IF" {
            if nesting >= MAX_IF_NESTING {
                return Some(raw);
            }
            return second_statement_at(&tokens[i..], nesting + 1);
        }
        if starts {
            return Some(raw);
        }
        previous = Some(word);
    }
    None
}

/// The table whose optimizer statistics T-SQL refreshes. Comments and literals cannot name the operation, and
/// `UPDATE statistics SET …` (including an alias) is an ordinary row update. Ambiguous quoted text stays unknown.
pub fn mssql_statistics_target(text: &str) -> Option<String> {
    let readings = crate::sql::readings_for_grammar(crate::sql::without_parameter_list(text), &GRAMMAR).ok()?;
    let target = |tokens: &[Token<'_>]| -> Option<String> {
        if !matches!(tokens.first(), Some(Token::Word(w)) if w.eq_ignore_ascii_case("update"))
            || !matches!(tokens.get(1), Some(Token::Word(w)) if w.eq_ignore_ascii_case("statistics"))
            || tokens.iter().any(|t| matches!(t, Token::Word(w) if w.eq_ignore_ascii_case("set")))
        {
            return None;
        }
        let mut at = 2;
        loop {
            let name = match tokens.get(at)? {
                Token::Word(w) if !w.starts_with('@') => (*w).to_string(),
                Token::Quoted(w, b']') => w.replace("]]", "]"),
                Token::Quoted(w, b'"') => w.replace("\"\"", "\""),
                _ => return None,
            };
            if tokens.get(at + 1) != Some(&Token::Punct('.')) {
                return (!name.is_empty()).then_some(name);
            }
            at += 2;
        }
    };
    let first = target(readings.first()?)?;
    readings.iter().all(|tokens| target(tokens).as_deref() == Some(first.as_str())).then_some(first)
}

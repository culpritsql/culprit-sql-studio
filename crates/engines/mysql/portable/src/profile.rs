//! MySQL-family portable policy and grammar.

#[cfg(feature = "native-profile")]
use culprit_model::dialect::maintenance::{group_end, invalid, name_end, word};
use culprit_model::dialect::{
    Backslash::{Escapes, Literal},
    DashCommentRule, Dialect,
    DoubleQuote::{Identifier, String as StringQuote},
    GrammarProfile, IdentifierQuote, PredicateCase, PreviewLimit, ReadSafetyProfile, SettingTextLiteral, SqlMode,
};
#[cfg(feature = "native-profile")]
use culprit_model::dialect::{CreateIndexGrammar, MaintenanceGrammar, MaintenanceKind, SqlToken as Token};
use culprit_model::profile::{
    CapabilityProfile, CatalogProfile, ClassifiedLockKind, ConnectValues, ConnectionProfile, EvidenceValues, LockScope,
    PlanProfile, RefusalKeys, ReportingProfile, StatementMetricValues, TlsModeValues, TlsValues, TypeParameters,
    validate_numeric_session_id,
};
#[cfg(feature = "native-profile")]
use culprit_model::profile::{
    WaitPolicyPeriod, default_missing_connection_signal_reason, default_missing_unfinished_runs_reason,
    storage_file_name, wait_per_unit,
};
use culprit_model::{
    Ability, Capability, CleanupEvidence, ConstraintValidation, CoverageInput, DateCastIndexUse, EngineAbilities, Fix,
    HistogramStrategy, IndexState, IndexStep, IndexVisibility, IndexWriteAccounting, LockCapture, LockHistory,
    MeasurementScope, PartitionTail, PlanCostInput, PlanCoverageWording, PlanFlavorLabel, PlanPolicy, PlanningStep,
    ProductDescriptor, Profile, ReadUnit, ReferencedKeyLockKind, ReplicaLagKind, SequenceAllocationAdvice,
    ServerPolicyInput, SessionAction, SessionIdFormat, SettingChange, StatisticsFreshness, StorageFileGrouping,
    StorageWaitComparison, TextSpec, UnstableQueryGuidance, UuidStorage, WaitSampling, WriteLog, catalog_key, key, t,
};
#[cfg(feature = "native-profile")]
use culprit_model::{Result, SignalScope, WaitScope};
use culprit_model::{
    i18n::{Message, MessageValue},
    message,
};

use crate::{ID, Mysql};

pub const PRIMARY_PRODUCT: ProductDescriptor = ProductDescriptor {
    id: "mysql",
    label: "MySQL",
    plan_format: key!("core.engines.mysql.plan_format"),
    prefix: None,
    wait_history_override: None,
    index_visibility: Some(IndexVisibility::Invisible),
    allows_set_persist: true,
    sequence_advice: Some(TextSpec { key: catalog_key!("check.chatty_query.sequence.mysql"), args: &[] }),
    histogram: Some(HistogramStrategy::AnalyzeUpdateHistogram),
    slow_log_table_lock_time_counts_run: false,
    has_userstat_index_counters: false,
};

pub const MARIADB_PRODUCT: ProductDescriptor = ProductDescriptor {
    id: "mariadb",
    label: "MariaDB",
    plan_format: key!("core.engines.mysql.mariadb_plan_format"),
    prefix: Some("MariaDB"),
    wait_history_override: Some(key!("ui.waits_panel.no_history.mariadb")),
    index_visibility: Some(IndexVisibility::Ignored),
    allows_set_persist: false,
    sequence_advice: Some(TextSpec { key: catalog_key!("check.chatty_query.sequence.mariadb"), args: &[] }),
    histogram: Some(HistogramStrategy::AnalyzePersistent),
    slow_log_table_lock_time_counts_run: true,
    has_userstat_index_counters: true,
};

pub static PRODUCTS: &[ProductDescriptor] = &[PRIMARY_PRODUCT, MARIADB_PRODUCT];

/// What the process list calls a statement that waits for a lock, or for a table that everybody has to close first. A wait
/// for a row has no such name there. A session that waits for a lock which the application itself made up ("User lock") isn't
/// in here.
pub const LOCK_WAIT_STATES: &[&str] = &[
    "Waiting for backup lock",
    "Waiting for check constraint metadata lock",
    "Waiting for commit lock",
    "Waiting for event metadata lock",
    "Waiting for foreign key metadata lock",
    "Waiting for global read lock",
    "Waiting for resource groups metadata lock",
    "Waiting for schema metadata lock",
    "Waiting for stored function metadata lock",
    "Waiting for stored package body metadata lock",
    "Waiting for stored procedure metadata lock",
    "Waiting for table flush",
    "Waiting for table level lock",
    "Waiting for table metadata lock",
    "Waiting for tablespace metadata lock",
    "Waiting for trigger metadata lock",
];

const MYSQL_PUBLIC_STAGES: &[&str] = &[
    "stage/sql/altering table",
    "stage/sql/cleaning up",
    "stage/sql/closing tables",
    "stage/sql/committing alter table to storage engine",
    "stage/sql/copy to tmp table",
    "stage/sql/Creating sort index",
    "stage/sql/end",
    "stage/sql/Executing",
    "stage/sql/executing",
    "stage/sql/freeing items",
    "stage/sql/init",
    "stage/sql/Opening tables",
    "stage/sql/preparing",
    "stage/sql/preparing for alter table",
    "stage/sql/query end",
    "stage/sql/removing tmp table",
    "stage/sql/Sending data",
    "stage/sql/Sending to client",
    "stage/sql/Sorting result",
    "stage/sql/starting",
    "stage/sql/statistics",
    "stage/sql/System lock",
    "stage/sql/Updating",
    "stage/sql/updating",
    "stage/innodb/alter table (end)",
    "stage/innodb/alter table (flush)",
    "stage/innodb/alter table (insert)",
    "stage/innodb/alter table (log apply index)",
    "stage/innodb/alter table (log apply table)",
    "stage/innodb/alter table (merge sort)",
    "stage/innodb/alter table (read PK and internal sort)",
    "stage/innodb/buffer pool load",
];

const MYSQL_PUBLIC_WAITS: &[&str] = &[
    "wait/io/table/sql/handler",
    "wait/lock/table/sql/handler",
    "wait/lock/metadata/sql/mdl",
    "wait/synch/mutex/innodb/buf_pool_mutex",
    "wait/synch/mutex/innodb/log_sys_mutex",
    "wait/synch/mutex/innodb/trx_sys_mutex",
    "wait/synch/sxlock/innodb/btr_search_latch",
    "wait/synch/sxlock/innodb/hash_table_locks",
];

fn is_public_mysql_progress_phase(phase: &str) -> bool {
    MYSQL_PUBLIC_STAGES.iter().any(|known| phase.eq_ignore_ascii_case(known))
}

fn is_public_mysql_progress_wait(wait: &str) -> bool {
    LOCK_WAIT_STATES.iter().any(|known| wait.eq_ignore_ascii_case(known))
        || MYSQL_PUBLIC_WAITS.iter().any(|known| wait.eq_ignore_ascii_case(known))
}

static CONNECTION: ConnectionProfile = ConnectionProfile {
    display: culprit_model::profile::ConnectionDisplay {
        check_family: Some("MySQL/MariaDB"),
        saved_product: Some(|recorded| recorded.contains(MARIADB_PRODUCT.label).then_some(MARIADB_PRODUCT.label)),
        external_history_hint: None,
        url_schemes: &["mysql:", "mariadb:", "jdbc:mysql:", "jdbc:mariadb:"],
        address_formats: &[],
        compatible_wire_engines: &[],
        inferred_host_suffixes: &[],
        inferred_host_tokens: &["mysql"],
        cloud_sign_in: None,
        ads_matches_provider: |provider| provider.is_some_and(|name| name.eq_ignore_ascii_case("MYSQL")),
        dbeaver_matches_driver: |driver| driver.contains("mysql") || driver.contains("mariadb"),
        datagrip_matches_driver: |driver| driver.contains("mysql") || driver.contains("mariadb"),
        parse_server_endpoint: None,
    },
    selection_aliases: &[],
    connection_options: &[],
    ignored_connection_options: &[
        "connectTimeout",
        "connect_timeout",
        "socketTimeout",
        "netTimeoutForStreamingResults",
        "charset",
        "characterEncoding",
        "useUnicode",
        "collation",
        "serverTimezone",
        "connectionTimeZone",
        "autoReconnect",
        "tcpKeepAlive",
        "tcpNoDelay",
        "cachePrepStmts",
        "prepStmtCacheSize",
        "prepStmtCacheSqlLimit",
        "useServerPrepStmts",
        "useLocalSessionState",
        "rewriteBatchedStatements",
        "connectionAttributes",
        "programName",
    ],
    default_database: "",
    system_databases: PLAN_POLICY.system_databases,
    default_port: Some(3306),
    connection_security: Some(TlsValues {
        raw_mode_trims_whitespace: true,
        raw_mode_ignores_separators: false,
        modes: &[
            TlsModeValues {
                value: "DISABLED",
                aliases: &["disable"],
                raw_aliases: &["disable", "false", "off"],
                label: key!("ui.connection_security.mode.disabled"),
                description: key!("ui.connection_security.description.disabled"),
                allows_plaintext: true,
                verifies_identity: false,
                verifies_chain: false,
                certificate_options: false,
                uses_ca: false,
                allows_trust_certificate: false,
                ca_verifies_certificate: false,
            },
            TlsModeValues {
                value: "PREFERRED",
                aliases: &[],
                raw_aliases: &["prefer", "allow"],
                label: key!("ui.connection_security.mode.preferred"),
                description: key!("ui.connection_security.description.preferred"),
                allows_plaintext: true,
                verifies_identity: false,
                verifies_chain: false,
                certificate_options: true,
                uses_ca: false,
                allows_trust_certificate: false,
                ca_verifies_certificate: false,
            },
            TlsModeValues {
                value: "REQUIRED",
                aliases: &["trust"],
                raw_aliases: &["require", "true", "on", "trust"],
                label: key!("ui.connection_security.mode.required"),
                description: key!("ui.connection_security.description.required"),
                allows_plaintext: false,
                verifies_identity: false,
                verifies_chain: false,
                certificate_options: true,
                uses_ca: false,
                allows_trust_certificate: false,
                ca_verifies_certificate: false,
            },
            TlsModeValues {
                value: "VERIFY_CA",
                aliases: &["verify-ca"],
                raw_aliases: &["verify-ca"],
                label: key!("ui.connection_security.mode.verify_ca"),
                description: key!("ui.connection_security.description.verify_ca"),
                allows_plaintext: false,
                verifies_identity: false,
                verifies_chain: true,
                certificate_options: true,
                uses_ca: true,
                allows_trust_certificate: false,
                ca_verifies_certificate: false,
            },
            TlsModeValues {
                value: "VERIFY_IDENTITY",
                aliases: &["verify-full"],
                raw_aliases: &["verify-identity", "verify_full", "verify-full"],
                label: key!("ui.connection_security.mode.verify_identity"),
                description: key!("ui.connection_security.description.verify_identity"),
                allows_plaintext: false,
                verifies_identity: true,
                verifies_chain: false,
                certificate_options: true,
                uses_ca: true,
                allows_trust_certificate: false,
                ca_verifies_certificate: false,
            },
        ],
        default_mode: "VERIFY_IDENTITY",
        local_default_mode: "PREFERRED",
        mode_option: "ssl-mode",
        mode_aliases: &["sslmode", "ssl-mode", "ssl_mode"],
        ca_option: "ssl-ca",
        ca_aliases: &["sslrootcert", "ssl-ca", "ssl_ca", "sslca"],
        ca_is_exclusive: true,
        system_ca_selector: true,
        trust_certificate_option: None,
        hostname_option: None,
    }),
    session_advice,
    connect: ConnectValues {
        choice: "MySQL / MariaDB",
        file: None,
        ssh: true,
        example: "mysql://app@db.example.com:3306/shop",
        accepts: key!("core.engines.mysql.accepts"),
    },
    session_actions: &[SessionAction::Cancel, SessionAction::Terminate],
    session_id_format: SessionIdFormat::NativeId,
    validate_session_id: validate_numeric_session_id,
    validate_session_generation: Some(|_, generation, _, _| {
        generation.parse::<u64>().is_ok_and(|value| value > 0 && value.to_string() == generation)
    }),
    waiting_state: "active",
    validates_statements_on_server: false,
    server_read_statements: &["SELECT"],
    #[cfg(feature = "native-profile")]
    authentication: Some(&culprit_model::profile::ConnectionAuthentication {
        password_supported: true,
        none_supported: true,
        aws_iam_token_supported: true,
        aws_iam_token_refusal: None,
        aws_iam_connection_refusal: None,
        entra_resource: Some("https://ossrdbms-aad.database.windows.net"),
        entra_username_from_token: true,
        custom_auth_kinds: &[],
    }),
    #[cfg(not(feature = "native-profile"))]
    authentication: None,
    connection_auth_selector: None,
    connection_auth_selector_values: &[],
    unsupported_auth_selector_values: &[],
    application_intent_option: None,
    entra_allowed_host_suffixes: &[
        ".mysql.database.azure.com",
        ".mysql.database.usgovcloudapi.net",
        ".mysql.database.chinacloudapi.cn",
    ],
    allows_redirect_target: None,
    azure_database_label: "Azure Database for MySQL",
    #[cfg(feature = "native-profile")]
    cloud_discovery: Some(&culprit_model::profile::CloudDiscovery {
        azure: Ok(culprit_model::profile::AzureDiscovery {
            resource_type: "Microsoft.DBforMySQL/flexibleServers",
            host_suffix: "mysql.database.azure.com",
            flexible: Some(culprit_model::profile::FlexibleServerDiscovery {
                api_version: "2023-12-30",
                entra: culprit_model::profile::FlexibleEntraSource::Administrators,
                hidden_databases: &[],
                skip_default: false,
                io_metric: culprit_model::profile::FlexibleIoMetric::ConsumptionUsed,
            }),
        }),
        rds: Ok(&[
            culprit_model::profile::RdsTag::Exact("mysql"),
            culprit_model::profile::RdsTag::Exact("mariadb"),
            culprit_model::profile::RdsTag::Exact("aurora-mysql"),
            culprit_model::profile::RdsTag::Exact("aurora"),
        ]),
    }),
    #[cfg(not(feature = "native-profile"))]
    cloud_discovery: None,
    read_safety: &READ_SAFETY,
};

static PLAN: PlanProfile = PlanProfile {
    system_relation: |_, _, _| false,
    logical_table_row_estimates: false,
    plan_work_threshold,
    infer_unqualified_catalog_objects: false,
    date_cast_index_use: DateCastIndexUse::TreatAsWrapped,
    parallel_worker_rows: None,
    leading_wildcard_advice: Some(culprit_model::LeadingWildcardAdvice::text(leading_wildcard_wording)),
    plan_export_flavor_labels: &[PlanFlavorLabel { token: MARIADB_PRODUCT.id, label: MARIADB_PRODUCT.label }],
    coverage_wording: PlanCoverageWording { generic_override: None, regular: Some(plan_coverage_note) },
    non_sargable_advice,
    statistics_advice: Some(statistics_advice),
    spill_advice: Some(culprit_model::PlanSpillAdvice::SortMergePasses),
    query_work: &QUERY_WORK,
    unsupported_format: None,
    deadlock_retry_detail: Some(TextSpec {
        key: catalog_key!("core.deadlock.fix.retry.detail_error"),
        args: &[("code", "1213")],
    }),
    dialect: &Mysql,
    parent_advice_kinds: &[],
    table_dialects: &[],
    native_plan_extension: None,
    native_plan_save_label: key!("ui.plans.share.save_native"),
    native_plan_save_hint: key!("ui.plans.share.save_native_hint"),
    captured_parameters: None,
    primary_key_size_note: None,
    distributed_query_workers: false,
    plans_may_be_generic: false,
    plan_omits_filter_predicates: false,
    supports_plan_trigger_timings: false,
    deadlock_key_lookup_avoided_by_row_versions: false,
    deadlock_write_lock_hint_sql: "SELECT … FROM … WHERE … FOR UPDATE;",
    has_uncosted_plan_sort_and_temp_steps: true,
    nested_loop_conditions_support_cross_join_inference: false,
    preserve_subplan_references: false,
    redact_parameter_type: None,
    xml_plan_redaction: None,
    plan_operators: crate::plan::redaction::OPERATORS,
    plan_text_labels: crate::plan::redaction::TEXT_LABELS,
    plan_text_measures: crate::plan::redaction::TEXT_MEASURES,
    plan_trailing_metric_keys: crate::plan::redaction::TRAILING_METRIC_KEYS,
    plan_json_keys: crate::plan::redaction::JSON_KEYS,
    plan_json_enums: crate::plan::redaction::JSON_ENUMS,
    plan_prop_keys: crate::plan::redaction::PROP_KEYS,
    plan_prop_enums: crate::plan::redaction::PROP_ENUMS,
    plan_fact_enums: crate::plan::redaction::FACT_ENUMS,
    plan_fact_catalog_keys: crate::plan::redaction::FACT_CATALOG_KEYS,
    plan_text_syntax: culprit_model::plan::PlanTextSyntax::ArrowTree,
    plan_sensitive_operators: &[],
    plan_synthetic_targets: crate::plan::redaction::SYNTHETIC_TARGETS,
    plan_table_operators: &[],
    plan_safe_descriptions: crate::plan::redaction::SAFE_DESCRIPTIONS,
    plan_object_labels: &[],
};

static CATALOG: CatalogProfile = CatalogProfile {
    tables_dataset_proves_statistics_coverage: false,
    inactive_index_state,
    before_an_index_change,
    hide_index,
    unused_index_advice,
    change_setting,
    default_setting_values: &[],
    database_setting: no_database_setting,
    supports_online_rebuild: no_online_rebuild,
    refresh_statistics,
    index_advice_sources,
    metadata_only_type_widening: no_metadata_only_type_widening,
    force_plan_sql: no_force_plan_sql,
    is_large_value_column_type: no_large_value_column_type,
    #[cfg(feature = "native-profile")]
    generated_column_clauses: Some(generated_column_clauses),
    #[cfg(not(feature = "native-profile"))]
    generated_column_clauses: None,
    fk_type_affinity: no_fk_type_affinity,
};

static CAPABILITIES: CapabilityProfile = CapabilityProfile {
    capability_labels: &[(Capability::PerformanceSchema, catalog_key!("core.model.capability.performance_schema"))],
    query_log_status: None,
    index_write_accounting: IndexWriteAccounting::Changes,
    uuid_storage: Some(UuidStorage {
        data_type: "binary(16)",
        cost: catalog_key!("check.unindexed_fk.summary.uuid_text_cost.mysql"),
    }),
    evidence_presentation: EvidenceValues {
        storage_about: key!("ui.beyond_time.storage.about"),
        health_empty: key!("ui.health.empty_hint"),
        generic_plan_context: key!("ui.plan_surface.generic_settings"),
        statistics_freshness: StatisticsFreshness::PerTable,
        statistics_absence_known: false,
        windowed_history: None,
        spill_hint: Some(key!("ui.measured_run.spill.mysql")),
        reads_hint: Some(key!("ui.measured_run.reads.mysql")),
        large_values_hint: None,
        deadlock_source: key!("ui.deadlocks.source.mysql"),
        wait_history: key!("ui.waits_panel.no_history.mysql"),
        deadlock_time_window: true,
        retained_actual_plans: false,
    },
    partition_tail: PartitionTail::FromCatalog,
    constraint_validation: ConstraintValidation::Unsupported,
    cleanup_evidence: CleanupEvidence::SharedUndoReadViews,
    abilities: EngineAbilities {
        sessions: true,
        wait_sample: true,
        deadlocks: true,
        measures_runs: true,
        plan_estimates: true,
        writes: true,
        periods: true,
        last_actual_plan: false,
        operator_progress: false,
        sign_in: true,
    },
    estimated_plans_label: catalog_key!("core.engines.estimated_plans.explain"),
    advisor_strips_database_prefix: false,
    foreign_key_requires_backing_index: true,
    requires_native_index_definition: false,
    supports_vacuum_and_not_valid_constraints: false,
    refusals: &[
        (
            Ability::LastActualPlan,
            RefusalKeys {
                message: catalog_key!("core.engines.mysql.refusal.last_actual_plan"),
                hint: Some(catalog_key!("core.engines.mysql.refusal.last_actual_plan_hint")),
            },
        ),
        (
            Ability::OperatorProgress,
            RefusalKeys {
                message: catalog_key!("core.engines.mysql.refusal.operator_progress"),
                hint: Some(catalog_key!("core.engines.refusal.operator_progress_hint")),
            },
        ),
    ],
    refusal_fallback: RefusalKeys { message: catalog_key!("core.engines.refusal.cant"), hint: None },
    preserves_generated_index_name_case: PLAN_POLICY.preserves_generated_index_name_case,
    every_index_matters: false,
    requires_sharding_for_index_catalog: PLAN_POLICY.requires_sharding_for_index_catalog,
    counts_per_index_writes: false,
    enforces_integer_column_bounds: true,
    tracks_heap_hot_updates: false,
    compresses_large_values_out_of_line: false,
    character_types_share_fk_text_family: false,
};

static REPORTING: ReportingProfile = ReportingProfile {
    unavailable_wait_categories: None,
    query_family_grouping: None,
    lock_history,
    integrity_history_note: None,
    statement_metrics: StatementMetricValues {
        planning: PlanningStep::Planning,
        planning_label: key!("core.engines.planning.planning"),
        planning_setting: None,
        statement_history: None,
        reads: PLAN_POLICY.read_unit,
        reads_label: PLAN_POLICY.read_per_run_key,
        write_rows: None,
        write_rows_label: None,
        lock_time: true,
        log: WriteLog::TransactionLog,
        log_name: key!("core.engines.log.transaction_log"),
        log_label: key!("core.engines.log_written.transaction_log"),
        missing_costs_note: Some(key!("core.engines.mysql.missing_costs_note")),
        errors_note: None,
        runtime_note: key!("core.engines.mysql.runtime_note"),
        runtime_histogram_note: Some(key!("core.engines.mysql.runtime_histogram_note")),
        runtime_cache_note: None,
    },
    wait_sampling: Some(WaitSampling::Counters),
    signal_scope,
    #[cfg(feature = "native-profile")]
    native_readings: Some(&culprit_model::profile::NativeReadingPresentation {
        signal_rules: super::signal_rules::SIGNAL_RULES,
        check_words: &culprit_model::CheckWords::NONE,
        constraints: None,
        scoped_signal_label,
        storage_file_label: storage_file_name,
        wait_report_scope_and_source,
        missing_storage_latency_reason,
        missing_connection_signal_reason: default_missing_connection_signal_reason,
        missing_unfinished_runs_reason: default_missing_unfinished_runs_reason,
    }),
    #[cfg(not(feature = "native-profile"))]
    native_readings: None,
    page_size_kb: None,
    limitation_keys: &[
        catalog_key!("core.engines.mysql.limitation.digests"),
        catalog_key!("core.engines.mysql.limitation.innodb_status"),
        catalog_key!("core.engines.mysql.limitation.products"),
    ],
    wait_not_per_statement,
    workload_window_start_is_exact_reset: false,
    strips_bracketed_database_prefix: false,
    rounds_windowed_workload_to_intervals: false,
    statement_digests_reset_with_table_counters: true,
    counter_start_override,
    many_keys_phrase,
    bulk_insert_phrase: TextSpec { key: catalog_key!("queries.bulk_insert.mysql"), args: &[] },
    sequence_allocation_advice,
    undated_latest_deadlock: Some(catalog_key!("core.engines.mysql.undated_deadlock")),
    unstable_query_guidance: UnstableQueryGuidance {
        verify_log_key: key!("check.unstable_query.verify.slow_query_log"),
        storage_wait_key: key!("check.unstable_query.wait.storage_commit"),
        referenced_lock: ReferencedKeyLockKind::Shared,
        can_log_slow_waits: true,
        storage_comparison: StorageWaitComparison::LogAndStorage,
    },
    replica_lag_kind: ReplicaLagKind::BinlogRelay,
    replica_table_write_counters_unavailable: false,
    storage_file_grouping: StorageFileGrouping::NamedFiles,
    connection_slot_uses_processes: Some(false),
    session_wait_reports_lock_type: false,
    idle_in_transaction_prevention_advice: TextSpec {
        key: catalog_key!("core.blocking.advice.prevent.mysql"),
        args: &[],
    },
    prepared_transaction_advice: Some(TextSpec { key: catalog_key!("core.blocking.advice.prepared.mysql"), args: &[] }),
    reader_lock_advice: None,
    session_activity: classify_mysql_session,
    blocking_lock_kind: classify_mysql_lock,
    is_lock_wait_type: culprit_model::profile::no_wait_match,
    is_reader_lock_wait: culprit_model::profile::no_wait_match,
    // InnoDB gives the start of a transaction in whole seconds.
    start_times_round_to_ms: 1_000,
    lock_can_belong_to_session: is_kept_by_the_session,
    wait_log_category_meaning: TextSpec { key: catalog_key!("core.waits.category.log.meaning.mysql"), args: &[] },
    wait_log_category_gist: TextSpec { key: catalog_key!("core.waits.category.log.gist.mysql"), args: &[] },
    explain_aggregate_run_variation: false,
    retains_statement_family_entries: false,
    monitoring: PLAN_POLICY.monitoring,
    is_public_progress_phase: is_public_mysql_progress_phase,
    is_public_progress_phase_basis: culprit_model::profile::no_public_progress_text,
    is_public_progress_wait: is_public_mysql_progress_wait,
};

pub static PROFILE: Profile = Profile {
    id: &ID,
    debug_name: "Mysql",
    products: PRODUCTS,
    connection: &CONNECTION,
    plan: &PLAN,
    grammar: &GRAMMAR,
    catalog: &CATALOG,
    capabilities: &CAPABILITIES,
    reporting: &REPORTING,
};

/// The independent plan facet used by portable plan consumers.
pub static PLAN_POLICY: PlanPolicy = PlanPolicy {
    id: &ID,
    plan: &PLAN,
    label: PRIMARY_PRODUCT.label,
    native_plan_extension: PLAN.native_plan_extension,
    preserves_generated_index_name_case: false,
    requires_sharding_for_index_catalog: false,
    grammar: &GRAMMAR,
    read_safety: &READ_SAFETY,
    system_databases: &["information_schema", "mysql", "performance_schema", "sys"],
    products: PRODUCTS,
    read_unit: ReadUnit::RowsExamined,
    read_per_run_key: key!("common.metric.rows_examined_per_run"),
    monitoring: culprit_model::MonitoringProfile {
        schemas: &["information_schema", "performance_schema", "mysql", "sys"],
        relations: &[],
        relation_prefixes: &[],
        bookkeeping_tables: culprit_model::MonitoringProfile::PORTABLE.bookkeeping_tables,
        statement_keywords: &[],
        functions: &[],
    },
};

/// MySQL 9.7 counts the time for these two by itself.
fn session_advice(command: &str) -> Option<String> {
    matches!(command, "prepare" | "deallocate").then(|| culprit_model::t!("core.engines.mysql.session_advice"))
}

// Marker in recorded server versions such as `10.11.6-MariaDB`. Matching is deliberately case-sensitive.
const MARIADB_VERSION_MARKER: &str = "MariaDB";

fn is_mariadb_plan(product: &ProductDescriptor, flavor: Option<&str>, version: Option<&str>) -> bool {
    flavor.is_some_and(|flavor| flavor.eq_ignore_ascii_case(product.id))
        || version.is_some_and(|version| version.contains(MARIADB_VERSION_MARKER))
}

fn plan_work_threshold(input: PlanCostInput<'_>) -> Option<f64> {
    let is_mariadb = is_mariadb_plan(&MARIADB_PRODUCT, input.flavor, input.server_version);
    Some(if is_mariadb && input.has_row_cost_basis {
        10_000.0
    } else if is_mariadb {
        1.0
    } else {
        1_000.0
    })
}

fn plan_coverage_note(input: CoverageInput<'_>) -> Option<culprit_model::i18n::CatalogKey<'static>> {
    let mariadb = is_mariadb_plan(&MARIADB_PRODUCT, input.flavor, input.version);
    Some(match (mariadb, input.observed_actuals) {
        (true, false) => catalog_key!("insight.note.mariadb_estimated"),
        (true, true) => catalog_key!("insight.note.mariadb_actual"),
        // EXPLAIN ANALYZE arrived in 8.0.18. An unparseable version does not establish that it is older.
        (false, false)
            if input.version.is_some_and(|version| !culprit_model::version_at_least(version, [8, 0, 18])) =>
        {
            catalog_key!("insight.note.mysql_cannot_analyze")
        }
        (false, false) => catalog_key!("insight.note.mysql_estimated"),
        (false, true) => catalog_key!("insight.note.mysql_actual"),
    })
}

fn mysql_product(product: &'static ProductDescriptor) -> &'static ProductDescriptor {
    if PRODUCTS.iter().any(|row| row.id == product.id) { product } else { &PRODUCTS[0] }
}

fn index_visibility(server: ServerPolicyInput<'_>) -> IndexVisibility {
    mysql_product(server.product).index_visibility.unwrap_or(IndexVisibility::Invisible)
}

fn supports_index_hiding(visibility: IndexVisibility, version: (u32, u32)) -> bool {
    match visibility {
        IndexVisibility::Ignored => version >= (10, 6),
        IndexVisibility::Invisible => version >= (8, 0),
    }
}

fn version_pair(server: ServerPolicyInput<'_>) -> Option<(u32, u32)> {
    let version = crate::version::release(server.product, server.version);
    let mut parts = version.split(['.', '-']);
    Some((parts.next()?.parse().ok()?, parts.next()?.parse().ok()?))
}

fn inactive_index_state(server: ServerPolicyInput<'_>) -> IndexState {
    match index_visibility(server) {
        IndexVisibility::Ignored => IndexState::Ignored,
        IndexVisibility::Invisible => IndexState::Invisible,
    }
}

fn unused_index_advice(server: ServerPolicyInput<'_>, _: Option<&str>) -> String {
    let Some(version) = version_pair(server) else {
        return t!("core.engines.mysql.unused_index.unknown_version");
    };
    let visibility = index_visibility(server);
    match (visibility, supports_index_hiding(visibility, version)) {
        (IndexVisibility::Ignored, true) => t!("core.engines.mysql.unused_index.ignored"),
        (IndexVisibility::Ignored, false) => t!("core.engines.mysql.unused_index.mariadb_cant_hide"),
        (IndexVisibility::Invisible, false) => t!("core.engines.mysql.unused_index.mysql_cant_hide"),
        (IndexVisibility::Invisible, true) => t!("core.engines.mysql.unused_index.invisible"),
    }
}

fn hide_index(
    server: ServerPolicyInput<'_>,
    schema: &str,
    table: &str,
    index: &str,
) -> Option<culprit_model::AdviceSql> {
    let version = version_pair(server)?;
    let visibility = index_visibility(server);
    if !supports_index_hiding(visibility, version) {
        return None;
    }
    use crate::advice_fragments as frag;
    use culprit_model::AdviceIdentifierQuote::Engine;
    let mut statement = culprit_model::AdviceSql::builder();
    statement
        .fragment(frag::ALTER_TABLE)
        .qualified_object(&[schema, table], &frag::ADVICE_SYNTAX, Engine)
        .fragment(frag::RESTORE_INDEX)
        .identifier(index, Engine)
        .fragment(match visibility {
            IndexVisibility::Ignored => frag::INDEX_IGNORED,
            IndexVisibility::Invisible => frag::INDEX_INVISIBLE,
        });
    Some(statement.build())
}

fn change_setting(server: ServerPolicyInput<'_>, name: &str, value: &culprit_model::SettingValue<'_>) -> SettingChange {
    use crate::advice_fragments as frag;

    let (prefix, how) = if mysql_product(server.product).allows_set_persist
        && culprit_model::version_at_least(server.version, [8, 0, 0])
    {
        (
            frag::SET_PERSIST,
            t!("core.engines.mysql.change_setting.persist", setting = name, value = value.display_text()),
        )
    } else {
        (frag::SET_GLOBAL, t!("core.engines.mysql.change_setting.global", setting = name, value = value.display_text()))
    };
    let mut sql = culprit_model::AdviceSql::builder();
    sql.fragment(prefix)
        .identifier(name, culprit_model::AdviceIdentifierQuote::Regular)
        .fragment(frag::SETTING_EQUALS)
        .setting_value_literal(value, &frag::ADVICE_SYNTAX)
        .fragment(frag::SEMICOLON);
    SettingChange { how, sql: Some(sql.build()) }
}

fn no_database_setting(
    _: ServerPolicyInput<'_>,
    _: &str,
    _: &culprit_model::SettingValue<'_>,
) -> Option<SettingChange> {
    None
}

fn no_online_rebuild(_: ServerPolicyInput<'_>) -> bool {
    false
}

fn refresh_statistics(dialect: &dyn Dialect, target: culprit_model::AdviceRelation<'_>) -> Fix {
    Fix {
        summary: t!("core.engines.mysql.refresh_statistics"),
        sql: dialect.refresh_statistics_advice(target).map(Into::into),
        cost: None,
    }
}

fn index_advice_sources(server: ServerPolicyInput<'_>, _: bool) -> Option<String> {
    Some(if server.has(Capability::PerformanceSchema) {
        t!("core.engines.mysql.index_advice_sources.performance_schema", server = server.name())
    } else {
        t!("core.engines.mysql.index_advice_sources.logged", server = server.name())
    })
}

/// A build that fails or is stopped leaves nothing behind, and an operation can't be paused. A hidden index is up to
/// date, so nobody builds it again.
fn before_an_index_change(server: ServerPolicyInput<'_>, step: IndexStep<'_>) -> Option<Message> {
    matches!(step, IndexStep::Create)
        .then(|| message!("core.engines.mysql.look_before_a_create", server = server.name()))
}

fn no_metadata_only_type_widening(_: &str, _: TypeParameters, _: &str, _: TypeParameters) -> bool {
    false
}

fn no_force_plan_sql(_: &str, _: &str) -> Option<culprit_model::AdviceSql> {
    None
}

fn no_large_value_column_type(_: &str) -> bool {
    false
}

#[cfg(feature = "native-profile")]
fn generated_column_clauses(nullable: bool, _: Option<&str>) -> Option<culprit_model::AdviceSql> {
    use crate::advice_fragments as frag;
    let nullability = if nullable { frag::NULL_KW } else { frag::NOT_NULL };
    let mut b = culprit_model::AdviceSql::builder();
    b.fragment(frag::AUTO_INCREMENT).fragment(nullability);
    Some(b.build())
}

fn no_fk_type_affinity(_: &str) -> Option<&'static str> {
    None
}

fn lock_history(_: ServerPolicyInput<'_>) -> LockHistory {
    LockHistory { capture: LockCapture::SlowQueryLog, label: key!("support.lock_holder.log.mysql") }
}

fn signal_scope(_: ServerPolicyInput<'_>, key: &str) -> MeasurementScope {
    if key == "oldest-transaction" { MeasurementScope::Database } else { MeasurementScope::Server }
}

#[cfg(feature = "native-profile")]
fn scoped_signal_label(key: &str, scope: SignalScope) -> Option<culprit_model::i18n::Message> {
    Some(match key {
        "history-length" => culprit_model::message!("provider.mysql.signal.history_length"),
        "row-lock-time" => culprit_model::message!("provider.mysql.signal.row_lock_time"),
        "row-lock-waits" if scope == SignalScope::Sampled => {
            culprit_model::message!("provider.mysql.signal.row_lock_waits_sampled")
        }
        _ => return None,
    })
}

fn wait_not_per_statement(server: ServerPolicyInput<'_>, category: &str) -> String {
    match culprit_model::WaitClass::from_label(category) {
        Some(culprit_model::WaitClass::Lock | culprit_model::WaitClass::Cpu) => {
            t!("core.engines.mysql.wait_not_per_statement.unrecorded")
        }
        _ => t!("core.engines.mysql.wait_not_per_statement.server_wide", server = server.name()),
    }
}

#[cfg(feature = "native-profile")]
fn missing_storage_latency_reason(_: bool, has_performance_schema: bool, family: &str) -> String {
    if !has_performance_schema {
        t!("view.dashboard.storage.no_performance_schema", family = family)
    } else {
        t!("view.dashboard.storage.none")
    }
}

#[cfg(feature = "native-profile")]
fn wait_report_scope_and_source(period: WaitPolicyPeriod<'_>, _: bool) -> (WaitScope, String) {
    if !period.server.has(Capability::PerformanceSchema) {
        return (
            WaitScope::Statements,
            t!(
                "view.waits.source.slow_log_last",
                window = culprit_model::last_span(period.workload_hours.unwrap_or_default())
            ),
        );
    }
    let name = period.server.name();
    (
        WaitScope::SinceStartup,
        match period.hours_up {
            Some(hours) => {
                let keys = [
                    catalog_key!("view.waits.source.performance_schema_days_ago"),
                    catalog_key!("view.waits.source.performance_schema_hours_ago"),
                    catalog_key!("view.waits.source.performance_schema_minutes_ago"),
                ];
                wait_per_unit(hours, keys, &[("server", culprit_model::i18n::Arg::from(name))])
            }
            None => t!("view.waits.source.performance_schema", server = name),
        },
    )
}

fn counter_start_override(server: ServerPolicyInput<'_>) -> Option<culprit_model::CounterStartOverride> {
    (server.product.has_userstat_index_counters
        && !server.has(Capability::PerformanceSchema)
        && server.has(Capability::IndexUsage))
    .then_some(culprit_model::CounterStartOverride::ObservedOnly(catalog_key!("support.since.userstat")))
}

fn many_keys_phrase(verb: &str) -> String {
    t!("queries.many_keys.mysql", verb = culprit_model::format::name(verb))
}

fn sequence_allocation_advice(server: ServerPolicyInput<'_>) -> SequenceAllocationAdvice {
    let advice = mysql_product(server.product).sequence_advice.expect("MySQL-family products declare sequence advice");
    SequenceAllocationAdvice::CounterSequence(advice.render())
}

fn mutating_function(_: &str) -> bool {
    false
}

fn classify_mysql_session(state: &str, has_transaction_ms: bool) -> culprit_model::profile::SessionActivity {
    use culprit_model::profile::SessionActivity;
    let lower = state.to_ascii_lowercase();
    if lower.contains("idle in transaction") || (matches!(lower.as_str(), "idle" | "sleep") && has_transaction_ms) {
        SessionActivity::IdleInTransaction
    } else if matches!(lower.as_str(), "idle" | "sleep") {
        SessionActivity::Idle
    } else {
        SessionActivity::Running
    }
}

/// How a person calls the locks that aren't on a table, a schema or a routine. MariaDB has one for all of a backup.
fn server_wide_lock(resource: &str) -> Option<&'static str> {
    match resource {
        "GLOBAL" => Some("global read lock"),
        "COMMIT" => Some("commit lock"),
        "BACKUP" | "BACKUP LOCK" => Some("backup lock"),
        "USER LEVEL LOCK" => Some("user-level lock"),
        "TABLE FLUSH" => Some("table flush"),
        _ => None,
    }
}

/// The locks of GET_LOCK, FLUSH TABLES WITH READ LOCK and LOCK INSTANCE FOR BACKUP stay when a transaction ends. It isn't a
/// transaction either that keeps a table open.
fn is_kept_by_the_session(wait_type: Option<&str>, resource: Option<&str>) -> bool {
    const STATES: [&str; 5] = [
        "User lock",
        "Waiting for backup lock",
        "Waiting for commit lock",
        "Waiting for global read lock",
        "Waiting for table flush",
    ];
    wait_type.is_some_and(|state| STATES.contains(&state)) || resource.and_then(server_wide_lock).is_some()
}

fn classify_mysql_lock(
    _wait_type: Option<&str>,
    mode: Option<&str>,
    resource: Option<&str>,
) -> Option<ClassifiedLockKind> {
    if let Some(name) = resource.and_then(server_wide_lock) {
        return Some(ClassifiedLockKind::Named(name.into()));
    }
    let mode = mode?;
    let parts: Vec<&str> = mode.split(',').map(str::trim).collect();
    let base = parts.first().copied().unwrap_or("");
    let has = |p: &str| parts.iter().any(|x| x.eq_ignore_ascii_case(p));
    let scope = if has("INSERT_INTENTION") {
        LockScope::InsertIntention
    } else if has("GAP") {
        LockScope::Gap
    } else if has("REC_NOT_GAP") {
        LockScope::Row
    } else if resource.is_some_and(|r| r.eq_ignore_ascii_case("TABLE")) {
        LockScope::Table
    } else {
        LockScope::None
    };
    Some(match base {
        "X" => ClassifiedLockKind::Exclusive(scope),
        "S" => ClassifiedLockKind::Shared(scope),
        "IX" => ClassifiedLockKind::IntentExclusive(scope),
        "IS" => ClassifiedLockKind::IntentShared(scope),
        "U" => ClassifiedLockKind::Update(scope),
        _ => ClassifiedLockKind::NamedMode(mode.to_string()),
    })
}

pub(crate) static GRAMMAR: GrammarProfile = GrammarProfile {
    editor_batch_word: None,
    editor_configuration_section: Some("[mysqld]"),
    strict_identifier_quote: IdentifierQuote::BacktickDoubling,
    modes: &[
        SqlMode { backslash: Escapes, double_quote: StringQuote },
        SqlMode { backslash: Literal, double_quote: StringQuote },
        SqlMode { backslash: Escapes, double_quote: Identifier },
        SqlMode { backslash: Literal, double_quote: Identifier },
    ],
    default_double_quote: StringQuote,
    default_string_backslash_escapes: true,
    ansi_quotes_sql_mode: true,
    accept_bracket_identifiers: false,
    accept_backtick_identifiers: true,
    unambiguous_double_quoted_identifiers: false,
    backtick_identifier_backslash_escapes: false,
    double_quoted_identifier_backslash_escapes: false,
    reject_identifier_backslashes_for_catalog_lookup: false,
    lowercase_bare_catalog_identifiers: false,
    catalog_identifier_case_may_be_ambiguous: true,
    statement_word_extra_continue: b"@",
    predicate_case: PredicateCase::FoldOnlyUnqualified,
    bare_predicate_keywords: &[],
    reserved_identifiers: &[],
    // MySQL unquoted identifiers may start with a digit (an all-digits name still reads as a number) and admit `$`.
    regular_identifier: culprit_model::dialect::RegularIdentifier {
        start: culprit_model::dialect::IdentifierChars { letters: true, digits: true, extra: b"_" },
        rest: culprit_model::dialect::IdentifierChars { letters: true, digits: true, extra: b"_$" },
    },
    dollar_quote: culprit_model::dialect::DollarQuote::Disabled,
    as_dollar_routine_bodies: true,
    unicode_quotes: None,
    parenthesized_parameter_prefixes: b"",
    e_prefixed_string_escapes: false,
    escape_string_continuation_space: b"",
    hash_line_comment: culprit_model::dialect::HashLineComment::Always,
    slash_line_comments: false,
    line_comment_end: culprit_model::dialect::LineCommentEnd::Lf,
    read_dash_comment: DashCommentRule::AsciiSpaceOrControlOrEof,
    span_dash_comment: DashCommentRule::UnicodeWhitespaceOrEof,
    nested_block_comments: false,
    executable_comments: true,
    unclosed_quote_after_separator_is_error: true,
    fingerprint_named_parameters: b"",
    fingerprint_dollar_number_parameters: false,
    fingerprint_fold_unary_sign: false,
    fingerprint_interval_unit_prefix: Some("sql_tsi_"),
    insert_format_has_raw_payload: false,
    setting_text_literal: SettingTextLiteral::HexOnUnsafeBytes,
    preview_limit: PreviewLimit::TrailingLimit,
    limit_offset_comma: true,
    counter_return: Some(culprit_model::dialect::CounterReturn::Function("LAST_INSERT_ID")),
    implicit_statement_boundary: None,
    #[cfg(feature = "native-profile")]
    maintenance: Some(&MaintenanceGrammar {
        classify_non_create,
        create_index: Some(CreateIndexGrammar {
            modifiers: &["UNIQUE", "SPATIAL", "FULLTEXT"],
            or_replace: true,
            concurrently: false,
            if_not_exists: true,
            omitted_name: false,
            using_before_on: true,
            only_after_on: false,
        }),
    }),
    #[cfg(not(feature = "native-profile"))]
    maintenance: None,
    redact_template_leads: &["SELECT", "WITH", "INSERT", "UPDATE", "DELETE", "REPLACE", "VALUES", "TABLE", "CALL"],
    redact_ddl_modifiers: &[
        "OR REPLACE",
        "TEMPORARY",
        "UNIQUE",
        "FULLTEXT",
        "SPATIAL",
        "ALGORITHM =",
        "DEFINER =",
        "SQL SECURITY DEFINER",
        "SQL SECURITY INVOKER",
    ],
    redact_definition_kinds: &[
        "PROCEDURE",
        "FUNCTION",
        "TRIGGER",
        "DATABASE",
        "SCHEMA",
        "USER",
        "ROLE",
        "EVENT",
        "SERVER",
        "TABLESPACE",
    ],
    own_syntax: None,
    redact_explain_forms: &[
        &["FORMAT", "=", "JSON"],
        &["FORMAT", "=", "TREE"],
        &["FORMAT", "=", "TRADITIONAL"],
        &["ANALYZE", "FORMAT", "=", "TREE"],
        &["ANALYZE", "FORMAT", "=", "JSON"],
        &["ANALYZE"],
        &["EXTENDED"],
        &["PARTITIONS"],
        &[],
    ],
    redact_explain_paren_options: &[],
    redact_known_non_template_leads: &[
        &["ALTER", "INSTANCE"],
        &["CREATE"],
        &["ALTER"],
        &["DROP"],
        &["EXPLAIN"],
        &["DESCRIBE"],
        &["DESC"],
        &["SET"],
        &["USE"],
        &["SHOW", "ALL", "REPLICAS", "STATUS"],
        &["SHOW", "ALL", "SLAVES", "STATUS"],
        &["SHOW", "REPLICA", "STATUS"],
        &["SHOW", "SLAVE", "STATUS"],
        &["SHOW"],
        &["CALL"],
        &["DO"],
        &["PREPARE"],
        &["EXECUTE"],
        &["DEALLOCATE"],
        &["GRANT"],
        &["REVOKE"],
        &["LOAD"],
        &["HANDLER"],
        &["ANALYZE"],
        &["OPTIMIZE"],
        &["REPAIR"],
        &["CHECK"],
        &["CHECKSUM"],
        &["FLUSH"],
        &["RESET"],
        &["PURGE"],
        &["KILL"],
        &["SHUTDOWN"],
        &["RESTART"],
        &["CHANGE"],
        &["START"],
        &["START", "TRANSACTION"],
        &["START", "TRANSACTION", "READ", "ONLY"],
        &["START", "TRANSACTION", "READ", "WRITE"],
        &["START", "TRANSACTION", "WITH", "CONSISTENT", "SNAPSHOT"],
        &["STOP"],
        &["BEGIN"],
        &["BEGIN", "WORK"],
        &["COMMIT"],
        &["COMMIT", "WORK"],
        &["COMMIT", "AND", "CHAIN"],
        &["ROLLBACK"],
        &["ROLLBACK", "WORK"],
        &["ROLLBACK", "AND", "CHAIN"],
        &["ROLLBACK", "TO"],
        &["ROLLBACK", "TO", "SAVEPOINT"],
        &["SAVEPOINT"],
        &["RELEASE"],
        &["RELEASE", "SAVEPOINT"],
        &["XA", "START"],
        &["XA", "BEGIN"],
        &["XA", "END"],
        &["XA", "PREPARE"],
        &["XA", "COMMIT"],
        &["XA", "ROLLBACK"],
        &["XA", "RECOVER"],
        &["LOCK"],
        &["UNLOCK"],
        &["TRUNCATE"],
        &["RENAME"],
        &["INSTALL"],
        &["UNINSTALL"],
        &["BINLOG"],
        &["CACHE"],
        &["HELP"],
    ],
    redact_batch_terminator: None,
    redact_implicit_boundary_words: &[],
    redact_implicit_boundary_exceptions: &[],
    redact_cut_clauses: &[
        culprit_model::dialect::RedactCutClause::depth_zero(&["DEFINER"]),
        culprit_model::dialect::RedactCutClause::depth_zero(&["INTO", "OUTFILE"]),
        culprit_model::dialect::RedactCutClause::depth_zero(&["INTO", "DUMPFILE"]),
        culprit_model::dialect::RedactCutClause::depth_zero(&["IDENTIFIED"]),
        culprit_model::dialect::RedactCutClause::any_depth(&["PASSWORD"]),
        culprit_model::dialect::RedactCutClause::depth_zero(&["TABLESPACE"]),
        culprit_model::dialect::RedactCutClause::depth_zero(&["ENGINE"]),
        culprit_model::dialect::RedactCutClause::depth_zero(&["SERVER"]),
        culprit_model::dialect::RedactCutClause::depth_zero(&["CONNECTION"]),
        culprit_model::dialect::RedactCutClause::depth_zero(&["DATA", "DIRECTORY"]),
        culprit_model::dialect::RedactCutClause::depth_zero(&["INDEX", "DIRECTORY"]),
        culprit_model::dialect::RedactCutClause::depth_zero(&["ENCRYPTION"]),
    ],
    redact_external_relation_functions: &[],
    redact_parameter_markers: &["?", "@name"],
    redact_pattern_operators: &["LIKE"],
    compilation_recheck_directive: None,
};

static READ_SAFETY: ReadSafetyProfile = ReadSafetyProfile {
    mutating_function,
    read_starts: &["SELECT", "WITH", "TABLE", "VALUES", "SHOW", "EXPLAIN", "DESCRIBE", "DESC"],
    side_effect_functions: &[
        "get_lock",
        "release_lock",
        "release_all_locks",
        "load_file",
        "master_pos_wait",
        "source_pos_wait",
    ],
    side_effect_family: mysql_side_effect_family,
    deny_advisory_function_names: false,
    deny_explain_pragma: false,
    deny_next_value_for: true,
};

fn mysql_side_effect_family(n: &str) -> bool {
    matches!(n, "setval" | "nextval" | "lastval" | "sleep" | "benchmark")
        || n.ends_with("_lock")
        || n.starts_with("release_")
}

#[cfg(feature = "native-profile")]
fn classify_non_create(tokens: &[Token<'_>]) -> Result<Option<MaintenanceKind>> {
    if word(tokens, 0, "ALTER") && word(tokens, 1, "TABLE") {
        return added_index(tokens);
    }
    let kind = if word(tokens, 0, "OPTIMIZE") {
        MaintenanceKind::TableOptimize
    } else if word(tokens, 0, "REPAIR") {
        MaintenanceKind::TableRepair
    } else if word(tokens, 0, "ANALYZE") {
        MaintenanceKind::Statistics
    } else if word(tokens, 0, "CHECK") && word(tokens, 1, "TABLE") {
        MaintenanceKind::IntegrityCheck
    } else {
        return Ok(None);
    };
    let at = 1 + usize::from(word(tokens, 1, "NO_WRITE_TO_BINLOG") || word(tokens, 1, "LOCAL"));
    if !word(tokens, at, "TABLE") {
        return Err(invalid());
    }
    name_end(tokens, at + 1).ok_or_else(invalid)?;
    Ok(Some(kind))
}

#[cfg(feature = "native-profile")]
fn added_index(tokens: &[Token<'_>]) -> Result<Option<MaintenanceKind>> {
    let at = name_end(tokens, 2).ok_or_else(invalid)?;
    if !word(tokens, at, "ADD") {
        return Ok(None);
    }
    let at = at + 1;
    let at = at + usize::from(["UNIQUE", "FULLTEXT", "SPATIAL"].iter().any(|modifier| word(tokens, at, modifier)));
    if !word(tokens, at, "INDEX") && !word(tokens, at, "KEY") {
        return Ok(None);
    }
    let mut at = at + 1;
    if word(tokens, at, "IF") && word(tokens, at + 1, "NOT") && word(tokens, at + 2, "EXISTS") {
        at += 3;
    }
    if tokens.get(at) != Some(&Token::Punct('(')) {
        at = name_end(tokens, at).ok_or_else(invalid)?;
    }
    if word(tokens, at, "USING") {
        at = name_end(tokens, at + 1).ok_or_else(invalid)?;
    }
    group_end(tokens, at).ok_or_else(invalid)?;
    Ok(Some(MaintenanceKind::IndexCreate))
}

fn non_sargable_advice(input: culprit_model::NonSargableAdviceInput<'_>) -> Message {
    if is_mariadb_plan(&MARIADB_PRODUCT, input.flavor, input.server_version) {
        message!("insight.non_sargable.fix.mariadb", column = input.column, function = input.function)
    } else {
        message!(
            "insight.non_sargable.fix.mysql",
            column = input.column,
            table = input.table,
            function = input.lowercase_function
        )
    }
}

fn leading_wildcard_wording(_: bool, _: &str) -> Message {
    message!("insight.leading_wildcard.fix.mysql")
}

static QUERY_WORK: culprit_model::PlanQueryWork = culprit_model::PlanQueryWork {
    locking_read_clauses: &[&["FOR", "UPDATE"], &["FOR", "SHARE"], &["LOCK", "IN", "SHARE", "MODE"]],
    locking_table_hint: None,
    reports_row_locks: false,
    inspect_hints: None,
    not_in: Some(culprit_model::PlanNotInWork {
        kind: culprit_model::NotInWorkKind::DependentPredicate,
        repeated_nodes: not_in_subquery,
        title: || culprit_model::message!("insight.not_in.title.mysql"),
        detail: |_| culprit_model::message!("insight.not_in.detail.mysql"),
    }),
    correlated_subquery: Some(culprit_model::PlanCorrelatedSubquery {
        cost_per_use: true,
        detail: |table| match table {
            Some(table) => culprit_model::message!("insight.correlated_subquery.detail.mysql_reading", table = table),
            None => culprit_model::message!("insight.correlated_subquery.detail.mysql"),
        },
    }),
    buffered_loop: Some(culprit_model::PlanBufferedLoop {
        misjudged_detail: || culprit_model::message!("insight.nested_loops.detail.misjudged_mysql"),
        estimate_fix: |outer| culprit_model::message!("insight.nested_loops.fix.estimate_mysql", outer = outer),
        verify: |inner| culprit_model::message!("insight.nested_loops.verify.mysql", inner = inner),
    }),
    judges_loop: Some(|join| {
        join.children.last().is_some_and(|inner| {
            inner.any(&|node| node.facts().join_buffer.is_some() || node.facts().join_buffer_join_type.is_some())
        })
    }),
};

fn not_in_subquery(node: &culprit_model::plan::PlanNode) -> Option<Vec<&culprit_model::plan::PlanNode>> {
    let condition = node.predicate.as_deref()?.to_ascii_lowercase();
    let negated = condition.contains("<not>(<in_optimizer>") || condition.contains("not(<in_optimizer>");
    // A materialized subquery builds once and is probed for every row.
    let per_row = negated && condition.contains("<exists>") && !condition.contains("<materialize>");
    (per_row && node.facts().anti_join != Some(true)).then(|| node.children.iter().collect())
}

fn statistics_advice(input: culprit_model::StatisticsAdviceInput<'_>) -> (Message, Option<culprit_model::AdviceSql>) {
    let table = input.table_label();
    let mariadb = is_mariadb_plan(&MARIADB_PRODUCT, input.flavor, input.server_version);
    let histograms = input.server_version.is_none_or(|version| culprit_model::version_at_least(version, [8, 0, 0]));
    if input.columns.is_empty() || (!mariadb && !histograms) {
        return (message!("insight.misestimate.fix.refresh", table = &table), input.refresh());
    }
    let columns = MessageValue::list(&input.column_labels());
    let fix = if mariadb {
        message!("insight.misestimate.fix.mariadb_columns", table = &table, columns = columns)
    } else {
        message!("insight.misestimate.fix.mysql_columns", table = &table, columns = columns)
    };
    let sql = input.target.map(|target| {
        use crate::advice_fragments as sql;
        use culprit_model::AdviceIdentifierQuote::Engine;
        let mut b = culprit_model::AdviceSql::builder();
        let syntax = &sql::ADVICE_SYNTAX;
        b.fragment(sql::ANALYZE_TABLE).relation(target, syntax, Engine).fragment(if mariadb {
            sql::PERSISTENT_COLUMNS
        } else {
            sql::UPDATE_HISTOGRAM
        });
        input.write_columns(&mut b, syntax);
        b.fragment(if mariadb { sql::PERSISTENT_INDEXES } else { syntax.semicolon });
        b.build()
    });
    (fix, sql)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_driver_that_prepares_a_statement_again_and_again_is_told_to_keep_it() {
        for command in ["prepare", "deallocate"] {
            assert!(PROFILE.session_advice(command).is_some_and(|said| said.contains("keep its prepared statements")));
        }
        assert_eq!(PROFILE.session_advice("set"), None);
    }

    /// It lists an index when its build ends, and a login without `PROCESS` can't see who builds one.
    #[test]
    fn whoever_creates_an_index_can_look_for_a_build_that_isnt_listed() {
        let said = |product: &'static ProductDescriptor, step| {
            let (version, database) = ("8.4.6", "app");
            let server =
                ServerPolicyInput { product, version, edition: None, platform: None, database, capabilities: &[] };
            before_an_index_change(server, step).map(|said| said.render())
        };
        for product in [&PRIMARY_PRODUCT, &MARIADB_PRODUCT] {
            let look = said(product, IndexStep::Create).unwrap();
            for part in [product.label, "SHOW FULL PROCESSLIST", "PROCESS privilege"] {
                assert!(look.contains(part), "{part} is missing in {look}");
            }
        }
        assert_eq!(said(&PRIMARY_PRODUCT, IndexStep::Rebuild), None, "a hidden index is up to date");
    }

    #[cfg(feature = "native-profile")]
    #[test]
    fn a_check_is_named_by_both_of_its_words() {
        for (sql, kind) in
            [("CHECK TABLE orders EXTENDED", Some(MaintenanceKind::IntegrityCheck)), ("DROP TABLE orders", None)]
        {
            let named = culprit_model::sql::maintenance_statement_for_grammar(sql, &GRAMMAR).unwrap();
            assert_eq!(named, kind, "{sql}");
        }
    }

    #[test]
    fn a_statement_about_a_transaction_keeps_its_keywords_and_hides_every_value() {
        for (sql, shown) in [
            ("COMMIT", "COMMIT"),
            ("commit work;", "COMMIT WORK;"),
            ("START TRANSACTION", "START TRANSACTION"),
            ("START TRANSACTION WITH CONSISTENT SNAPSHOT", "START TRANSACTION WITH CONSISTENT SNAPSHOT"),
            ("START REPLICA USER = 'secret'", "START …"),
            ("XA START 'order-4711', 'b', 1", "XA START …"),
            ("XA END 'order-4711'", "XA END …"),
            ("XA PREPARE X'4711'", "XA PREPARE …"),
            ("XA COMMIT 'order-4711' ONE PHASE", "XA COMMIT …"),
            ("XA ROLLBACK 'order-4711'", "XA ROLLBACK …"),
            ("XA RECOVER", "XA RECOVER"),
            ("SAVEPOINT order_4711", "SAVEPOINT …"),
            ("ROLLBACK TO SAVEPOINT order_4711", "ROLLBACK TO SAVEPOINT …"),
            ("COMMIT /* secret */ WORK", "COMMIT WORK …"),
            (
                "BEGIN; SET @tenant = 'secret'; UPDATE t SET n = 4711; COMMIT",
                "BEGIN; SET …; UPDATE t SET n = ?; COMMIT",
            ),
        ] {
            let redacted = culprit_model::sql::redact_sql_for_grammar(sql, &GRAMMAR);
            assert_eq!(redacted, shown);
            assert_eq!(culprit_model::sql::redact_sql_for_grammar(&redacted, &GRAMMAR), shown);
        }
    }

    #[test]
    fn a_lock_of_the_application_or_of_a_backup_can_belong_to_the_session() {
        let can = |state| PROFILE.lock_can_belong_to_session(state, None);
        for state in LOCK_WAIT_STATES.iter().chain(&["User lock"]) {
            let kept = ["User lock", "backup lock", "commit lock", "global read lock", "table flush"];
            assert_eq!(can(Some(state)), kept.iter().any(|kind| state.ends_with(kind)), "{state}");
        }
        assert!(!can(None));
        for (resource, name) in [
            ("GLOBAL", Some("global read lock")),
            ("COMMIT", Some("commit lock")),
            ("BACKUP LOCK", Some("backup lock")),
            ("BACKUP", Some("backup lock")),
            ("USER LEVEL LOCK", Some("user-level lock")),
            ("TABLE FLUSH", Some("table flush")),
            ("METADATA", None),
            ("SCHEMA", None),
        ] {
            assert_eq!(PROFILE.lock_can_belong_to_session(None, Some(resource)), name.is_some(), "{resource}");
            let mode = "INTENTION_EXCLUSIVE";
            let kind =
                name.map_or(ClassifiedLockKind::NamedMode(mode.into()), |name| ClassifiedLockKind::Named(name.into()));
            assert_eq!(classify_mysql_lock(None, Some(mode), Some(resource)), Some(kind), "{resource}");
        }
    }

    #[test]
    fn saved_mariadb_version_recognition_is_independent_of_display_label() {
        let mut product = MARIADB_PRODUCT;
        product.label = "Alternate display label";
        assert!(is_mariadb_plan(&product, Some("mysql"), Some("10.11.6-MariaDB")));
    }

    #[test]
    fn mariadb_compatibility_prefix_preserves_the_native_index_hiding_decision() {
        let input = |product, version| ServerPolicyInput {
            product,
            version,
            edition: None,
            platform: None,
            database: "shop",
            capabilities: &[],
        };
        let hide = |server| PROFILE.hide_index(server, "shop", "orders", "ix");
        let current = input(&MARIADB_PRODUCT, "11.8.3-MariaDB");
        let prefixed = input(&MARIADB_PRODUCT, "5.5.5-11.8.3-MariaDB");
        assert!(hide(current).is_some());
        assert_eq!(hide(current), hide(prefixed));
        assert_eq!(PROFILE.unused_index_advice(current, None), PROFILE.unused_index_advice(prefixed, None));

        for version in ["", "unknown", "5.5.5-10.5.29-MariaDB", "5.5.5-11.8.3", "5.5.5-11.8.x-MariaDB"] {
            assert!(hide(input(&MARIADB_PRODUCT, version)).is_none(), "{version}");
        }
        assert!(hide(input(&PRIMARY_PRODUCT, "5.5.5-11.8.3-MariaDB")).is_none());
        assert!(hide(input(&PRIMARY_PRODUCT, "8.0.36-commercial")).is_some());
    }

    #[test]
    fn foreign_product_uses_mysql_primary_policy() {
        let input = |product| ServerPolicyInput {
            product,
            version: "8.0",
            edition: None,
            platform: None,
            database: "shop",
            capabilities: &[],
        };
        let primary = input(PROFILE.product("").unwrap());
        static FOREIGN_PRODUCT: ProductDescriptor =
            ProductDescriptor { id: "other", index_visibility: Some(IndexVisibility::Ignored), ..PRIMARY_PRODUCT };
        let foreign = input(&FOREIGN_PRODUCT);
        assert_eq!(PROFILE.inactive_index_state(foreign), PROFILE.inactive_index_state(primary));
        assert_eq!(
            PROFILE.hide_index(foreign, "shop", "orders", "ix"),
            PROFILE.hide_index(primary, "shop", "orders", "ix")
        );
        assert_eq!(PROFILE.unused_index_advice(foreign, None), PROFILE.unused_index_advice(primary, None));
        assert_eq!(
            PROFILE.change_setting(foreign, "max_connections", "150"),
            PROFILE.change_setting(primary, "max_connections", "150")
        );
        assert_eq!(PROFILE.sequence_allocation_advice(foreign), PROFILE.sequence_allocation_advice(primary));
    }

    #[test]
    fn mariadb_resolution_and_plan_wording_follow_the_recorded_product() {
        assert_eq!(PROFILE.product("MariaDB 11.4").unwrap().id, MARIADB_PRODUCT.id);
        assert_eq!(PLAN_POLICY.label_for_saved_flavor(Some("MARIADB")), MARIADB_PRODUCT.label);
        assert_eq!(PLAN_POLICY.label_for_saved_flavor(Some("unlisted")), PRIMARY_PRODUCT.label);
        let saved = CoverageInput { observed_actuals: true, flavor: Some("mysql"), version: Some("11.4-MariaDB") };
        assert_eq!(
            PLAN_POLICY.coverage_wording().regular_note(saved),
            Some(catalog_key!("insight.note.mariadb_actual")),
        );
    }

    #[test]
    fn tls_keeps_route_defaults_and_distinguishes_raw_from_import_modes() {
        let tls = PROFILE.connection_security().unwrap();
        assert_eq!(tls.default_mode, "VERIFY_IDENTITY");
        assert_eq!(tls.local_default_mode, "PREFERRED");
        assert_eq!(tls.ca_option, "ssl-ca");
        assert_eq!(tls.raw_mode(" on ").unwrap().value, "REQUIRED");
        assert!(tls.import_mode("on").is_none());
        let ca_modes: Vec<_> = tls.modes.iter().filter(|mode| mode.uses_ca).map(|mode| mode.value.as_str()).collect();
        assert_eq!(ca_modes, ["VERIFY_CA", "VERIFY_IDENTITY"]);
        assert!(tls.mode(&tls.default_mode).unwrap().verifies_identity);
    }

    #[test]
    fn a_call_shows_its_procedure_and_hides_the_values_in_its_brackets() {
        for (sql, shown) in [
            ("CALL close_day", "CALL close_day"),
            ("CALL close_day(day.id, /* Ada */ 'Ada')", "CALL close_day(day.id, /* … */ '?')"),
            ("CALL /* Ada */ close_day(5, 'Ad", "CALL /* … */ close_day(?, …"),
            ("CALL shop.close_day(@day, 5, 'Ada', NULL)", "CALL shop.close_day(@day, ?, '?', ?)"),
            (r#"CALL `shop`.`Close Day`("Ada", ?); CALL b(-1)"#, r#"CALL `shop`.`Close Day`("?", ?); CALL b(-?)"#),
        ] {
            assert_eq!(culprit_model::sql::redact_sql_with_grammar(sql, &GRAMMAR), shown);
        }
    }

    #[test]
    fn a_definition_shows_its_name_and_hides_its_account_and_its_body() {
        for (sql, shown) in [
            ("CREATE PROCEDURE shop.close_day(IN p_day date) SELECT 'secret', 7", "CREATE PROCEDURE shop.close_day …"),
            (
                "CREATE DEFINER=`ada`@`%` PROCEDURE `shop`.`Close Day`() SELECT 'secret'",
                "CREATE DEFINER=… PROCEDURE `shop`.`Close Day` …",
            ),
            (
                "CREATE OR REPLACE DEFINER = 'ada'@'prod-host' FUNCTION total() RETURNS int RETURN 7",
                "CREATE OR REPLACE DEFINER = … FUNCTION total …",
            ),
            (
                "CREATE TRIGGER audit BEFORE UPDATE ON shop.orders FOR EACH ROW SET NEW.note = 'secret'",
                "CREATE TRIGGER audit BEFORE UPDATE ON shop.orders …",
            ),
            (
                "CREATE ALGORITHM=UNDEFINED DEFINER=ada@localhost SQL SECURITY DEFINER VIEW open_orders AS SELECT 7",
                "CREATE ALGORITHM=… DEFINER=… SQL SECURITY DEFINER VIEW open_orders AS SELECT ?",
            ),
            (
                "CREATE DEFINER=ada@localhost EVENT shop.nightly ON SCHEDULE EVERY 1 DAY DO TRUNCATE TABLE shop.logs",
                "CREATE DEFINER=… EVENT shop.nightly …",
            ),
            ("CREATE PROCEDURE shop.close_day /* secret */ () SELECT 'secr", "CREATE PROCEDURE shop.close_day …"),
            ("ALTER PROCEDURE close_day COMMENT 'secret'", "ALTER PROCEDURE close_day …"),
            ("DROP PROCEDURE IF EXISTS shop.close_day", "DROP PROCEDURE IF EXISTS shop.close_day"),
            ("CREATE DATABASE shop", "CREATE DATABASE shop"),
            ("CREATE SCHEMA IF NOT EXISTS `Shop` COMMENT 'secret'", "CREATE SCHEMA IF NOT EXISTS `Shop` …"),
            ("CREATE USER ada IDENTIFIED BY 'secret'", "CREATE USER ada …"),
            ("CREATE USER 'ada'@'%' IDENTIFIED BY 'secret'", "CREATE USER …"),
            ("CREATE ROLE reader", "CREATE ROLE reader"),
            ("ALTER SERVER s OPTIONS (USER 'ada', PASSWORD 'secret')", "ALTER SERVER s …"),
            ("ALTER TABLESPACE ts ENCRYPTION = 'Y'", "ALTER TABLESPACE ts …"),
            ("ALTER INSTANCE ROTATE INNODB MASTER KEY", "ALTER INSTANCE …"),
            ("DROP DATABASE shop", "DROP DATABASE shop"),
        ] {
            let redacted = culprit_model::sql::redact_sql_with_grammar(sql, &GRAMMAR);
            assert_eq!(redacted, shown);
            assert_eq!(culprit_model::sql::redact_sql_with_grammar(&redacted, &GRAMMAR), shown);
        }
    }

    #[test]
    fn a_show_status_of_replication_stays_whole_and_loses_only_its_channel() {
        for command in
            ["SHOW REPLICA STATUS", "SHOW SLAVE STATUS", "SHOW ALL REPLICAS STATUS", "SHOW ALL SLAVES STATUS"]
        {
            let redacted = culprit_model::sql::redact_sql_with_grammar(command, &GRAMMAR);
            assert_eq!(redacted, command);
        }
        assert_eq!(
            culprit_model::sql::redact_sql_with_grammar("SHOW REPLICA STATUS FOR CHANNEL 'secret'", &GRAMMAR),
            "SHOW REPLICA STATUS …"
        );
        assert_eq!(culprit_model::sql::redact_sql_with_grammar("SHOW TABLES LIKE 'secret'", &GRAMMAR), "SHOW …");
    }
}

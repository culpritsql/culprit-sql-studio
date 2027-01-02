//! ClickHouse portable policy and grammar.

#[cfg(feature = "native-profile")]
use culprit_model::dialect::maintenance::word;
use culprit_model::dialect::{
    Backslash, DashCommentRule, Dialect, DoubleQuote, GrammarProfile, IdentifierQuote, PredicateCase, PreviewLimit,
    ReadSafetyProfile, SettingTextLiteral, SqlMode,
};
#[cfg(feature = "native-profile")]
use culprit_model::dialect::{MaintenanceGrammar, MaintenanceKind, SqlToken};
use culprit_model::profile::{
    CapabilityProfile, CatalogProfile, ConnectValues, ConnectionProfile, EvidenceValues, PlanProfile, RefusalKeys,
    ReportingProfile, StatementMetricValues, TlsModeValues, TlsValues,
};
#[cfg(feature = "native-profile")]
use culprit_model::profile::{
    WaitPolicyPeriod, default_missing_connection_signal_reason, default_missing_unfinished_runs_reason,
    no_storage_latency_samples,
};
use culprit_model::{
    Capability, CleanupEvidence, ConstraintValidation, DateCastIndexUse, EngineAbilities, Fix, IndexState,
    IndexWriteAccounting, LockCapture, LockHistory, MeasurementScope, PartitionTail, PlanCoverageWording, PlanPolicy,
    PlanningStep, ProductDescriptor, Profile, ReadUnit, ReferencedKeyLockKind, ReplicaLagKind,
    SequenceAllocationAdvice, ServerPolicyInput, SessionIdFormat, SettingChange, StatisticsFreshness,
    StorageFileGrouping, StorageWaitComparison, TextSpec, UnstableQueryGuidance, WriteLog, catalog_key, key, t,
};
use culprit_model::{i18n::Message, message};

use crate::dialect::validate_session_id;
use crate::{ClickHouse, ID};

pub const PRIMARY_PRODUCT: ProductDescriptor = ProductDescriptor {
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

pub static PRODUCTS: &[ProductDescriptor] = &[PRIMARY_PRODUCT];

pub(crate) static GRAMMAR: GrammarProfile = GrammarProfile {
    editor_batch_word: None,
    editor_configuration_section: None,
    strict_identifier_quote: IdentifierQuote::BacktickBackslash,
    modes: &[SqlMode { backslash: Backslash::Escapes, double_quote: DoubleQuote::Identifier }],
    default_double_quote: DoubleQuote::Identifier,
    default_string_backslash_escapes: true,
    ansi_quotes_sql_mode: false,
    accept_bracket_identifiers: false,
    accept_backtick_identifiers: true,
    unambiguous_double_quoted_identifiers: true,
    backtick_identifier_backslash_escapes: true,
    double_quoted_identifier_backslash_escapes: true,
    reject_identifier_backslashes_for_catalog_lookup: true,
    lowercase_bare_catalog_identifiers: false,
    catalog_identifier_case_may_be_ambiguous: false,
    statement_word_extra_continue: b"@",
    predicate_case: PredicateCase::Preserve,
    bare_predicate_keywords: &[],
    reserved_identifiers: &[],
    // ClickHouse bare identifiers: a letter or `_`, then letters, digits or `_`.
    regular_identifier: culprit_model::dialect::RegularIdentifier {
        start: culprit_model::dialect::IdentifierChars { letters: true, digits: false, extra: b"_" },
        rest: culprit_model::dialect::IdentifierChars { letters: true, digits: true, extra: b"_" },
    },
    dollar_quote: culprit_model::dialect::DollarQuote::AsciiWordTag,
    as_dollar_routine_bodies: false,
    unicode_quotes: Some(culprit_model::dialect::UnicodeQuotes { string: ('‘', '’'), identifier: ('“', '”') }),
    parenthesized_parameter_prefixes: b"",
    e_prefixed_string_escapes: false,
    escape_string_continuation_space: b"",
    hash_line_comment: culprit_model::dialect::HashLineComment::SpaceOrBang,
    slash_line_comments: true,
    line_comment_end: culprit_model::dialect::LineCommentEnd::Lf,
    read_dash_comment: DashCommentRule::Always,
    span_dash_comment: DashCommentRule::Always,
    nested_block_comments: true,
    executable_comments: false,
    unclosed_quote_after_separator_is_error: false,
    fingerprint_named_parameters: b"",
    fingerprint_dollar_number_parameters: true,
    fingerprint_fold_unary_sign: true,
    fingerprint_interval_unit_prefix: None,
    insert_format_has_raw_payload: true,
    setting_text_literal: SettingTextLiteral::EscapedBackslash,
    preview_limit: PreviewLimit::TrailingLimit,
    limit_offset_comma: false,
    counter_return: None,
    implicit_statement_boundary: None,
    #[cfg(feature = "native-profile")]
    maintenance: Some(&MaintenanceGrammar { classify_non_create: classify_maintenance, create_index: None }),
    #[cfg(not(feature = "native-profile"))]
    maintenance: None,
    redact_template_leads: &["SELECT", "WITH", "INSERT", "DELETE", "UPDATE", "VALUES", "SYSTEM"],
    redact_ddl_modifiers: &["OR REPLACE", "TEMPORARY", "LIVE", "WINDOW", "NAMED", "SETTINGS"],
    redact_definition_kinds: &["FUNCTION", "DATABASE", "DICTIONARY", "USER", "ROLE", "QUOTA", "COLLECTION", "PROFILE"],
    own_syntax: None,
    redact_explain_forms: &[
        &["AST"],
        &["SYNTAX"],
        &["QUERY", "TREE"],
        &["PLAN"],
        &["PIPELINE"],
        &["ESTIMATE"],
        &["TABLE", "OVERRIDE"],
        &[],
    ],
    redact_explain_paren_options: &[],
    redact_known_non_template_leads: &[
        &["CREATE"],
        &["ALTER"],
        &["DROP"],
        &["EXPLAIN"],
        &["SET"],
        &["USE"],
        &["SHOW"],
        &["DESCRIBE"],
        &["DESC"],
        &["EXISTS", "TABLE"],
        &["EXISTS", "TEMPORARY"],
        &["EXISTS", "DICTIONARY"],
        &["EXISTS", "DATABASE"],
        &["EXISTS", "VIEW"],
        &["OPTIMIZE"],
        &["KILL"],
        &["GRANT"],
        &["REVOKE"],
        &["ATTACH"],
        &["DETACH"],
        &["RENAME"],
        &["EXCHANGE"],
        &["TRUNCATE"],
        &["BACKUP"],
        &["RESTORE"],
        &["CHECK"],
        &["BEGIN"],
        &["BEGIN", "TRANSACTION"],
        &["COMMIT"],
        &["ROLLBACK"],
        &["WATCH"],
        &["MOVE"],
        &["UNDROP"],
    ],
    redact_batch_terminator: None,
    redact_implicit_boundary_words: &[],
    redact_implicit_boundary_exceptions: &[],
    redact_cut_clauses: &[
        culprit_model::dialect::RedactCutClause::depth_zero(&["SETTINGS"]),
        culprit_model::dialect::RedactCutClause::depth_zero(&["FORMAT"]),
        culprit_model::dialect::RedactCutClause::depth_zero(&["ON", "CLUSTER"]),
        culprit_model::dialect::RedactCutClause::depth_zero(&["ENGINE"]),
        culprit_model::dialect::RedactCutClause::depth_zero(&["DEFINER"]),
        culprit_model::dialect::RedactCutClause::depth_zero(&["INTO", "OUTFILE"]),
        culprit_model::dialect::RedactCutClause::depth_zero(&["FROM", "INFILE"]),
        culprit_model::dialect::RedactCutClause::depth_zero(&["IDENTIFIED"]),
        culprit_model::dialect::RedactCutClause::any_depth(&["PASSWORD"]),
        culprit_model::dialect::RedactCutClause::any_depth(&["CREDENTIALS"]),
        culprit_model::dialect::RedactCutClause::any_depth(&["CREDENTIAL"]),
    ],
    redact_external_relation_functions: &[
        "remote",
        "remotesecure",
        "cluster",
        "clusterallreplicas",
        "s3",
        "s3cluster",
        "url",
        "urlcluster",
        "file",
        "filecluster",
        "mysql",
        "postgresql",
        "mongodb",
        "redis",
        "sqlite",
        "odbc",
        "jdbc",
        "hdfs",
        "hdfscluster",
        "gcs",
        "azureblobstorage",
        "azureblobstoragecluster",
        "kafka",
        "executable",
        "dictionary",
        "deltalake*",
        "iceberg*",
        "hudi*",
    ],
    redact_parameter_markers: &["?", "$N"],
    redact_pattern_operators: &["LIKE", "ILIKE"],
    compilation_recheck_directive: None,
};

static READ_SAFETY: ReadSafetyProfile = ReadSafetyProfile {
    mutating_function: |_| false,
    read_starts: &["SELECT", "WITH", "SHOW", "DESCRIBE", "DESC", "EXPLAIN"],
    side_effect_functions: &["file", "url", "remote", "remotesecure", "executable", "input"],
    side_effect_family: |_| false,
    deny_advisory_function_names: false,
    deny_explain_pragma: false,
    deny_next_value_for: true,
};

static CONNECTION: ConnectionProfile = ConnectionProfile {
    display: culprit_model::profile::ConnectionDisplay {
        check_family: None,
        saved_product: None,
        external_history_hint: None,
        url_schemes: &["clickhouse:"],
        address_formats: &[],
        compatible_wire_engines: &[],
        inferred_host_suffixes: &[],
        inferred_host_tokens: &[],
        cloud_sign_in: None,
        ads_matches_provider: culprit_model::profile::no_provider_match,
        dbeaver_matches_driver: culprit_model::profile::no_driver_match,
        datagrip_matches_driver: culprit_model::profile::no_driver_match,
        parse_server_endpoint: None,
    },
    selection_aliases: &[],
    connection_options: &[("culprit_endpoints", "culprit_endpoints"), ("culpritendpoints", "culprit_endpoints")],
    ignored_connection_options: &[
        "connect_timeout",
        "connectTimeout",
        "socket_timeout",
        "socketTimeout",
        "max_execution_time",
        "client_name",
        "keep_alive_timeout",
    ],
    default_database: "default",
    system_databases: PLAN_POLICY.system_databases,
    default_port: Some(8443),
    connection_security: Some(TlsValues {
        raw_mode_trims_whitespace: true,
        raw_mode_ignores_separators: true,
        modes: &[
            TlsModeValues {
                value: "verify-full",
                aliases: &[],
                raw_aliases: &[],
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
            TlsModeValues {
                value: "disable",
                aliases: &[],
                raw_aliases: &[],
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
        ],
        default_mode: "verify-full",
        local_default_mode: "verify-full",
        mode_option: "sslmode",
        mode_aliases: &["sslmode", "ssl-mode", "ssl_mode"],
        ca_option: "sslrootcert",
        ca_aliases: &["sslrootcert", "sslca", "ssl-ca", "ssl_ca"],
        ca_is_exclusive: true,
        system_ca_selector: false,
        trust_certificate_option: None,
        hostname_option: None,
    }),
    session_advice: |_| None,
    connect: ConnectValues {
        choice: "ClickHouse",
        file: None,
        ssh: false,
        example: "clickhouse://reader@db.example.com:8443/analytics",
        accepts: key!("core.engines.clickhouse.accepts"),
    },
    session_actions: &[],
    session_id_format: SessionIdFormat::NativeId,
    validate_session_id,
    validate_session_generation: Some(has_established_session_generation),
    waiting_state: "active",
    validates_statements_on_server: false,
    server_read_statements: &["SELECT"],
    #[cfg(feature = "native-profile")]
    authentication: Some(&culprit_model::profile::ConnectionAuthentication {
        password_supported: true,
        none_supported: true,
        aws_iam_token_supported: false,
        aws_iam_token_refusal: None,
        aws_iam_connection_refusal: Some(culprit_model::catalog_key!("provider.clickhouse.auth")),
        entra_resource: None,
        entra_username_from_token: false,
        custom_auth_kinds: &[],
    }),
    #[cfg(not(feature = "native-profile"))]
    authentication: None,
    connection_auth_selector: None,
    connection_auth_selector_values: &[],
    unsupported_auth_selector_values: &[],
    application_intent_option: None,
    entra_allowed_host_suffixes: &[],
    allows_redirect_target: None,
    azure_database_label: "ClickHouse on Azure",
    #[cfg(feature = "native-profile")]
    cloud_discovery: Some(&culprit_model::profile::CloudDiscovery {
        azure: Err(culprit_model::catalog_key!("provider.clickhouse.auth")),
        rds: Err(culprit_model::catalog_key!("provider.clickhouse.auth")),
    }),
    #[cfg(not(feature = "native-profile"))]
    cloud_discovery: None,
    read_safety: &READ_SAFETY,
};

static PLAN: PlanProfile = PlanProfile {
    system_relation: |_, _, _| false,
    logical_table_row_estimates: false,
    plan_work_threshold: |_| None,
    infer_unqualified_catalog_objects: false,
    date_cast_index_use: DateCastIndexUse::TreatAsWrapped,
    parallel_worker_rows: None,
    leading_wildcard_advice: Some(culprit_model::LeadingWildcardAdvice::text(leading_wildcard_wording)),
    plan_export_flavor_labels: &[],
    coverage_wording: PlanCoverageWording { generic_override: None, regular: None },
    non_sargable_advice,
    statistics_advice: Some(statistics_advice),
    spill_advice: None,
    query_work: &culprit_model::PlanQueryWork::NONE,
    unsupported_format: None,
    deadlock_retry_detail: None,
    dialect: &ClickHouse,
    parent_advice_kinds: &[],
    table_dialects: &[],
    native_plan_extension: None,
    native_plan_save_label: key!("ui.plans.share.save_native"),
    native_plan_save_hint: key!("ui.plans.share.save_native_hint"),
    captured_parameters: None,
    primary_key_size_note: None,
    distributed_query_workers: true,
    plans_may_be_generic: false,
    plan_omits_filter_predicates: false,
    supports_plan_trigger_timings: false,
    deadlock_key_lookup_avoided_by_row_versions: false,
    deadlock_write_lock_hint_sql: "SELECT … FROM … WHERE … FOR UPDATE;",
    has_uncosted_plan_sort_and_temp_steps: false,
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
    plan_text_syntax: culprit_model::plan::PlanTextSyntax::Parenthesized,
    plan_sensitive_operators: crate::plan::redaction::SENSITIVE_OPERATORS,
    plan_synthetic_targets: &[],
    plan_table_operators: crate::plan::redaction::TABLE_OPERATORS,
    plan_safe_descriptions: crate::plan::redaction::SAFE_DESCRIPTIONS,
    plan_object_labels: &[],
};

static CATALOG: CatalogProfile = CatalogProfile {
    tables_dataset_proves_statistics_coverage: false,
    inactive_index_state: |_| IndexState::Active,
    before_an_index_change: |_, _| None,
    hide_index: |_, _, _, _| None,
    unused_index_advice,
    change_setting,
    default_setting_values: &[],
    database_setting: |_, _, _| None,
    supports_online_rebuild: |_| false,
    refresh_statistics,
    index_advice_sources,
    metadata_only_type_widening: |_, _, _, _| false,
    force_plan_sql: |_, _| None,
    is_large_value_column_type: |_| false,
    generated_column_clauses: None,
    fk_type_affinity: |_| None,
};

static CAPABILITIES: CapabilityProfile = CapabilityProfile {
    capability_labels: &[(Capability::TerminalQueryLog, catalog_key!("provider.clickhouse.history"))],
    query_log_status: None,
    index_write_accounting: IndexWriteAccounting::Changes,
    uuid_storage: None,
    evidence_presentation: EvidenceValues {
        storage_about: key!("ui.beyond_time.storage.about"),
        health_empty: key!("ui.health.empty_hint"),
        generic_plan_context: key!("ui.plan_surface.generic_settings"),
        statistics_freshness: StatisticsFreshness::Unavailable,
        statistics_absence_known: false,
        windowed_history: Some(key!("provider.clickhouse.history")),
        spill_hint: None,
        reads_hint: None,
        large_values_hint: None,
        deadlock_source: key!("core.engines.clickhouse.inspect_query"),
        wait_history: key!("core.engines.clickhouse.waits"),
        deadlock_time_window: false,
        retained_actual_plans: false,
    },
    partition_tail: PartitionTail::Unsupported,
    constraint_validation: ConstraintValidation::Unsupported,
    cleanup_evidence: CleanupEvidence::Unavailable,
    abilities: EngineAbilities {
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
    },
    estimated_plans_label: catalog_key!("core.engines.estimated_plans.explain"),
    advisor_strips_database_prefix: false,
    foreign_key_requires_backing_index: false,
    requires_native_index_definition: false,
    supports_vacuum_and_not_valid_constraints: false,
    refusals: &[],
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
    unavailable_wait_categories: Some(TextSpec { key: catalog_key!("core.engines.clickhouse.waits"), args: &[] }),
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
        lock_time: false,
        log: WriteLog::Unavailable,
        log_name: key!("core.engines.clickhouse.no_log"),
        log_label: key!("core.engines.clickhouse.no_log"),
        missing_costs_note: None,
        errors_note: None,
        runtime_note: key!("core.engines.clickhouse.history"),
        runtime_histogram_note: None,
        runtime_cache_note: None,
    },
    wait_sampling: None,
    signal_scope: |_, _| MeasurementScope::Node,
    #[cfg(feature = "native-profile")]
    native_readings: Some(&culprit_model::profile::NativeReadingPresentation {
        signal_rules: &[],
        check_words: &culprit_model::CheckWords::NONE,
        constraints: None,
        scoped_signal_label: |_, _| None,
        storage_file_label: local_disks,
        wait_report_scope_and_source,
        missing_storage_latency_reason: no_storage_latency_samples,
        missing_connection_signal_reason: default_missing_connection_signal_reason,
        missing_unfinished_runs_reason: default_missing_unfinished_runs_reason,
    }),
    #[cfg(not(feature = "native-profile"))]
    native_readings: None,
    page_size_kb: None,
    limitation_keys: &[catalog_key!("core.engines.clickhouse.history")],
    wait_not_per_statement,
    workload_window_start_is_exact_reset: false,
    strips_bracketed_database_prefix: false,
    rounds_windowed_workload_to_intervals: false,
    statement_digests_reset_with_table_counters: false,
    counter_start_override: |_| None,
    many_keys_phrase,
    bulk_insert_phrase: TextSpec { key: catalog_key!("provider.clickhouse.batch"), args: &[] },
    sequence_allocation_advice,
    undated_latest_deadlock: None,
    unstable_query_guidance: UnstableQueryGuidance {
        verify_log_key: key!("check.unstable_query.verify.server_log"),
        storage_wait_key: key!("core.engines.clickhouse.inspect_query"),
        referenced_lock: ReferencedKeyLockKind::InspectQuery { wording: key!("core.engines.clickhouse.inspect_query") },
        can_log_slow_waits: false,
        storage_comparison: StorageWaitComparison::None,
    },
    replica_lag_kind: ReplicaLagKind::TransactionLogRedo,
    replica_table_write_counters_unavailable: false,
    storage_file_grouping: StorageFileGrouping::LocalDisks,
    connection_slot_uses_processes: None,
    session_wait_reports_lock_type: true,
    idle_in_transaction_prevention_advice: TextSpec {
        key: catalog_key!("core.engines.clickhouse.inspect_query"),
        args: &[],
    },
    prepared_transaction_advice: None,
    reader_lock_advice: None,
    session_activity: culprit_model::profile::default_session_activity,
    blocking_lock_kind: culprit_model::profile::no_lock_kind,
    is_lock_wait_type: culprit_model::profile::no_wait_match,
    is_reader_lock_wait: culprit_model::profile::no_wait_match,
    start_times_round_to_ms: 0,
    lock_can_belong_to_session: culprit_model::profile::no_session_lock,
    wait_log_category_meaning: TextSpec { key: catalog_key!("core.engines.clickhouse.waits"), args: &[] },
    wait_log_category_gist: TextSpec { key: catalog_key!("core.engines.clickhouse.waits"), args: &[] },
    explain_aggregate_run_variation: false,
    retains_statement_family_entries: false,
    monitoring: PLAN_POLICY.monitoring,
    is_public_progress_phase: culprit_model::profile::no_public_progress_text,
    is_public_progress_phase_basis: culprit_model::profile::no_public_progress_text,
    is_public_progress_wait: culprit_model::profile::no_public_progress_text,
};

pub static PROFILE: Profile = Profile {
    id: &ID,
    debug_name: "Clickhouse",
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
    system_databases: &["system", "information_schema"],
    products: PRODUCTS,
    read_unit: ReadUnit::RowsRead,
    read_per_run_key: key!("core.engines.clickhouse.reads"),
    monitoring: culprit_model::MonitoringProfile::PORTABLE,
};

fn unused_index_advice(_: ServerPolicyInput<'_>, _: Option<&str>) -> String {
    t!("core.engines.clickhouse.sort_key")
}

fn change_setting(_: ServerPolicyInput<'_>, name: &str, value: &culprit_model::SettingValue<'_>) -> SettingChange {
    SettingChange { how: t!("core.engines.clickhouse.setting", name = name, value = value.display_text()), sql: None }
}

fn refresh_statistics(_: &dyn Dialect, _: culprit_model::AdviceRelation<'_>) -> Fix {
    Fix { summary: t!("core.engines.clickhouse.sort_key"), sql: None, cost: None }
}

fn index_advice_sources(_: ServerPolicyInput<'_>, _: bool) -> Option<String> {
    Some(t!("core.engines.clickhouse.sort_key"))
}

fn lock_history(_server: ServerPolicyInput<'_>) -> LockHistory {
    LockHistory {
        capture: LockCapture::Existing(key!("core.engines.clickhouse.inspect_query")),
        label: key!("core.engines.clickhouse.inspect_query"),
    }
}

fn wait_not_per_statement(_: ServerPolicyInput<'_>, _: &str) -> String {
    t!("core.engines.clickhouse.waits")
}

/// The server gives one time for all its local disks.
#[cfg(feature = "native-profile")]
fn local_disks(_: culprit_model::FileKind, _: Option<&str>, _: &str) -> String {
    t!("view.dashboard.storage.file.local_disks")
}

#[cfg(feature = "native-profile")]
fn wait_report_scope_and_source(
    _period: WaitPolicyPeriod<'_>,
    _attributed: bool,
) -> (culprit_model::WaitScope, String) {
    (culprit_model::WaitScope::Statements, t!("core.engines.clickhouse.waits"))
}

fn many_keys_phrase(_verb: &str) -> String {
    t!("provider.clickhouse.batch")
}

fn sequence_allocation_advice(_server: ServerPolicyInput<'_>) -> SequenceAllocationAdvice {
    SequenceAllocationAdvice::BatchInserts(t!("provider.clickhouse.batch"))
}

#[cfg(feature = "native-profile")]
fn classify_maintenance(tokens: &[SqlToken<'_>]) -> culprit_model::Result<Option<MaintenanceKind>> {
    Ok(if tokens.len() < 3 {
        None
    } else if word(tokens, 0, "OPTIMIZE") && word(tokens, 1, "TABLE") {
        Some(MaintenanceKind::TableOptimize)
    } else if word(tokens, 0, "BACKUP") {
        Some(MaintenanceKind::Backup)
    } else if word(tokens, 0, "CHECK") && (word(tokens, 1, "TABLE") || word(tokens, 1, "ALL")) {
        Some(MaintenanceKind::IntegrityCheck)
    } else {
        None
    })
}

fn leading_wildcard_wording(_: bool, _: &str) -> Message {
    message!("core.engines.clickhouse.sort_key")
}

fn non_sargable_advice(_: culprit_model::NonSargableAdviceInput<'_>) -> Message {
    message!("core.engines.clickhouse.sort_key")
}

fn statistics_advice(_: culprit_model::StatisticsAdviceInput<'_>) -> (Message, Option<culprit_model::AdviceSql>) {
    (message!("core.engines.clickhouse.sort_key"), None)
}

/// ClickHouse lists queries and no sessions, so the key of a running query stands for its session too.
fn has_established_session_generation(
    session_id: &str,
    session_generation: &str,
    request: Option<(&str, &str)>,
    has_transaction: bool,
) -> bool {
    request == Some((session_id, session_generation))
        && !has_transaction
        && session_generation.parse::<u64>().is_ok_and(|at| at > 0 && at.to_string() == session_generation)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_session_is_a_query_that_runs_since_a_known_moment() {
        let known = |generation, request| has_established_session_generation("one", generation, request, false);
        assert!(known("75000000", Some(("one", "75000000"))));
        assert!(!has_established_session_generation("one", "75000000", Some(("one", "75000000")), true));
        for request in [None, Some(("two", "75000000")), Some(("one", "75000001"))] {
            assert!(!known("75000000", request), "{request:?}");
        }
        for no_moment in ["0", "075", "soon"] {
            assert!(!known(no_moment, Some(("one", no_moment))), "{no_moment}");
        }
    }

    #[cfg(feature = "native-profile")]
    #[test]
    fn maintenance_is_named_by_its_first_two_words() {
        for (sql, kind) in [
            ("OPTIMIZE TABLE shop.orders FINAL", Some(MaintenanceKind::TableOptimize)),
            ("CHECK TABLE shop.orders", Some(MaintenanceKind::IntegrityCheck)),
            ("CHECK ALL TABLES", Some(MaintenanceKind::IntegrityCheck)),
            ("DROP TABLE shop.orders", None),
        ] {
            let named = culprit_model::sql::maintenance_statement_for_grammar(sql, &GRAMMAR).unwrap();
            assert_eq!(named, kind, "{sql}");
        }
    }

    #[test]
    fn a_definition_shows_its_name_and_hides_its_body() {
        for (sql, shown) in [
            ("CREATE FUNCTION close_day AS (x) -> x || 'secret' || 7", "CREATE FUNCTION close_day …"),
            ("CREATE OR REPLACE VIEW shop.v AS SELECT 7", "CREATE OR REPLACE VIEW shop.v AS SELECT ?"),
            ("DROP FUNCTION close_day", "DROP FUNCTION close_day"),
            ("CREATE DATABASE shop", "CREATE DATABASE shop"),
            ("CREATE DATABASE shop ENGINE = MySQL('host', 'db', 'ada', 'secret')", "CREATE DATABASE shop …"),
            ("CREATE USER IF NOT EXISTS ada IDENTIFIED BY 'secret'", "CREATE USER IF NOT EXISTS ada …"),
            ("ALTER ROLE reader SETTINGS max_threads = 7", "ALTER ROLE reader …"),
            ("CREATE DICTIONARY shop.rates (id UInt64) SOURCE(HTTP(URL 'secret'))", "CREATE DICTIONARY shop.rates …"),
            ("CREATE QUOTA daily FOR INTERVAL 1 day MAX queries = 7", "CREATE QUOTA daily …"),
            ("ALTER NAMED COLLECTION backup SET password = 'secret'", "ALTER NAMED COLLECTION backup …"),
            ("CREATE SETTINGS PROFILE small SETTINGS max_threads = 7", "CREATE SETTINGS PROFILE small …"),
            ("DROP DATABASE IF EXISTS shop SYNC", "DROP DATABASE IF EXISTS shop SYNC"),
        ] {
            let redacted = culprit_model::sql::redact_sql_for_grammar(sql, &GRAMMAR);
            assert_eq!(redacted, shown);
            assert_eq!(culprit_model::sql::redact_sql_for_grammar(&redacted, &GRAMMAR), shown);
        }
    }

    /// It says which part of the server somebody stopped, and for which table.
    #[test]
    fn a_statement_to_the_server_shows_its_names_and_hides_every_value() {
        for (sql, shown) in [
            ("SYSTEM STOP DISTRIBUTED SENDS shop.orders", "SYSTEM STOP DISTRIBUTED SENDS shop.orders"),
            ("system start merges `orders`;", "system start merges `orders`;"),
            ("SYSTEM STOP DISTRIBUTED SENDS ON CLUSTER 'secret' orders", "SYSTEM STOP DISTRIBUTED SENDS …"),
            ("SYSTEM STOP /* secret */ TTL MERGES orders -- secret", "SYSTEM STOP /* … */ TTL MERGES orders -- …"),
            ("SYSTEM DROP REPLICA 'secret' FROM ZKPATH '/secret/7'", "SYSTEM DROP REPLICA '?' FROM ZKPATH '?'"),
            ("SYSTEM UNFREEZE WITH NAME 'secret'", "SYSTEM UNFREEZE WITH NAME '?'"),
            (
                "SYSTEM SYNC REPLICA orders LIGHTWEIGHT FROM 'secret', 'secret'",
                "SYSTEM SYNC REPLICA orders LIGHTWEIGHT FROM '?', '?'",
            ),
            ("SYSTEM FLUSH DISTRIBUTED orders SETTINGS password = 'secret'", "SYSTEM FLUSH DISTRIBUTED orders …"),
        ] {
            let redacted = culprit_model::sql::redact_sql_for_grammar(sql, &GRAMMAR);
            assert_eq!(redacted, shown);
            assert_eq!(culprit_model::sql::redact_sql_for_grammar(&redacted, &GRAMMAR), shown);
        }
    }

    #[test]
    fn a_statement_about_a_transaction_keeps_its_keywords_and_hides_every_value() {
        for (sql, shown) in [
            ("COMMIT", "COMMIT"),
            ("begin transaction;", "BEGIN TRANSACTION;"),
            ("BEGIN /* secret */ TRANSACTION", "BEGIN TRANSACTION …"),
            ("SET TRANSACTION SNAPSHOT 4711; COMMIT", "SET …; COMMIT"),
        ] {
            let redacted = culprit_model::sql::redact_sql_for_grammar(sql, &GRAMMAR);
            assert_eq!(redacted, shown);
            assert_eq!(culprit_model::sql::redact_sql_for_grammar(&redacted, &GRAMMAR), shown);
        }
    }

    #[test]
    fn grammar_and_session_advice_keep_clickhouse_rules() {
        let grammar = PLAN_POLICY.grammar();
        assert_eq!(grammar.default_double_quote, DoubleQuote::Identifier);
        assert_eq!(grammar.unicode_quote("“orders”"), Some((DoubleQuote::Identifier, "“orders”".len(), true)));
        assert!(grammar.slash_line_comments && grammar.nested_block_comments);
        assert_eq!(PLAN_POLICY.dialect().quote("a`b\\c").unwrap(), r"`a\`b\\c`");
        assert!(PROFILE.session_advice("RESET").is_none());
        assert!(PROFILE.session_actions().is_empty());
        // The client chooses the query ID, so neither a quote nor a backslash in it may end the literal.
        for (id, literal) in [(r"read'er\job", r"'read''er\\job'"), (r"x\' OR 1=1 --", r"'x\\'' OR 1=1 --'")] {
            let kill = PLAN_POLICY.dialect().end_session_advice(id).unwrap();
            assert_eq!(
                kill.render(culprit_model::AdviceDisclosure::Granted, PLAN_POLICY.dialect(), grammar).unwrap(),
                format!("KILL QUERY WHERE query_id = {literal} SYNC;"),
            );
        }
        assert!(PLAN_POLICY.dialect().end_session_advice("query\nother").is_none());
    }

    #[test]
    fn tls_keeps_verified_defaults_and_limits_ca_to_verify_full() {
        let tls = PROFILE.connection_security().unwrap();
        assert_eq!(tls.default_mode, "verify-full");
        assert_eq!(tls.local_default_mode, "verify-full");
        assert_eq!(tls.ca_aliases, ["sslrootcert", "sslca", "ssl-ca", "ssl_ca"]);
        let verified = tls.mode(&tls.default_mode).unwrap();
        assert!(verified.verifies_identity && verified.uses_ca);
        let disabled = tls.mode("disable").unwrap();
        assert!(disabled.allows_plaintext && !disabled.uses_ca);
        assert!(tls.trust_certificate_option.is_none());
    }
}

use crate::Error;
use crate::dialect::{
    Backslash, DashCommentRule, DoubleQuote, GrammarProfile, IdentifierQuote, PredicateCase, PreviewLimit,
    ReadSafetyProfile, SettingTextLiteral, SqlMode,
};
#[cfg(feature = "telemetry")]
use crate::dialect::{MaintenanceGrammar, MaintenanceKind, SqlToken};
use crate::engines::DateCastIndexUse;
use crate::engines::PlanCoverageWording;
use crate::engines::profile::{
    CapabilityProfile, CatalogProfile, ConnectValues, ConnectionProfile, EvidenceValues, PlanProfile, Profile,
    RefusalKeys, ReportingProfile, ServerPolicyInput, StatementMetricValues, default_missing_connection_signal_reason,
    default_missing_unfinished_runs_reason, no_storage_latency_samples,
};
use crate::engines::profile::{TlsModeValues, TlsValues};
#[cfg(feature = "telemetry")]
use crate::engines::profile::{WaitPolicyPeriod, storage_file_name};
use crate::engines::{
    CheckSupport, CleanupEvidence, ConnectionChurnDetail, ConnectionChurnFix, ConnectionChurnSpec,
    ConstraintValidation, CounterResetBasis, IndexWriteAccounting, LockCapture, LockHistory, OnlineIndexDdlKind,
    PartitionTail, PlanningStep, ProductDescriptor, ReadUnit, ReferencedKeyLockKind, ReplicaLagKind,
    SequenceAllocationAdvice, SessionIdFormat, SettingChange, StatisticsFreshness, StorageFileGrouping,
    StorageWaitComparison, TextSpec, UnstableQueryGuidance, WriteLog,
};
#[cfg(feature = "telemetry")]
use crate::sql::maintenance::word;
use crate::{Dialect, EngineAbilities, Fix, IndexState, MeasurementScope, catalog_key, key, t};

use super::ClickHouse;

pub(in crate::engines) static PRODUCTS: &[ProductDescriptor] = &[ProductDescriptor {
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
}];

pub(in crate::engines) static GRAMMAR: GrammarProfile = GrammarProfile {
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
    dollar_quote: crate::dialect::DollarQuote::AsciiWordTag,
    unicode_quotes: Some(crate::dialect::UnicodeQuotes { string: ('‘', '’'), identifier: ('“', '”') }),
    parenthesized_parameter_prefixes: b"",
    e_prefixed_string_escapes: false,
    escape_string_continuation_space: b"",
    hash_line_comment: crate::dialect::HashLineComment::SpaceOrBang,
    slash_line_comments: true,
    line_comment_end: crate::dialect::LineCommentEnd::Lf,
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
    counter_update_last_insert_id: false,
    implicit_statement_boundary: None,
    #[cfg(feature = "telemetry")]
    maintenance: MaintenanceGrammar { classify_non_create: classify_maintenance, create_index: None },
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

pub(in crate::engines) static CONNECTION: ConnectionProfile = ConnectionProfile {
    connection_options: &[
        ("culpritendpoints", "culprit_endpoints"),
        ("sslmode", "sslmode"),
        ("sslrootcert", "sslrootcert"),
        ("sslca", "sslrootcert"),
    ],
    default_database: "default",
    system_databases: &["system", "information_schema"],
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
        mode_aliases: &["sslmode"],
        ca_option: "sslrootcert",
        ca_aliases: &["sslrootcert", "sslca"],
        ca_is_exclusive: true,
        trust_certificate_option: None,
        hostname_option: None,
    }),
    session_advice: |_| None,
    connect: ConnectValues {
        choice: "ClickHouse",
        file: false,
        ssh: false,
        example: "clickhouse://reader@db.example.com:8443/analytics",
        accepts: key!("core.engines.clickhouse.accepts"),
    },
    session_actions: &[],
    session_id_format: SessionIdFormat::NativeId,
    #[cfg(feature = "telemetry")]
    live_session_id: SessionIdFormat::display,
    validate_session_id,
    waiting_state: "active",
    validates_statements_on_server: false,
    server_read_statements: &["SELECT"],
    entra_allowed_host_suffixes: &[],
    azure_database_label: "ClickHouse on Azure",
    azure_resource_type: None,
    read_safety: &READ_SAFETY,
};

pub(in crate::engines) static PLAN: PlanProfile = PlanProfile {
    catalog_numbers: crate::engines::PlanCatalogNumbers { logical_table_row_estimates: false, parallel_settings: None },
    plan_work_threshold: |_| None,
    infer_unqualified_catalog_objects: false,
    date_cast_index_use: DateCastIndexUse::TreatAsWrapped,
    parallel_worker_rows: None,
    plan_export_flavor_labels: &[],
    coverage_wording: PlanCoverageWording { generic_override: None, regular: None },
    deadlock_retry_detail: None,
    deadlock_limitation: None,
    dialect: &ClickHouse,
    table_dialects: &[],
    native_plan_extension: None,
    native_plan_save_label: key!("ui.plans.share.save_native"),
    native_plan_save_hint: key!("ui.plans.share.save_native_hint"),
    at_prefixed_compiled_parameters: false,
    primary_key_size_note: None,
    distributed_query_workers: true,
    plans_may_be_generic: false,
    plan_omits_filter_predicates: false,
    supports_plan_trigger_timings: false,
    deadlock_key_lookup_uses_rcsi: false,
    deadlock_write_lock_hint_sql: "SELECT … FROM … WHERE … FOR UPDATE;",
    has_uncosted_plan_sort_and_temp_steps: false,
    supports_memory_grant_feedback: false,
    nested_loop_conditions_support_cross_join_inference: false,
    redact_database_qualifiers: false,
    preserve_subplan_references: false,
    redact_function_to_two_parts: false,
    redact_parameter_type_schema: false,
    redact_xml_plan: false,
};

pub(in crate::engines) static CATALOG: CatalogProfile = CatalogProfile {
    tables_dataset_proves_statistics_coverage: false,
    inactive_index_state: |_| IndexState::Active,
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
    #[cfg(feature = "telemetry")]
    table_ddl_generated_column_clauses: |_, _| None,
    #[cfg(feature = "telemetry")]
    index_clustering_keywords: ["", ""],
    fk_type_affinity: |_| None,
};

pub(in crate::engines) static CAPABILITIES: CapabilityProfile = CapabilityProfile {
    index_write_accounting: IndexWriteAccounting::Changes,
    uuid_storage: None,
    evidence_presentation: EvidenceValues {
        storage_about: key!("ui.beyond_time.storage.about"),
        storage_untimed: key!("ui.beyond_time.storage.untimed"),
        health_empty: key!("ui.health.empty_hint"),
        generic_plan_context: key!("ui.plan_surface.generic_settings"),
        statistics_freshness: StatisticsFreshness::Unavailable,
        statistics_absence_known: false,
        workload_windowed_by_default: true,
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
    online_index_ddl: OnlineIndexDdlKind::None,
    supports_vacuum_and_not_valid_constraints: false,
    refusals: &[],
    refusal_fallback: RefusalKeys { message: catalog_key!("core.engines.refusal.cant"), hint: None },
    check_support: CheckSupport {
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
    },
    preserves_generated_index_name_case: false,
    requires_sharding_for_index_catalog: false,
    counts_per_index_writes: false,
    foreign_keys_opt_in_per_connection: false,
    enforces_integer_column_bounds: true,
    tracks_heap_hot_updates: false,
    compresses_large_values_out_of_line: false,
    character_types_share_fk_text_family: false,
};

pub(in crate::engines) static REPORTING: ReportingProfile = ReportingProfile {
    unavailable_wait_categories: Some(catalog_key!("core.engines.clickhouse.waits")),
    query_family_grouping: None,
    lock_history,
    integrity_history_note: None,
    statement_metrics: StatementMetricValues {
        planning: PlanningStep::Planning,
        planning_label: key!("core.engines.planning.planning"),
        planning_setting: None,
        compilation_history: false,
        reads: ReadUnit::RowsRead,
        reads_label: key!("core.engines.clickhouse.reads"),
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
    #[cfg(feature = "telemetry")]
    scoped_signal_label: |_, _| None,
    page_size_kb: None,
    limitation_keys: &[catalog_key!("core.engines.clickhouse.history")],
    wait_not_per_statement,
    #[cfg(feature = "telemetry")]
    storage_file_label: storage_file_name,
    missing_storage_latency_reason: no_storage_latency_samples,
    missing_connection_signal_reason: default_missing_connection_signal_reason,
    missing_unfinished_runs_reason: default_missing_unfinished_runs_reason,
    workload_window_start_is_exact_reset: false,
    #[cfg(feature = "telemetry")]
    wait_report_scope_and_source,
    strips_bracketed_database_prefix: false,
    rounds_windowed_workload_to_intervals: false,
    statement_digests_reset_with_table_counters: false,
    per_node_index_usage_resets: false,
    counter_reset_basis: CounterResetBasis::ServerRestart,
    unknown_counter_start_key: |_| None,
    many_keys_phrase,
    bulk_insert_phrase: TextSpec { key: catalog_key!("provider.clickhouse.batch"), args: &[] },
    sequence_allocation_advice,
    deadlocks_keep_latest_only: false,
    unstable_query_guidance: UnstableQueryGuidance {
        verify_log_key: key!("check.unstable_query.verify.server_log"),
        storage_wait_key: key!("core.engines.clickhouse.inspect_query"),
        referenced_lock: ReferencedKeyLockKind::InspectQuery,
        query_store_waits_only: false,
        can_log_slow_waits: false,
        storage_comparison: StorageWaitComparison::None,
    },
    connection_churn_spec,
    failing_query_windowed_aborts_without_codes: false,
    replica_lag_kind: ReplicaLagKind::TransactionLogRedo,
    replica_table_write_counters_unavailable: false,
    storage_file_grouping: StorageFileGrouping::NamedFiles,
    connection_slot_uses_processes: None,
    session_wait_reports_lock_type: true,
    idle_in_transaction_prevention_advice: TextSpec {
        key: catalog_key!("core.engines.clickhouse.inspect_query"),
        args: &[],
    },
    reader_lock_rcsi_advice: None,
    numbers_query_store_plans: false,
    wait_log_category_meaning: TextSpec { key: catalog_key!("core.engines.clickhouse.waits"), args: &[] },
    wait_log_category_gist: TextSpec { key: catalog_key!("core.engines.clickhouse.waits"), args: &[] },
    explain_aggregate_run_variation: false,
    compilation_recheck_directive: None,
    retains_statement_family_entries: false,
    unqualified_monitoring_relations: &[],
};

#[cfg(feature = "telemetry")]
const ARCHIVE_PLACEHOLDERS: &[&str] = crate::source_id::archive_sources![
    crate::source_id::TABLES,
    crate::source_id::COLUMNS,
    crate::source_id::WORKLOAD,
];

pub(in crate::engines) static PROFILE: Profile = Profile {
    products: PRODUCTS,
    connection: &CONNECTION,
    plan: &PLAN,
    grammar: &GRAMMAR,
    wire_sql_syntax: "clickhouse",
    catalog: &CATALOG,
    capabilities: &CAPABILITIES,
    reporting: &REPORTING,
    #[cfg(feature = "telemetry")]
    archive_placeholder_sources: ARCHIVE_PLACEHOLDERS,
};

pub(super) fn validate_session_id(id: &str) -> crate::Result<()> {
    if !id.is_empty() && id.len() <= 256 && !id.chars().any(char::is_control) {
        Ok(())
    } else {
        Err(Error::invalid(t!("core.engines.clickhouse.query_id")))
    }
}

fn unused_index_advice(_: ServerPolicyInput<'_>, _: Option<&str>) -> String {
    t!("core.engines.clickhouse.sort_key")
}

fn change_setting(_: ServerPolicyInput<'_>, name: &str, value: &str) -> SettingChange {
    SettingChange { how: t!("core.engines.clickhouse.setting", name = name, value = value), sql: None }
}

fn refresh_statistics(_: &dyn Dialect, _: &str) -> Fix {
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

#[cfg(feature = "telemetry")]
fn wait_report_scope_and_source(_period: WaitPolicyPeriod<'_>, _attributed: bool) -> (crate::WaitScope, String) {
    (crate::WaitScope::Statements, t!("core.engines.clickhouse.waits"))
}

fn many_keys_phrase(_verb: &str) -> String {
    t!("provider.clickhouse.batch")
}

fn sequence_allocation_advice(_server: ServerPolicyInput<'_>) -> SequenceAllocationAdvice {
    SequenceAllocationAdvice::BatchInserts(t!("provider.clickhouse.batch"))
}

fn connection_churn_spec(_server: ServerPolicyInput<'_>) -> Option<ConnectionChurnSpec> {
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
fn classify_maintenance(tokens: &[SqlToken<'_>]) -> crate::Result<Option<MaintenanceKind>> {
    Ok((word(tokens, 0, "OPTIMIZE") && word(tokens, 1, "TABLE") && tokens.len() > 2)
        .then_some(MaintenanceKind::TableOptimize))
}

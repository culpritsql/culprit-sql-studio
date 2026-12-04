use crate::Ability;
#[cfg(feature = "telemetry")]
use crate::dialect::CreateIndexGrammar;
use crate::dialect::{
    Backslash, DashCommentRule, DoubleQuote, GrammarProfile, IdentifierQuote, PredicateCase, PreviewLimit,
    ReadSafetyProfile, SettingTextLiteral, SqlMode,
};
#[cfg(feature = "telemetry")]
use crate::dialect::{MaintenanceGrammar, MaintenanceKind, SqlToken};
use crate::engines::DateCastIndexUse;
use crate::engines::PlanCoverageWording;
use crate::engines::WriteRows;
use crate::engines::profile::validate_numeric_session_id;
use crate::engines::profile::{
    CapabilityProfile, CatalogProfile, ConnectValues, ConnectionProfile, EvidenceValues, PlanProfile, Profile,
    RefusalKeys, ReportingProfile, ServerPolicyInput, StatementMetricValues, default_missing_connection_signal_reason,
    default_missing_unfinished_runs_reason, no_storage_latency_samples,
};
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

use super::Sqlite;

pub(in crate::engines) static PRODUCTS: &[ProductDescriptor] = &[ProductDescriptor {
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
}];

pub(in crate::engines) static GRAMMAR: GrammarProfile = GrammarProfile {
    strict_identifier_quote: IdentifierQuote::DoubleQuoteDoubling,
    modes: &[
        SqlMode { backslash: Backslash::Literal, double_quote: DoubleQuote::Identifier },
        SqlMode { backslash: Backslash::Literal, double_quote: DoubleQuote::String },
    ],
    default_double_quote: DoubleQuote::Identifier,
    default_string_backslash_escapes: false,
    ansi_quotes_sql_mode: false,
    accept_bracket_identifiers: true,
    accept_backtick_identifiers: true,
    unambiguous_double_quoted_identifiers: true,
    backtick_identifier_backslash_escapes: false,
    double_quoted_identifier_backslash_escapes: false,
    reject_identifier_backslashes_for_catalog_lookup: false,
    lowercase_bare_catalog_identifiers: false,
    catalog_identifier_case_may_be_ambiguous: true,
    statement_word_extra_continue: b"@#",
    predicate_case: PredicateCase::FoldAll,
    bare_predicate_keywords: &[],
    reserved_identifiers: &[],
    dollar_quote: crate::dialect::DollarQuote::Disabled,
    unicode_quotes: None,
    parenthesized_parameter_prefixes: b"$:@#",
    e_prefixed_string_escapes: false,
    escape_string_continuation_space: b"",
    hash_line_comment: crate::dialect::HashLineComment::Disabled,
    slash_line_comments: false,
    line_comment_end: crate::dialect::LineCommentEnd::Lf,
    read_dash_comment: DashCommentRule::Always,
    span_dash_comment: DashCommentRule::Always,
    // The bundled tokenizer's CC_SLASH stops at the first closing delimiter.
    nested_block_comments: false,
    executable_comments: false,
    unclosed_quote_after_separator_is_error: false,
    fingerprint_named_parameters: b":@$",
    fingerprint_dollar_number_parameters: true,
    fingerprint_fold_unary_sign: true,
    fingerprint_interval_unit_prefix: None,
    insert_format_has_raw_payload: false,
    setting_text_literal: SettingTextLiteral::DoubledQuote,
    preview_limit: PreviewLimit::TrailingLimit,
    limit_offset_comma: true,
    counter_update_last_insert_id: false,
    implicit_statement_boundary: None,
    #[cfg(feature = "telemetry")]
    maintenance: MaintenanceGrammar {
        classify_non_create: classify_maintenance,
        create_index: Some(CreateIndexGrammar {
            modifiers: &["UNIQUE"],
            or_replace: false,
            concurrently: false,
            if_not_exists: true,
            omitted_name: false,
            using_before_on: false,
            only_after_on: false,
        }),
    },
};

static READ_SAFETY: ReadSafetyProfile = ReadSafetyProfile {
    mutating_function: |_| false,
    read_starts: &["SELECT", "WITH", "VALUES", "EXPLAIN"],
    side_effect_functions: &["load_extension", "readfile", "writefile", "edit", "fts3_tokenizer"],
    side_effect_family: |_| false,
    deny_advisory_function_names: false,
    deny_explain_pragma: true,
    deny_next_value_for: true,
};

pub(in crate::engines) static CONNECTION: ConnectionProfile = ConnectionProfile {
    connection_options: &[],
    default_database: "main",
    system_databases: &[],
    default_port: None,
    connection_security: None,
    session_advice: |_| None,
    connect: ConnectValues {
        choice: "SQLite",
        file: true,
        ssh: false,
        example: "~/code/shop/db/production.sqlite3",
        accepts: key!("core.engines.sqlite.accepts"),
    },
    session_actions: &[],
    session_id_format: SessionIdFormat::NativeId,
    #[cfg(feature = "telemetry")]
    live_session_id: SessionIdFormat::display,
    validate_session_id: validate_numeric_session_id,
    waiting_state: "active",
    validates_statements_on_server: false,
    server_read_statements: &["SELECT"],
    entra_allowed_host_suffixes: &[],
    azure_database_label: "Azure SQL",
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
    coverage_wording: PlanCoverageWording {
        generic_override: Some(catalog_key!("insight.note.generic_sqlite")),
        regular: Some(|_| Some(catalog_key!("insight.note.sqlite"))),
    },
    deadlock_retry_detail: Some(TextSpec {
        key: catalog_key!("core.deadlock.fix.retry.detail_code"),
        args: &[("code", "SQLITE_BUSY")],
    }),
    deadlock_limitation: None,
    dialect: &Sqlite,
    table_dialects: &[],
    native_plan_extension: None,
    native_plan_save_label: key!("ui.plans.share.save_native"),
    native_plan_save_hint: key!("ui.plans.share.save_native_hint"),
    at_prefixed_compiled_parameters: false,
    primary_key_size_note: None,
    distributed_query_workers: false,
    plans_may_be_generic: false,
    plan_omits_filter_predicates: true,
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
    fk_type_affinity,
};

pub(in crate::engines) static CAPABILITIES: CapabilityProfile = CapabilityProfile {
    index_write_accounting: IndexWriteAccounting::Changes,
    uuid_storage: None,
    evidence_presentation: EvidenceValues {
        storage_about: key!("ui.beyond_time.storage.about"),
        storage_untimed: key!("ui.beyond_time.storage.untimed"),
        health_empty: key!("ui.health.empty_sqlite"),
        generic_plan_context: key!("ui.plan_surface.generic_sqlite"),
        statistics_freshness: StatisticsFreshness::Unavailable,
        statistics_absence_known: false,
        workload_windowed_by_default: false,
        deadlock_source: key!("ui.deadlocks.source.sqlite"),
        wait_history: key!("ui.waits_panel.no_history.sqlite"),
        deadlock_time_window: false,
        retained_actual_plans: false,
    },
    partition_tail: PartitionTail::Unsupported,
    constraint_validation: ConstraintValidation::Unsupported,
    cleanup_evidence: CleanupEvidence::FileLock,
    abilities: EngineAbilities {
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
    },
    estimated_plans_label: catalog_key!("core.engines.estimated_plans.explain_query_plan"),
    advisor_strips_database_prefix: false,
    foreign_key_requires_backing_index: false,
    requires_native_index_definition: false,
    online_index_ddl: OnlineIndexDdlKind::None,
    supports_vacuum_and_not_valid_constraints: false,
    refusals: &[
        (
            Ability::Sessions,
            RefusalKeys {
                message: catalog_key!("core.engines.sqlite.refusal.sessions"),
                hint: Some(catalog_key!("core.engines.sqlite.refusal.sessions_hint")),
            },
        ),
        (
            Ability::OperatorProgress,
            RefusalKeys {
                message: catalog_key!("core.engines.sqlite.refusal.sessions"),
                hint: Some(catalog_key!("core.engines.sqlite.refusal.sessions_hint")),
            },
        ),
        (
            Ability::Deadlocks,
            RefusalKeys {
                message: catalog_key!("core.engines.sqlite.refusal.deadlocks"),
                hint: Some(catalog_key!("core.engines.sqlite.refusal.deadlocks_hint")),
            },
        ),
        (
            Ability::WaitSample,
            RefusalKeys {
                message: catalog_key!("core.engines.sqlite.refusal.wait_sample"),
                hint: Some(catalog_key!("core.engines.sqlite.refusal.wait_sample_hint")),
            },
        ),
        (
            Ability::MeasuresRuns,
            RefusalKeys {
                message: catalog_key!("core.engines.sqlite.refusal.plans"),
                hint: Some(catalog_key!("core.engines.sqlite.refusal.plans_hint")),
            },
        ),
        (
            Ability::LastActualPlan,
            RefusalKeys {
                message: catalog_key!("core.engines.sqlite.refusal.plans"),
                hint: Some(catalog_key!("core.engines.sqlite.refusal.plans_hint")),
            },
        ),
        (
            Ability::PlanEstimates,
            RefusalKeys {
                message: catalog_key!("core.engines.sqlite.refusal.plans"),
                hint: Some(catalog_key!("core.engines.sqlite.refusal.plans_hint")),
            },
        ),
        (
            Ability::Writes,
            RefusalKeys {
                message: catalog_key!("core.engines.sqlite.refusal.writes"),
                hint: Some(catalog_key!("core.engines.sqlite.refusal.writes_hint")),
            },
        ),
        (
            Ability::Periods,
            RefusalKeys {
                message: catalog_key!("core.engines.sqlite.refusal.periods"),
                hint: Some(catalog_key!("core.engines.sqlite.refusal.periods_hint")),
            },
        ),
        (Ability::SignIn, RefusalKeys { message: catalog_key!("core.engines.sqlite.refusal.sign_in"), hint: None }),
    ],
    refusal_fallback: RefusalKeys { message: catalog_key!("core.engines.refusal.cant"), hint: None },
    check_support: CheckSupport {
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
    },
    preserves_generated_index_name_case: false,
    requires_sharding_for_index_catalog: false,
    counts_per_index_writes: false,
    foreign_keys_opt_in_per_connection: true,
    enforces_integer_column_bounds: false,
    tracks_heap_hot_updates: false,
    compresses_large_values_out_of_line: false,
    character_types_share_fk_text_family: false,
};

pub(in crate::engines) static REPORTING: ReportingProfile = ReportingProfile {
    unavailable_wait_categories: None,
    query_family_grouping: None,
    lock_history,
    integrity_history_note: None,
    statement_metrics: StatementMetricValues {
        planning: PlanningStep::Planning,
        planning_label: key!("core.engines.planning.planning"),
        planning_setting: None,
        compilation_history: false,
        reads: ReadUnit::Pages,
        reads_label: key!("common.metric.pages_read_per_run"),
        write_rows: Some(WriteRows::Returned),
        write_rows_label: Some(TextSpec { key: catalog_key!("common.metric.rows_returned_per_run"), args: &[] }),
        lock_time: false,
        log: WriteLog::TransactionLog,
        log_name: key!("core.engines.log.transaction_log"),
        log_label: key!("core.engines.log_written.transaction_log"),
        missing_costs_note: None,
        errors_note: None,
        runtime_note: key!("core.engines.sqlite.runtime_note"),
        runtime_histogram_note: None,
        runtime_cache_note: None,
    },
    wait_sampling: None,
    signal_scope: |_, _| MeasurementScope::Database,
    #[cfg(feature = "telemetry")]
    scoped_signal_label: |_, _| None,
    page_size_kb: None,
    limitation_keys: &[
        catalog_key!("core.engines.sqlite.limitation.connections"),
        catalog_key!("core.engines.sqlite.limitation.library"),
        catalog_key!("core.engines.sqlite.limitation.access_paths"),
        catalog_key!("core.engines.sqlite.limitation.wal"),
    ],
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
    bulk_insert_phrase: TextSpec { key: catalog_key!("queries.bulk_insert.sqlite"), args: &[] },
    sequence_allocation_advice,
    deadlocks_keep_latest_only: false,
    unstable_query_guidance: UnstableQueryGuidance {
        verify_log_key: key!("check.unstable_query.verify.server_log"),
        storage_wait_key: key!("check.unstable_query.wait.storage_commit"),
        referenced_lock: ReferencedKeyLockKind::Shared,
        query_store_waits_only: false,
        can_log_slow_waits: false,
        storage_comparison: StorageWaitComparison::LogAndStorage,
    },
    connection_churn_spec,
    failing_query_windowed_aborts_without_codes: false,
    replica_lag_kind: ReplicaLagKind::TransactionLogRedo,
    replica_table_write_counters_unavailable: false,
    storage_file_grouping: StorageFileGrouping::NamedFiles,
    connection_slot_uses_processes: None,
    session_wait_reports_lock_type: true,
    idle_in_transaction_prevention_advice: TextSpec {
        key: catalog_key!("core.blocking.advice.prevent.sqlite"),
        args: &[],
    },
    reader_lock_rcsi_advice: None,
    numbers_query_store_plans: false,
    wait_log_category_meaning: TextSpec { key: catalog_key!("core.waits.category.log.meaning.sqlite"), args: &[] },
    wait_log_category_gist: TextSpec { key: catalog_key!("core.waits.category.log.gist.sqlite"), args: &[] },
    explain_aggregate_run_variation: false,
    compilation_recheck_directive: None,
    retains_statement_family_entries: false,
    unqualified_monitoring_relations: &[],
};

#[cfg(feature = "telemetry")]
const ARCHIVE_PLACEHOLDERS: &[&str] = crate::source_id::archive_sources![
    crate::source_id::CATALOG,
    crate::source_id::STATISTICS,
    crate::source_id::SIZES,
    crate::source_id::SETTINGS,
    crate::source_id::WAL_FILE,
];

pub(in crate::engines) static PROFILE: Profile = Profile {
    products: PRODUCTS,
    connection: &CONNECTION,
    plan: &PLAN,
    grammar: &GRAMMAR,
    wire_sql_syntax: "sqlite",
    catalog: &CATALOG,
    capabilities: &CAPABILITIES,
    reporting: &REPORTING,
    #[cfg(feature = "telemetry")]
    archive_placeholder_sources: ARCHIVE_PLACEHOLDERS,
};

fn unused_index_advice(_server: ServerPolicyInput<'_>, _table_kind: Option<&str>) -> String {
    t!("core.engines.sqlite.unused_index")
}

fn change_setting(_server: ServerPolicyInput<'_>, name: &str, value: &str) -> SettingChange {
    SettingChange {
        how: t!("core.engines.sqlite.change_setting", name = name, value = value),
        sql: Some(format!("PRAGMA {name} = {value};")),
    }
}

fn refresh_statistics(dialect: &dyn Dialect, target: &str) -> Fix {
    Fix {
        summary: t!("core.engines.sqlite.refresh_statistics.summary"),
        sql: dialect.refresh_statistics(target),
        cost: Some(t!("core.engines.sqlite.refresh_statistics.cost")),
    }
}

fn index_advice_sources(_server: ServerPolicyInput<'_>, has_workload: bool) -> Option<String> {
    Some(if has_workload {
        t!("core.engines.sqlite.index_advice_sources.logged")
    } else {
        t!("core.engines.sqlite.index_advice_sources.no_history")
    })
}

fn fk_type_affinity(lower_trimmed: &str) -> Option<&'static str> {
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

fn lock_history(_server: ServerPolicyInput<'_>) -> LockHistory {
    LockHistory {
        capture: LockCapture::Existing(key!("support.lock_holder.sqlite")),
        label: key!("support.lock_holder.log.sqlite"),
    }
}

fn wait_not_per_statement(_server: ServerPolicyInput<'_>, _category: &str) -> String {
    t!("core.engines.sqlite.wait_not_per_statement")
}

#[cfg(feature = "telemetry")]
fn wait_report_scope_and_source(_period: WaitPolicyPeriod<'_>, _attributed: bool) -> (crate::WaitScope, String) {
    (crate::WaitScope::SinceStartup, t!("view.waits.source.sqlite"))
}

fn many_keys_phrase(verb: &str) -> String {
    t!("queries.many_keys.mysql", verb = verb)
}

fn sequence_allocation_advice(_server: ServerPolicyInput<'_>) -> SequenceAllocationAdvice {
    SequenceAllocationAdvice::CounterSequence(t!("check.chatty_query.sequence.sqlite"))
}

fn connection_churn_spec(_server: ServerPolicyInput<'_>) -> Option<ConnectionChurnSpec> {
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
fn classify_maintenance(tokens: &[SqlToken<'_>]) -> crate::Result<Option<MaintenanceKind>> {
    Ok(if word(tokens, 0, "REINDEX") {
        Some(MaintenanceKind::IndexReindex)
    } else if word(tokens, 0, "VACUUM") {
        Some(MaintenanceKind::Vacuum)
    } else if word(tokens, 0, "ANALYZE") {
        Some(MaintenanceKind::Statistics)
    } else {
        None
    })
}

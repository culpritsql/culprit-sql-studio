//! Portable YugabyteDB profile and plan policy.

use crate::dialect::{RESERVED_IDENTIFIERS, Yugabyte};
use culprit_model::{
    Ability, CapabilityProfile, CatalogProfile, CheckSupport, CleanupEvidence, ConnectValues, ConnectionChurnDetail,
    ConnectionChurnFix, ConnectionChurnSpec, ConnectionProfile, ConstraintValidation, CounterResetBasis,
    DateCastIndexUse, Dialect, EngineAbilities, EvidenceValues, Fix, GrammarProfile, IndexWriteAccounting, LockCapture,
    LockHistory, PartitionTail, PlanCatalogNumbers, PlanCostInput, PlanCoverageWording, PlanPolicy, PlanProfile,
    PlanningStep, ProductDescriptor, Profile, QueryFamilyGrouping, ReadSafetyProfile, ReadUnit, ReferencedKeyLockKind,
    RefusalKeys, ReplicaLagKind, ReportingProfile, ServerPolicyInput, SessionAction, SessionIdFormat, SettingChange,
    StatementMetricValues, StatisticsFreshness, StorageFileGrouping, StorageWaitComparison, TextSpec,
    UnstableQueryGuidance, UuidStorage, WaitSampling, WriteLog, WriteRows, catalog_key,
    dialect::{
        Backslash::{Escapes, Literal},
        DashCommentRule,
        DoubleQuote::Identifier,
        IdentifierQuote, PredicateCase, PreviewLimit, SettingTextLiteral, SqlMode,
    },
    key, t,
};
#[cfg(feature = "native-profile")]
use culprit_model::{CreateIndexGrammar, MaintenanceGrammar, WaitPolicyPeriod, profile};
use culprit_model::{i18n::Message, message};
use culprit_postgres_family_portable as family;

pub(crate) static PRODUCTS: &[ProductDescriptor] = &[ProductDescriptor {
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
}];

const SYSTEM_DATABASES: &[&str] = &[];
const READ_UNIT: ReadUnit = ReadUnit::Pages;
const READ_PER_RUN_KEY: &str = key!("common.metric.pages_read_per_run");
const PRESERVES_INDEX_NAME_CASE: bool = false;
const REQUIRES_SHARDING_FOR_INDEX_CATALOG: bool = true;

fn matches_yugabyte_driver(driver: &str) -> bool {
    driver.split(|c: char| !c.is_ascii_alphanumeric()).any(|part| part == "ysql" || part.starts_with("yugabyte"))
}

fn is_public_yugabyte_progress_wait(wait: &str) -> bool {
    if family::is_public_progress_wait(wait) {
        return true;
    }
    let Some((kind, event)) = wait.split_once(": ") else {
        return false;
    };
    matches!(kind, "YBC" | "CatalogRead" | "TabletServerWait" | "Rpc") && family::is_pascal_wait_event(event)
}

fn is_public_yugabyte_progress_phase(phase: &str) -> bool {
    let head = phase.split(" · ").next().unwrap_or(phase);
    let valid_head = family::is_public_maintenance_phase(head)
        || matches!(
            head,
            "COPY FROM FILE: IN PROGRESS"
                | "COPY FROM PROGRAM: IN PROGRESS"
                | "COPY FROM PIPE: IN PROGRESS"
                | "COPY FROM CALLBACK: IN PROGRESS"
                | "COPY TO FILE: IN PROGRESS"
                | "COPY TO PROGRAM: IN PROGRESS"
                | "COPY TO PIPE: IN PROGRESS"
                | "COPY TO CALLBACK: IN PROGRESS"
                | "COPY FROM : IN PROGRESS"
                | "COPY TO : IN PROGRESS"
        );
    valid_head && phase.split(" · ").skip(1).all(is_public_yugabyte_phase_count)
}

#[cfg(feature = "native-profile")]
fn is_public_yugabyte_phase_count(segment: &str) -> bool {
    [
        catalog_key!("provider.yugabyte.progress.rows_processed"),
        catalog_key!("provider.yugabyte.progress.rows_estimated"),
        catalog_key!("provider.yugabyte.progress.copy_rows"),
        catalog_key!("provider.yugabyte.progress.copy_bytes"),
        catalog_key!("provider.yugabyte.progress.copy_file"),
    ]
    .iter()
    .any(|&key| culprit_model::i18n::matches_catalog_phrase(key, segment))
}

#[cfg(not(feature = "native-profile"))]
fn is_public_yugabyte_phase_count(_: &str) -> bool {
    false
}

pub(crate) static CONNECTION: ConnectionProfile = ConnectionProfile {
    display: culprit_model::profile::ConnectionDisplay {
        public_editions: &[],
        compatibility_label: Some("YSQL PostgreSQL"),
        check_family: None,
        saved_product: None,
        external_history_hint: None,
        url_schemes: &["yugabyte:", "ysql:", "jdbc:yugabytedb:"],
        semicolon_jdbc_schemes: &[],
        jtds_jdbc_schemes: &[],
        supports_libpq_properties: false,
        supports_ado_server_properties: false,
        ado_host_keyword_selects_engine: false,
        compatible_wire_engines: &["postgres"],
        inferred_host_suffixes: &[],
        inferred_host_tokens: &[],
        passwordless_cloud_host_promotes_to_entra: false,
        ads_default_provider: false,
        ads_providers: &["YSQL", "YUGABYTE", "YUGABYTEDB"],
        dbeaver_matches_driver: matches_yugabyte_driver,
        datagrip_matches_driver: matches_yugabyte_driver,
        parse_server_endpoint: None,
    },
    selection_aliases: crate::ALIASES,
    connection_options: &[],
    ignored_connection_options: family::IGNORED_CONNECTION_OPTIONS,
    default_database: "yugabyte",
    system_databases: SYSTEM_DATABASES,
    default_port: Some(5433),
    connection_security: Some(family::TLS),
    session_advice: family::session_reset_advice,
    connect: ConnectValues {
        choice: "YugabyteDB",
        file: None,
        ssh: true,
        example: "yugabyte://yugabyte@db.example.com:5433/yugabyte",
        accepts: key!("core.engines.yugabyte.accepts"),
    },
    session_actions: &[SessionAction::Cancel, SessionAction::Terminate],
    session_id_format: SessionIdFormat::NativeIdAndGeneration,
    validate_session_id,
    validate_session_generation: Some(|_, generation, _, _| culprit_model::time::is_canonical_utc_instant(generation)),
    waiting_state: "active",
    validates_statements_on_server: false,
    server_read_statements: &["SELECT"],
    #[cfg(feature = "native-profile")]
    authentication: Some(&culprit_model::profile::ConnectionAuthentication {
        password_supported: true,
        none_supported: true,
        aws_iam_token_supported: false,
        aws_iam_token_refusal: None,
        aws_iam_connection_refusal: Some(culprit_model::catalog_key!("engine.connection.iam_not_yugabyte")),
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
    azure_database_label: "YugabyteDB on Azure",
    #[cfg(feature = "native-profile")]
    cloud_discovery: Some(&culprit_model::profile::CloudDiscovery {
        azure: Err(culprit_model::catalog_key!("engine.connection.yugabyte_not_azure")),
        rds: Err(culprit_model::catalog_key!("engine.connection.yugabyte_not_rds")),
    }),
    #[cfg(not(feature = "native-profile"))]
    cloud_discovery: None,
    read_safety: &READ_SAFETY,
};

pub(crate) static PLAN: PlanProfile = PlanProfile {
    system_relation: |_, schema, _| schema.is_some_and(family::is_catalog_schema),
    catalog_numbers: PlanCatalogNumbers { logical_table_row_estimates: true, parallel_settings: None },
    plan_work_threshold,
    infer_unqualified_catalog_objects: false,
    date_cast_index_use: DateCastIndexUse::TreatAsWrapped,
    parallel_worker_rows: None,
    leading_wildcard_advice: Some(culprit_model::LeadingWildcardAdvice::text(leading_wildcard_wording)),
    plan_export_flavor_labels: &[],
    coverage_wording: PlanCoverageWording {
        generic_override: None,
        regular: Some(|input| {
            Some(if input.observed_actuals {
                catalog_key!("insight.note.yugabyte_actual")
            } else {
                catalog_key!("insight.note.yugabyte_estimated")
            })
        }),
    },
    non_sargable_advice,
    statistics_advice: Some(statistics_advice),
    spill_advice: Some(culprit_model::PlanSpillAdvice::PerOperatorMemory),
    query_work: &family::QUERY_WORK,
    unsupported_format: Some(family::unsupported_explain_format),
    deadlock_retry_detail: Some(family::DEADLOCK_RETRY_DETAIL),
    deadlock_limitation: Some(TextSpec { key: catalog_key!("core.engines.yugabyte.deadlocks"), args: &[] }),
    keeps_deadlock_collection_sentence: |_| false,
    dialect: &Yugabyte,
    parent_advice_kinds: &[],
    table_dialects: &[],
    native_plan_extension: None,
    native_plan_save_label: key!("ui.plans.share.save_native"),
    native_plan_save_hint: key!("ui.plans.share.save_native_hint"),
    at_prefixed_compiled_parameters: false,
    primary_key_size_note: Some(key!("ui.indexes.yugabyte_pk_size")),
    distributed_query_workers: false,
    plans_may_be_generic: false,
    plan_omits_filter_predicates: false,
    supports_plan_trigger_timings: false,
    deadlock_key_lookup_uses_rcsi: false,
    deadlock_write_lock_hint_sql: "SELECT … FROM … WHERE … FOR UPDATE;",
    has_uncosted_plan_sort_and_temp_steps: false,
    supports_memory_grant_feedback: false,
    nested_loop_conditions_support_cross_join_inference: true,
    redact_database_qualifiers: false,
    preserve_subplan_references: true,
    redact_function_to_two_parts: false,
    redact_parameter_type: None,
    xml_plan_redaction: None,
    plan_operators: family::plan::redaction::OPERATORS,
    plan_text_labels: family::plan::redaction::TEXT_LABELS,
    plan_text_measures: family::plan::redaction::TEXT_MEASURES,
    plan_trailing_metric_keys: family::plan::redaction::TRAILING_METRIC_KEYS,
    plan_json_keys: family::plan::redaction::JSON_KEYS,
    plan_json_enums: family::plan::redaction::JSON_ENUMS,
    plan_prop_keys: family::plan::redaction::PROP_KEYS,
    plan_prop_enums: family::plan::redaction::PROP_ENUMS,
    plan_fact_enums: family::plan::redaction::FACT_ENUMS,
    plan_fact_catalog_keys: family::plan::redaction::YUGABYTE_FACT_CATALOG_KEYS,
    plan_ident_keep_parts: 2,
    plan_text_syntax: culprit_model::plan::plan_redaction_codes::TEXT_SYNTAX_COSTED_TREE,
    plan_sensitive_operators: &[],
    plan_synthetic_targets: &[],
    plan_table_operators: &[],
    plan_safe_descriptions: &[],
    plan_object_labels: family::plan::redaction::OBJECT_LABELS,
};

pub(crate) static GRAMMAR: GrammarProfile = GrammarProfile {
    editor_batch_word: None,
    editor_configuration_section: None,
    strict_identifier_quote: IdentifierQuote::DoubleQuoteDoubling,
    modes: &[
        SqlMode { backslash: Escapes, double_quote: Identifier },
        SqlMode { backslash: Literal, double_quote: Identifier },
    ],
    default_double_quote: Identifier,
    default_string_backslash_escapes: false,
    ansi_quotes_sql_mode: false,
    accept_bracket_identifiers: false,
    accept_backtick_identifiers: false,
    unambiguous_double_quoted_identifiers: true,
    backtick_identifier_backslash_escapes: false,
    double_quoted_identifier_backslash_escapes: false,
    reject_identifier_backslashes_for_catalog_lookup: false,
    lowercase_bare_catalog_identifiers: true,
    catalog_identifier_case_may_be_ambiguous: false,
    statement_word_extra_continue: b"",
    predicate_case: PredicateCase::FoldAll,
    bare_predicate_keywords: &[],
    reserved_identifiers: RESERVED_IDENTIFIERS,
    // YugabyteDB keeps PostgreSQL's rule: a letter or `_`, then letters, digits, `_` or `$`.
    regular_identifier: culprit_model::dialect::RegularIdentifier {
        start: culprit_model::dialect::IdentifierChars { letters: true, digits: false, extra: b"_" },
        rest: culprit_model::dialect::IdentifierChars { letters: true, digits: true, extra: b"_$" },
    },
    dollar_quote: culprit_model::dialect::DollarQuote::IdentifierTag,
    as_dollar_routine_bodies: false,
    unicode_quotes: None,
    parenthesized_parameter_prefixes: b"",
    e_prefixed_string_escapes: true,
    escape_string_continuation_space: b" \t\x0b\x0c",
    hash_line_comment: culprit_model::dialect::HashLineComment::Disabled,
    slash_line_comments: false,
    line_comment_end: culprit_model::dialect::LineCommentEnd::CrOrLf,
    read_dash_comment: DashCommentRule::Always,
    span_dash_comment: DashCommentRule::Always,
    nested_block_comments: true,
    executable_comments: false,
    unclosed_quote_after_separator_is_error: false,
    fingerprint_named_parameters: b"",
    fingerprint_dollar_number_parameters: true,
    fingerprint_fold_unary_sign: true,
    fingerprint_interval_unit_prefix: None,
    insert_format_has_raw_payload: false,
    setting_text_literal: SettingTextLiteral::EscapePrefixRejectNul,
    preview_limit: PreviewLimit::TrailingLimit,
    limit_offset_comma: false,
    counter_return: Some(culprit_model::dialect::CounterReturn::Projection {
        clause: "RETURNING",
        updated_row: None,
        add_assignment: false,
    }),
    implicit_statement_boundary: None,
    #[cfg(feature = "native-profile")]
    maintenance: Some(&MaintenanceGrammar {
        classify_non_create: family::classify_maintenance,
        create_index: Some(CreateIndexGrammar {
            modifiers: &["UNIQUE"],
            or_replace: false,
            concurrently: true,
            if_not_exists: true,
            omitted_name: true,
            using_before_on: false,
            only_after_on: true,
        }),
    }),
    #[cfg(not(feature = "native-profile"))]
    maintenance: None,
    redact_template_leads: family::REDACT_TEMPLATE_LEADS,
    redact_ddl_modifiers: family::REDACT_DDL_MODIFIERS,
    redact_parameter_header: false,
    redact_explain_forms: family::REDACT_EXPLAIN_FORMS,
    redact_explain_paren_options: family::REDACT_EXPLAIN_PAREN_OPTIONS,
    redact_known_non_template_leads: family::REDACT_KNOWN_NON_TEMPLATE_LEADS,
    redact_batch_terminator: None,
    redact_implicit_boundary_words: &[],
    redact_implicit_boundary_exceptions: &[],
    redact_cut_clauses: family::REDACT_CUT_CLAUSES,
    redact_external_relation_functions: family::REDACT_EXTERNAL_RELATION_FUNCTIONS,
    redact_parameter_markers: family::REDACT_PARAMETER_MARKERS,
    redact_pattern_operators: family::REDACT_PATTERN_OPERATORS,
    two_part_relation_leads_with_database: false,
    redact_two_part_builtin_qualifiers: &[],
    compilation_recheck_directive: None,
};

pub(crate) static READ_SAFETY: ReadSafetyProfile = ReadSafetyProfile {
    mutating_function,
    read_starts: family::READ_STARTS,
    side_effect_functions: family::SIDE_EFFECT_FUNCTIONS,
    side_effect_family: family::side_effect_family,
    deny_advisory_function_names: true,
    deny_explain_pragma: false,
    deny_next_value_for: false,
};

pub(crate) static CATALOG: CatalogProfile = CatalogProfile {
    tables_dataset_proves_statistics_coverage: true,
    inactive_index_state: family::inactive_index_state,
    hide_index: family::hide_index,
    unused_index_advice,
    change_setting,
    public_setting_states: &[
        "auto",
        "all",
        "top",
        "none",
        "default",
        "change",
        "block_based_sampling",
        "database",
        "detect_by_peeking",
        "fatal",
        "json",
        "legacy_mode",
        "read committed",
        "simple_clock_lru",
        "strict",
        "force_generic_plan",
        "force_custom_plan",
    ],
    default_setting_values: &[],
    database_setting,
    supports_online_rebuild: family::supports_online_rebuild,
    refresh_statistics,
    index_advice_sources,
    metadata_only_type_widening: family::metadata_only_type_widening,
    force_plan_sql: family::force_plan_sql,
    is_large_value_column_type: family::is_large_value_column_type,
    #[cfg(feature = "native-profile")]
    table_ddl: Some(&culprit_model::profile::TableDdlProfile {
        table_ddl_generated_column_clauses,
        index_clustering_keywords: ["", ""],
    }),
    #[cfg(not(feature = "native-profile"))]
    table_ddl: None,
    fk_type_affinity: family::fk_type_affinity,
};

pub(crate) static CAPABILITIES: CapabilityProfile = CapabilityProfile {
    query_log_status: None,
    index_write_accounting: IndexWriteAccounting::Changes,
    uuid_storage: Some(UuidStorage { data_type: "uuid", cost_context: "yugabyte" }),
    evidence_presentation: EvidenceValues {
        storage_about: key!("ui.beyond_time.storage.about"),
        storage_untimed: key!("ui.beyond_time.storage.untimed"),
        health_empty: key!("ui.health.empty_hint"),
        generic_plan_context: key!("ui.plan_surface.generic_settings"),
        statistics_freshness: StatisticsFreshness::Unavailable,
        statistics_absence_known: false,
        workload_windowed_by_default: false,
        deadlock_source: key!("ui.deadlocks.source.yugabyte"),
        wait_history: key!("ui.waits_panel.no_history.yugabyte"),
        deadlock_time_window: false,
        retained_actual_plans: false,
    },
    partition_tail: PartitionTail::FromCatalog,
    constraint_validation: ConstraintValidation::Deferred,
    cleanup_evidence: CleanupEvidence::Unavailable,
    abilities: EngineAbilities {
        sessions: true,
        wait_sample: true,
        deadlocks: false,
        measures_runs: true,
        plan_estimates: true,
        writes: true,
        periods: true,
        last_actual_plan: false,
        operator_progress: false,
        sign_in: true,
    },
    capability_labels: family::CAPABILITY_LABELS,
    estimated_plans_label: catalog_key!("core.engines.estimated_plans.explain"),
    advisor_strips_database_prefix: false,
    foreign_key_requires_backing_index: false,
    requires_native_index_definition: true,
    supports_vacuum_and_not_valid_constraints: false,
    refusals: &[
        (
            Ability::Deadlocks,
            RefusalKeys {
                message: catalog_key!("core.engines.yugabyte.deadlocks"),
                hint: Some(catalog_key!("core.engines.yugabyte.refusal.deadlocks_hint")),
            },
        ),
        (
            Ability::LastActualPlan,
            RefusalKeys {
                message: catalog_key!("core.engines.yugabyte.refusal.last_actual_plan"),
                hint: Some(catalog_key!("core.engines.yugabyte.refusal.last_actual_plan_hint")),
            },
        ),
        (
            Ability::OperatorProgress,
            RefusalKeys {
                message: catalog_key!("core.engines.yugabyte.refusal.operator_progress"),
                hint: Some(catalog_key!("core.engines.yugabyte.refusal.operator_progress_hint")),
            },
        ),
    ],
    refusal_fallback: RefusalKeys { message: catalog_key!("core.engines.yugabyte.refusal.other"), hint: None },
    check_support: CheckSupport {
        deadlocks: false,
        over_indexed: false,
        index_usage: true,
        filtered_scan: true,
        scan_heavy: false,
        duplicate_index: true,
        unindexed_foreign_key: true,
        plan_insights: true,
        repeated_request: true,
        stale_stats: false,
        config: false,
        server_posture: false,
        network_posture: true,
        backup_posture: true,
        operational_signals: false,
        chatty_query: true,
        plan_warnings: true,
        regression: true,
        big_result: true,
        failing_query: false,
        large_rows: false,
        log_volume: false,
        planning_time: false,
    },
    preserves_generated_index_name_case: PRESERVES_INDEX_NAME_CASE,
    requires_sharding_for_index_catalog: REQUIRES_SHARDING_FOR_INDEX_CATALOG,
    counts_per_index_writes: false,
    foreign_keys_opt_in_per_connection: false,
    enforces_integer_column_bounds: true,
    tracks_heap_hot_updates: false,
    compresses_large_values_out_of_line: false,
    character_types_share_fk_text_family: true,
};

#[cfg(feature = "native-profile")]
static CONSTRAINT_GUIDANCE: culprit_model::profile::ConstraintGuidance = culprit_model::profile::ConstraintGuidance {
    server_planner_setting: None,
    title: catalog_key!("check.untrusted_constraint.title.deferred"),
    title_many: catalog_key!("check.untrusted_constraint.title.deferred_many"),
    summary: |_| catalog_key!("check.untrusted_constraint.summary.deferred"),
    fix: catalog_key!("check.untrusted_constraint.fix.validate_ysql"),
    cost: catalog_key!("check.untrusted_constraint.fix.cost_ysql"),
};

pub(crate) static REPORTING: ReportingProfile = ReportingProfile {
    unavailable_wait_categories: None,
    query_family_grouping: Some(QueryFamilyGrouping::NormalizedValueLists),
    lock_history,
    integrity_history_note: None,
    statement_metrics: StatementMetricValues {
        planning: PlanningStep::Planning,
        planning_label: key!("core.engines.planning.planning"),
        planning_setting: Some("pg_stat_statements.track_planning"),
        compilation_history: false,
        reads: READ_UNIT,
        reads_label: READ_PER_RUN_KEY,
        write_rows: Some(WriteRows::Changed),
        write_rows_label: Some(TextSpec { key: catalog_key!("core.engines.write_rows.changed"), args: &[] }),
        lock_time: false,
        log: WriteLog::TransactionLog,
        log_name: key!("core.engines.log.transaction_log"),
        log_label: key!("core.engines.log_written.transaction_log"),
        missing_costs_note: Some(key!("core.engines.pg_stat_statements.missing_costs_note")),
        errors_note: None,
        runtime_note: key!("core.engines.yugabyte.runtime_note"),
        runtime_histogram_note: None,
        runtime_cache_note: None,
    },
    wait_sampling: Some(WaitSampling::Sessions),
    signal_scope,
    #[cfg(feature = "native-profile")]
    native_readings: Some(&culprit_model::profile::NativeReadingPresentation {
        signal_rules: &[
            culprit_model::resources::SignalRule::SESSION_LENGTH,
            culprit_model::resources::SignalRule::SESSIONS_ABANDONED,
            culprit_model::resources::SignalRule::NEW_CONNECTIONS,
        ],
        constraints: Some(&CONSTRAINT_GUIDANCE),
        scoped_signal_label: family::scoped_signal_label,
        storage_file_label: profile::storage_file_name,
        wait_report_scope_and_source,
        missing_storage_latency_reason: profile::no_storage_latency_samples,
        missing_connection_signal_reason: profile::default_missing_connection_signal_reason,
        missing_unfinished_runs_reason: profile::default_missing_unfinished_runs_reason,
        retained_interval_coverage: culprit_model::profile::no_retained_interval_coverage,
        retained_interval_incomplete: culprit_model::profile::no_retained_interval_incomplete,
        retained_interval_plan_switch: culprit_model::profile::no_retained_interval_plan_switch,
    }),
    #[cfg(not(feature = "native-profile"))]
    native_readings: None,
    page_size_kb: None,
    limitation_keys: &[
        catalog_key!("core.engines.yugabyte.limitation.storage"),
        catalog_key!("core.engines.yugabyte.limitation.nodes"),
        catalog_key!("core.engines.yugabyte.limitation.generic_plans"),
        catalog_key!("core.engines.yugabyte.limitation.sharding"),
    ],
    wait_not_per_statement,
    workload_window_start_is_exact_reset: false,
    strips_bracketed_database_prefix: false,
    rounds_windowed_workload_to_intervals: false,
    statement_digests_reset_with_table_counters: false,
    per_node_index_usage_resets: true,
    counter_reset_basis: CounterResetBasis::AlwaysResetTimestamp,
    counter_start_override,
    many_keys_phrase: family::many_keys_phrase,
    bulk_insert_phrase: family::BULK_INSERT_PHRASE,
    sequence_allocation_advice: family::sequence_allocation_advice,
    deadlocks_keep_latest_only: false,
    unstable_query_guidance: UnstableQueryGuidance {
        verify_log_key: key!("check.unstable_query.verify.server_log"),
        storage_wait_key: key!("check.unstable_query.wait.storage_commit"),
        referenced_lock: ReferencedKeyLockKind::KeyShare,
        query_store_waits_only: false,
        can_log_slow_waits: true,
        storage_comparison: StorageWaitComparison::LogAndStorage,
    },
    connection_churn_spec,
    replica_lag_kind: ReplicaLagKind::TransactionLogRedo,
    replica_table_write_counters_unavailable: false,
    storage_file_grouping: StorageFileGrouping::NamedFiles,
    connection_slot_uses_processes: None,
    session_wait_reports_lock_type: true,
    idle_in_transaction_prevention_advice: family::IDLE_IN_TRANSACTION_ADVICE,
    reader_lock_rcsi_advice: None,
    session_activity: culprit_model::profile::default_session_activity,
    blocking_lock_kind: family::classify_postgres_lock,
    is_lock_wait_type: family::is_postgres_lock_wait,
    is_reader_lock_wait: culprit_model::profile::blocking_codes::no_wait_match,
    wait_log_category_meaning: TextSpec { key: catalog_key!("core.waits.category.log.meaning.yugabyte"), args: &[] },
    wait_log_category_gist: TextSpec { key: catalog_key!("core.waits.category.log.gist.yugabyte"), args: &[] },
    explain_aggregate_run_variation: true,
    retains_statement_family_entries: true,
    monitoring: PLAN_POLICY.monitoring,
    session_states: family::SESSION_STATES,
    is_public_progress_phase: is_public_yugabyte_progress_phase,
    is_public_progress_phase_basis: culprit_model::profile::no_public_progress_text,
    is_public_progress_wait: is_public_yugabyte_progress_wait,
};

pub static PROFILE: Profile = Profile {
    id: &crate::ID,
    debug_name: "Yugabyte",
    products: PRODUCTS,
    connection: &CONNECTION,
    plan: &PLAN,
    grammar: &GRAMMAR,
    wire_sql_syntax: "postgres",
    catalog: &CATALOG,
    capabilities: &CAPABILITIES,
    reporting: &REPORTING,
};

pub static PLAN_POLICY: PlanPolicy = PlanPolicy {
    id: &crate::ID,
    plan: &PLAN,
    label: PRODUCTS[0].label,
    native_plan_extension: PLAN.native_plan_extension,
    preserves_generated_index_name_case: PRESERVES_INDEX_NAME_CASE,
    requires_sharding_for_index_catalog: REQUIRES_SHARDING_FOR_INDEX_CATALOG,
    grammar: &GRAMMAR,
    system_databases: SYSTEM_DATABASES,
    products: PRODUCTS,
    read_unit: READ_UNIT,
    read_per_run_key: READ_PER_RUN_KEY,
    monitoring: family::MONITORING,
};

fn plan_work_threshold(_: PlanCostInput<'_>) -> Option<f64> {
    None
}

fn unused_index_advice(_: ServerPolicyInput<'_>, _: Option<&str>) -> String {
    t!("core.engines.yugabyte.unused_index")
}

fn signal_scope(_: ServerPolicyInput<'_>, key: &str) -> culprit_model::MeasurementScope {
    if key == "oldest-transaction" {
        culprit_model::MeasurementScope::Database
    } else {
        culprit_model::MeasurementScope::Server
    }
}

fn lock_history(_: ServerPolicyInput<'_>) -> LockHistory {
    LockHistory {
        capture: LockCapture::Existing(key!("support.lock_holder.yugabyte")),
        label: key!("support.lock_holder.log.yugabyte"),
    }
}

fn wait_not_per_statement(_: ServerPolicyInput<'_>, _: &str) -> String {
    t!("core.engines.yugabyte.wait_not_per_statement")
}

fn index_advice_sources(_: ServerPolicyInput<'_>, has_workload: bool) -> Option<String> {
    Some(if has_workload {
        t!("core.engines.yugabyte.index_advice_sources.workload")
    } else {
        t!("core.engines.yugabyte.index_advice_sources.no_workload")
    })
}

fn connection_churn_spec(_: ServerPolicyInput<'_>) -> Option<ConnectionChurnSpec> {
    Some(ConnectionChurnSpec {
        min_per_second: 10.0,
        check_long_session_length: false,
        check_high_pooled_reuse: false,
        check_thread_cache: false,
        detail: ConnectionChurnDetail::Static(key!("check.connection_churn.detail.yugabyte")),
        fix: ConnectionChurnFix::Static(key!("check.connection_churn.fix.yugabyte")),
    })
}

fn change_setting(server: ServerPolicyInput<'_>, name: &str, value: &culprit_model::SettingValue<'_>) -> SettingChange {
    database_setting(server, name, value)
        .unwrap_or_else(|| SettingChange { how: t!("core.engines.yugabyte.change_setting", name = name), sql: None })
}

fn database_setting(
    server: ServerPolicyInput<'_>,
    name: &str,
    value: &culprit_model::SettingValue<'_>,
) -> Option<SettingChange> {
    let name = [
        "work_mem",
        "statement_timeout",
        "lock_timeout",
        "idle_in_transaction_session_timeout",
        "default_statistics_target",
    ]
    .into_iter()
    .find(|n| n.eq_ignore_ascii_case(name))?;
    use crate::advice_fragments as frag;
    let mut sql = frag::family::database_setting(server.database, name);
    sql.setting_value_quoted(value, &frag::ADVICE_SYNTAX).fragment(frag::family::SEMICOLON);
    Some(SettingChange { how: t!("core.engines.yugabyte.database_setting", name = name), sql: Some(sql.build()) })
}

fn refresh_statistics(dialect: &dyn Dialect, target: culprit_model::AdviceRelation<'_>) -> Fix {
    Fix {
        summary: t!("core.engines.yugabyte.refresh_statistics.summary"),
        sql: dialect.refresh_statistics_advice(target).map(Into::into),
        cost: Some(t!("core.engines.yugabyte.refresh_statistics.cost")),
    }
}

#[cfg(feature = "native-profile")]
fn wait_report_scope_and_source(_: WaitPolicyPeriod<'_>, _: bool) -> (culprit_model::WaitScope, String) {
    (culprit_model::WaitScope::Statements, t!("view.waits.source.yugabyte"))
}

#[cfg(feature = "native-profile")]
fn table_ddl_generated_column_clauses(_: bool, _: Option<&str>) -> Option<culprit_model::AdviceSql> {
    None
}

fn mutating_function(name: &str) -> bool {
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

fn counter_start_override(_: ServerPolicyInput<'_>) -> Option<culprit_model::CounterStartOverride> {
    Some(culprit_model::CounterStartOverride::WhenDurationUnknown(catalog_key!("support.since.cluster_nodes")))
}

/// Parse the node, physical backend and start time that together identify a direct YSQL session. The same parser
/// guards Workspace routing, provider operations and suggested SQL; a plain PID never identifies a cluster session.
pub fn session_target(session: &str) -> culprit_model::Result<(String, i32, String)> {
    let invalid = || culprit_model::Error::invalid(t!("core.engines.yugabyte.session_target"));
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

fn validate_session_id(session: &str) -> culprit_model::Result<()> {
    session_target(session).map(|_| ())
}

fn leading_wildcard_wording(_: bool, _: &str) -> Message {
    message!("insight.leading_wildcard.fix.yugabyte")
}

fn non_sargable_advice(input: culprit_model::NonSargableAdviceInput<'_>) -> Message {
    message!(
        "insight.non_sargable.fix.yugabyte",
        column = input.column,
        table = input.table,
        function = input.lowercase_function
    )
}

fn statistics_advice(input: culprit_model::StatisticsAdviceInput<'_>) -> (Message, Option<culprit_model::AdviceSql>) {
    (message!("insight.misestimate.fix.yugabyte", table = input.table_label()), input.refresh())
}

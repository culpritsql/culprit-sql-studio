//! A synthetic engine that supports every shared check. No production profile is installed.

use culprit_model::{
    CheckSupport, CleanupEvidence, ConnectionChurnDetail, ConnectionChurnFix, ConnectionChurnSpec,
    ConstraintValidation, CounterResetBasis, Dialect, Engine, EngineAbilities, EngineId, IndexState,
    IndexWriteAccounting, LockCapture, LockHistory, MeasurementScope, PartitionTail, PlanningStep, ProductDescriptor,
    Profile, QueryFamilyGrouping, ReadUnit, ReferencedKeyLockKind, ReplicaLagKind, Roster, SessionIdFormat,
    StatisticsFreshness, StorageFileGrouping, StorageWaitComparison, TextSpec, UnstableQueryGuidance, WriteLog,
    catalog_key,
    dialect::{
        Backslash, DashCommentRule, DoubleQuote, GrammarProfile, IdentifierQuote, MaintenanceGrammar, PredicateCase,
        PreviewLimit, ReadSafetyProfile, SettingTextLiteral, SqlMode,
    },
    i18n::CatalogKey,
    profile::{
        CapabilityProfile, CatalogProfile, ConnectValues, ConnectionProfile, ConstraintGuidance, DateCastIndexUse,
        EvidenceValues, PlanCoverageWording, PlanProfile, RefusalKeys, ReportingProfile, StatementMetricValues,
    },
};

pub const ID: EngineId = EngineId::from_static("fixture-owner");
const SHARDED_ID: EngineId = EngineId::from_static("fixture-sharded");
const PER_NODE_ID: EngineId = EngineId::from_static("fixture-per-node");
const QUALIFIED_ID: EngineId = EngineId::from_static("fixture-qualified");
const KEY_TEXT: &str = "core.engines.refusal.cant";
const FIXTURE_KEY: CatalogKey<'static> = catalog_key!("core.engines.refusal.cant");

pub fn engine() -> Engine {
    Roster::new([&PROFILE], &[]).unwrap().require(&ID).unwrap()
}

pub fn sharded_engine() -> Engine {
    Roster::new([&SHARDED_PROFILE], &[]).unwrap().require(&SHARDED_ID).unwrap()
}

pub fn per_node_reset_engine() -> Engine {
    Roster::new([&PER_NODE_PROFILE], &[]).unwrap().require(&PER_NODE_ID).unwrap()
}

struct FixtureDialect;

impl Dialect for FixtureDialect {
    fn quote(&self, ident: &str) -> Result<String, culprit_model::dialect::EmptyIdentifier> {
        GRAMMAR.quote_strict(ident)
    }
    fn drop_index(&self, schema: &str, _: &str, index: &str) -> String {
        format!("DROP INDEX {schema}.{index};")
    }
    fn refresh_statistics(&self, _: &str) -> Option<String> {
        None
    }
    fn end_session(&self, _: &str) -> Option<String> {
        None
    }
}

static PRODUCT: ProductDescriptor = ProductDescriptor {
    id: "fixture",
    label: "Database",
    plan_format: KEY_TEXT,
    prefix: None,
    wait_history_override: None,
    index_visibility: None,
    allows_set_persist: false,
    sequence_advice: None,
    histogram: None,
    slow_log_table_lock_time_counts_run: false,
    has_userstat_index_counters: false,
};

static PRODUCTS: &[ProductDescriptor] = &[PRODUCT];

pub static PROFILE: Profile = Profile {
    id: &ID,
    debug_name: "Fixture",
    products: PRODUCTS,
    connection: &CONNECTION,
    plan: &PLAN,
    grammar: &GRAMMAR,
    catalog: &CATALOG,
    capabilities: &CAPABILITIES,
    reporting: &REPORTING,
};

static SHARDED_CAPABILITIES: CapabilityProfile = capabilities(true);

static SHARDED_PROFILE: Profile = Profile { id: &SHARDED_ID, capabilities: &SHARDED_CAPABILITIES, ..PROFILE };

static PER_NODE_REPORTING: ReportingProfile = reporting(true);

static PER_NODE_PROFILE: Profile = Profile { id: &PER_NODE_ID, reporting: &PER_NODE_REPORTING, ..PROFILE };

static QUALIFIED_GRAMMAR: GrammarProfile = GrammarProfile {
    modes: &[SqlMode { backslash: Backslash::Literal, double_quote: DoubleQuote::Identifier }],
    ..base_grammar()
};

static QUALIFIED_REPORTING: ReportingProfile =
    ReportingProfile { strips_bracketed_database_prefix: true, ..reporting(false) };

/// Double quotes always name something here, and advice leaves out the database it was measured in.
pub static QUALIFIED_PROFILE: Profile =
    Profile { id: &QUALIFIED_ID, grammar: &QUALIFIED_GRAMMAR, reporting: &QUALIFIED_REPORTING, ..PROFILE };

static CONNECTION: ConnectionProfile = ConnectionProfile {
    display: culprit_model::profile::ConnectionDisplay::STANDARD,
    selection_aliases: &[],
    connection_options: &[],
    ignored_connection_options: &[],
    default_database: "fixture",
    system_databases: &[],
    default_port: None,
    connection_security: None,
    session_advice: |_| None,
    connect: ConnectValues {
        choice: "Fixture",
        file: Some(&culprit_model::profile::FileConnection {
            extensions: &["fixture"],
            prefix: "fixture:",
            prefixed_path: |input| input.strip_prefix("fixture:"),
            invalid_path: FIXTURE_KEY,
        }),
        ssh: false,
        example: "",
        accepts: KEY_TEXT,
    },
    session_actions: &[],
    session_id_format: SessionIdFormat::NativeId,
    validate_session_id: |_| Ok(()),
    validate_session_generation: None,
    waiting_state: "active",
    validates_statements_on_server: false,
    server_read_statements: &["SELECT"],
    authentication: Some(&culprit_model::profile::ConnectionAuthentication {
        password_supported: false,
        none_supported: true,
        aws_iam_token_supported: false,
        aws_iam_token_refusal: None,
        aws_iam_connection_refusal: None,
        entra_resource: None,
        entra_username_from_token: false,
        custom_auth_kinds: &[],
    }),
    connection_auth_selector: None,
    connection_auth_selector_values: &[],
    unsupported_auth_selector_values: &[],
    application_intent_option: None,
    entra_allowed_host_suffixes: &[],
    allows_redirect_target: None,
    azure_database_label: "",
    cloud_discovery: None,
    read_safety: &READ_SAFETY,
};

static PLAN: PlanProfile = PlanProfile {
    system_relation: |_, _, _| false,
    catalog_numbers: culprit_model::profile::PlanCatalogNumbers {
        logical_table_row_estimates: false,
        parallel_settings: None,
    },
    plan_work_threshold: |_| None,
    infer_unqualified_catalog_objects: false,
    date_cast_index_use: DateCastIndexUse::TreatAsWrapped,
    parallel_worker_rows: None,
    plan_export_flavor_labels: &[],
    coverage_wording: PlanCoverageWording { generic_override: None, regular: None },
    leading_wildcard_advice: None,
    non_sargable_advice: |_| culprit_model::i18n::Message::from(""),
    statistics_advice: None,
    spill_advice: None,
    query_work: &culprit_model::PlanQueryWork::NONE,
    unsupported_format: None,
    deadlock_retry_detail: None,
    deadlock_limitation: None,
    keeps_deadlock_collection_sentence: |_| false,
    dialect: &FixtureDialect,
    parent_advice_kinds: &[],
    table_dialects: &[],
    native_plan_extension: None,
    native_plan_save_label: KEY_TEXT,
    native_plan_save_hint: KEY_TEXT,
    at_prefixed_compiled_parameters: false,
    primary_key_size_note: None,
    distributed_query_workers: false,
    plans_may_be_generic: false,
    plan_omits_filter_predicates: true,
    supports_plan_trigger_timings: false,
    deadlock_key_lookup_uses_rcsi: false,
    deadlock_write_lock_hint_sql: "",
    has_uncosted_plan_sort_and_temp_steps: false,
    supports_memory_grant_feedback: false,
    nested_loop_conditions_support_cross_join_inference: false,
    redact_database_qualifiers: false,
    preserve_subplan_references: false,
    redact_function_to_two_parts: false,
    redact_parameter_type: None,
    xml_plan_redaction: None,
    plan_operators: &[],
    plan_text_labels: &[],
    plan_text_measures: &[],
    plan_trailing_metric_keys: &[],
    plan_json_keys: &[],
    plan_json_enums: &[],
    plan_prop_keys: &[],
    plan_prop_enums: &[],
    plan_fact_enums: &[],
    plan_fact_catalog_keys: &[],
    plan_ident_keep_parts: 2,
    plan_text_syntax: 0,
    plan_sensitive_operators: &[],
    plan_synthetic_targets: &[],
    plan_table_operators: &[],
    plan_safe_descriptions: &[],
    plan_object_labels: &[],
};

static CATALOG: CatalogProfile = CatalogProfile {
    tables_dataset_proves_statistics_coverage: false,
    inactive_index_state: |_| IndexState::Active,
    hide_index: |_, _, _, _| None,
    unused_index_advice: |_, _| String::new(),
    change_setting: |_, _, _| unreachable!(),
    public_setting_states: &[],
    default_setting_values: &[],
    database_setting: |_, _, _| None,
    supports_online_rebuild: |_| false,
    refresh_statistics: |_, _| culprit_model::Fix { summary: String::new(), sql: None, cost: None },
    index_advice_sources: |_, _| None,
    metadata_only_type_widening: |_, _, _, _| false,
    force_plan_sql: |_, _| None,
    is_large_value_column_type: |_| false,
    generated_column_clauses: None,
    fk_type_affinity: |_| None,
};

static CAPABILITIES: CapabilityProfile = capabilities(false);

const fn capabilities(requires_sharding_for_index_catalog: bool) -> CapabilityProfile {
    CapabilityProfile {
        capability_labels: &[],
        query_log_status: None,
        index_write_accounting: IndexWriteAccounting::Changes,
        uuid_storage: None,
        evidence_presentation: EvidenceValues {
            storage_about: KEY_TEXT,
            storage_untimed: KEY_TEXT,
            health_empty: KEY_TEXT,
            generic_plan_context: KEY_TEXT,
            statistics_freshness: StatisticsFreshness::Unavailable,
            statistics_absence_known: false,
            workload_windowed_by_default: false,
            deadlock_source: KEY_TEXT,
            wait_history: KEY_TEXT,
            deadlock_time_window: false,
            retained_actual_plans: false,
        },
        partition_tail: PartitionTail::Unsupported,
        constraint_validation: ConstraintValidation::Deferred,
        cleanup_evidence: CleanupEvidence::LoggedAndVersionedTransactions,
        abilities: EngineAbilities {
            sessions: true,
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
        estimated_plans_label: FIXTURE_KEY,
        advisor_strips_database_prefix: false,
        foreign_key_requires_backing_index: false,
        requires_native_index_definition: false,
        supports_vacuum_and_not_valid_constraints: false,
        refusals: &[],
        refusal_fallback: RefusalKeys { message: FIXTURE_KEY, hint: None },
        check_support: CheckSupport {
            deadlocks: true,
            over_indexed: true,
            index_usage: true,
            filtered_scan: true,
            scan_heavy: true,
            duplicate_index: true,
            unindexed_foreign_key: true,
            plan_insights: true,
            repeated_request: true,
            stale_stats: true,
            config: true,
            server_posture: true,
            network_posture: true,
            backup_posture: true,
            operational_signals: true,
            chatty_query: true,
            plan_warnings: true,
            regression: true,
            big_result: true,
            failing_query: true,
            large_rows: true,
            log_volume: true,
            planning_time: true,
        },
        preserves_generated_index_name_case: false,
        requires_sharding_for_index_catalog,
        counts_per_index_writes: false,
        foreign_keys_opt_in_per_connection: false,
        enforces_integer_column_bounds: true,
        tracks_heap_hot_updates: false,
        compresses_large_values_out_of_line: false,
        character_types_share_fk_text_family: false,
    }
}

static REPORTING: ReportingProfile = reporting(false);

const fn reporting(per_node_index_usage_resets: bool) -> ReportingProfile {
    ReportingProfile {
        unavailable_wait_categories: None,
        query_family_grouping: Some(QueryFamilyGrouping::CachedStatements),
        lock_history: |_| LockHistory { capture: LockCapture::Existing(KEY_TEXT), label: KEY_TEXT },
        integrity_history_note: None,
        statement_metrics: StatementMetricValues {
            planning: PlanningStep::Planning,
            planning_label: KEY_TEXT,
            planning_setting: None,
            compilation_history: false,
            reads: ReadUnit::Pages,
            reads_label: KEY_TEXT,
            write_rows: None,
            write_rows_label: None,
            lock_time: false,
            log: WriteLog::TransactionLog,
            log_name: KEY_TEXT,
            log_label: KEY_TEXT,
            missing_costs_note: None,
            errors_note: None,
            runtime_note: KEY_TEXT,
            runtime_histogram_note: None,
            runtime_cache_note: None,
        },
        wait_sampling: None,
        signal_scope: |_, _| MeasurementScope::Database,
        native_readings: Some(&culprit_model::profile::NativeReadingPresentation {
            signal_rules: &[],
            constraints: Some(&ConstraintGuidance {
                title: FIXTURE_KEY,
                title_many: FIXTURE_KEY,
                server_planner_setting: None,
                summary: |_| FIXTURE_KEY,
                fix: FIXTURE_KEY,
                cost: FIXTURE_KEY,
            }),
            scoped_signal_label: |_, _| None,
            storage_file_label: |_, _, _| unreachable!(),
            wait_report_scope_and_source: |_, _| unreachable!(),
            missing_storage_latency_reason: |_, _, _| unreachable!(),
            missing_connection_signal_reason: |_| unreachable!(),
            missing_unfinished_runs_reason: |_, _, _| unreachable!(),
            retained_interval_coverage: culprit_model::profile::no_retained_interval_coverage,
            retained_interval_incomplete: culprit_model::profile::no_retained_interval_incomplete,
            retained_interval_plan_switch: culprit_model::profile::no_retained_interval_plan_switch,
        }),
        page_size_kb: Some(8),
        limitation_keys: &[],
        wait_not_per_statement: |_, _| unreachable!(),
        workload_window_start_is_exact_reset: false,
        strips_bracketed_database_prefix: false,
        rounds_windowed_workload_to_intervals: false,
        statement_digests_reset_with_table_counters: false,
        per_node_index_usage_resets,
        counter_reset_basis: CounterResetBasis::ServerRestart,
        counter_start_override: |_| None,
        many_keys_phrase: |_| unreachable!(),
        bulk_insert_phrase: TextSpec { key: FIXTURE_KEY, args: &[] },
        sequence_allocation_advice: |_| unreachable!(),
        deadlocks_keep_latest_only: false,
        unstable_query_guidance: UnstableQueryGuidance {
            verify_log_key: KEY_TEXT,
            storage_wait_key: KEY_TEXT,
            referenced_lock: ReferencedKeyLockKind::Shared,
            query_store_waits_only: false,
            can_log_slow_waits: false,
            storage_comparison: StorageWaitComparison::LogAndStorage,
        },
        connection_churn_spec: |_| {
            Some(ConnectionChurnSpec {
                min_per_second: 10.0,
                check_long_session_length: true,
                check_high_pooled_reuse: true,
                check_thread_cache: false,
                detail: ConnectionChurnDetail::None,
                fix: ConnectionChurnFix::Static(KEY_TEXT),
            })
        },
        replica_lag_kind: ReplicaLagKind::TransactionLogRedo,
        replica_table_write_counters_unavailable: false,
        storage_file_grouping: StorageFileGrouping::NamedFiles,
        connection_slot_uses_processes: Some(false),
        session_wait_reports_lock_type: true,
        idle_in_transaction_prevention_advice: TextSpec { key: FIXTURE_KEY, args: &[] },
        reader_lock_rcsi_advice: None,
        session_activity: culprit_model::profile::default_session_activity,
        blocking_lock_kind: culprit_model::profile::blocking_codes::no_lock_kind,
        is_lock_wait_type: culprit_model::profile::blocking_codes::no_wait_match,
        is_reader_lock_wait: culprit_model::profile::blocking_codes::no_wait_match,
        wait_log_category_meaning: TextSpec { key: FIXTURE_KEY, args: &[] },
        wait_log_category_gist: TextSpec { key: FIXTURE_KEY, args: &[] },
        explain_aggregate_run_variation: false,
        retains_statement_family_entries: false,
        monitoring: culprit_model::MonitoringProfile::EMPTY,
        session_states: &[],
        is_public_progress_phase: culprit_model::profile::no_public_progress_text,
        is_public_progress_phase_basis: culprit_model::profile::no_public_progress_text,
        is_public_progress_wait: culprit_model::profile::no_public_progress_text,
    }
}

pub fn sqlite_grammar() -> GrammarProfile {
    GrammarProfile {
        accept_bracket_identifiers: true,
        accept_backtick_identifiers: true,
        unambiguous_double_quoted_identifiers: true,
        lowercase_bare_catalog_identifiers: false,
        catalog_identifier_case_may_be_ambiguous: true,
        ..base_grammar()
    }
}

pub fn case_sensitive_grammar() -> GrammarProfile {
    GrammarProfile {
        lowercase_bare_catalog_identifiers: true,
        catalog_identifier_case_may_be_ambiguous: false,
        ..base_grammar()
    }
}

static GRAMMAR: GrammarProfile = base_grammar();

const fn base_grammar() -> GrammarProfile {
    GrammarProfile {
        editor_batch_word: None,
        editor_configuration_section: None,
        strict_identifier_quote: IdentifierQuote::DoubleQuoteDoubling,
        modes: &[
            SqlMode { backslash: Backslash::Literal, double_quote: DoubleQuote::Identifier },
            SqlMode { backslash: Backslash::Literal, double_quote: DoubleQuote::String },
        ],
        default_double_quote: DoubleQuote::Identifier,
        default_string_backslash_escapes: false,
        ansi_quotes_sql_mode: false,
        accept_bracket_identifiers: false,
        accept_backtick_identifiers: false,
        unambiguous_double_quoted_identifiers: true,
        backtick_identifier_backslash_escapes: false,
        double_quoted_identifier_backslash_escapes: false,
        reject_identifier_backslashes_for_catalog_lookup: false,
        lowercase_bare_catalog_identifiers: false,
        catalog_identifier_case_may_be_ambiguous: false,
        statement_word_extra_continue: b"",
        predicate_case: PredicateCase::FoldAll,
        bare_predicate_keywords: &[],
        reserved_identifiers: &[],
        regular_identifier: culprit_model::dialect::RegularIdentifier::ASCII_WORD,
        dollar_quote: culprit_model::dialect::DollarQuote::Disabled,
        as_dollar_routine_bodies: false,
        unicode_quotes: None,
        parenthesized_parameter_prefixes: b"",
        e_prefixed_string_escapes: false,
        escape_string_continuation_space: b"",
        hash_line_comment: culprit_model::dialect::HashLineComment::Disabled,
        slash_line_comments: false,
        line_comment_end: culprit_model::dialect::LineCommentEnd::Lf,
        read_dash_comment: DashCommentRule::Always,
        span_dash_comment: DashCommentRule::Always,
        nested_block_comments: false,
        executable_comments: false,
        unclosed_quote_after_separator_is_error: false,
        fingerprint_named_parameters: b"",
        fingerprint_dollar_number_parameters: false,
        fingerprint_fold_unary_sign: true,
        fingerprint_interval_unit_prefix: None,
        insert_format_has_raw_payload: false,
        setting_text_literal: SettingTextLiteral::DoubledQuote,
        preview_limit: PreviewLimit::TrailingLimit,
        limit_offset_comma: false,
        counter_return: None,
        implicit_statement_boundary: None,
        maintenance: Some(&MaintenanceGrammar { classify_non_create: |_| Ok(None), create_index: None }),
        redact_template_leads: &[],
        redact_ddl_modifiers: &[],
        redact_parameter_header: false,
        redact_explain_forms: &[],
        redact_explain_paren_options: &[],
        redact_known_non_template_leads: &[],
        redact_batch_terminator: None,
        redact_implicit_boundary_words: &[],
        redact_implicit_boundary_exceptions: &[],
        redact_cut_clauses: &[],
        redact_external_relation_functions: &[],
        redact_parameter_markers: &[],
        redact_pattern_operators: &[],
        two_part_relation_leads_with_database: false,
        redact_two_part_builtin_qualifiers: &[],
        compilation_recheck_directive: None,
    }
}

static READ_SAFETY: ReadSafetyProfile = ReadSafetyProfile {
    mutating_function: |_| false,
    read_starts: &["SELECT"],
    side_effect_functions: &[],
    side_effect_family: |_| false,
    deny_advisory_function_names: false,
    deny_explain_pragma: true,
    deny_next_value_for: true,
};

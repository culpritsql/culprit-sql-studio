//! Unit tests for portable DDL SQL linting, subject validation, grammar-driven lexing, and safety bounds.

use culprit_check_kit::index_findings::subject;
use culprit_model::finding::{Category, QueryRef, SubjectKind};
use culprit_model::profile::{
    CapabilityProfile, CatalogProfile, ConnectValues, ConnectionProfile, DateCastIndexUse, EvidenceValues,
    PlanCoverageWording, PlanProfile, RefusalKeys, ReportingProfile, StatementMetricValues,
};
use culprit_model::{
    CheckId, CheckSupport, CleanupEvidence, ConstraintValidation, CounterResetBasis, Dialect, EngineAbilities,
    EngineId, IndexState, IndexWriteAccounting, MeasurementScope, PartitionTail, PlanningStep, Profile, ReadUnit,
    ReferencedKeyLockKind, ReplicaLagKind, ServerInfo, SessionIdFormat, StatisticsFreshness, StorageFileGrouping,
    StorageWaitComparison, TextSpec, UnstableQueryGuidance, WriteLog, catalog_key,
    dialect::{
        Backslash, DashCommentRule, DollarQuote, DoubleQuote, GrammarProfile, HashLineComment, IdentifierQuote,
        IndexKeys, LineCommentEnd, MaintenanceGrammar, NewIndex, PredicateCase, PreviewLimit, ReadSafetyProfile,
        SettingTextLiteral, SqlMode,
    },
    i18n::CatalogKey,
};

use super::{
    lint_sql_outcome_with, normalized_base_type, normalized_base_type_with, try_apply_sql_fixes_with, try_lint_sql_with,
};
use culprit_check_kit::sql_lint::{
    LintStatementContext, LintSubject, LintTable, MAX_LINT_SQL_BYTES, MAX_LINT_STATEMENTS,
    MAX_LINT_TOKENS_PER_STATEMENT, MAX_SUBJECT_KEY_BYTES, SqlLintCatalog, SqlLintContribution, SqlLintLimitation,
    SqlLintOutcome, SqlLintRefusal, SqlLintWorkload, TokenizeError, confirmed_statement_spans, contains_identifier,
    lint_finding, split_statements, table_size_label, try_confirmed_statement_spans, try_split_statement_spans,
    try_tokenize, unquote_ident_for_grammar,
};

const FIXTURE_ID: EngineId = EngineId::from_static("fixture-lint");
const KEY_TEXT: &str = "core.engines.refusal.cant";
const FIXTURE_KEY: CatalogKey<'static> = catalog_key!("core.engines.refusal.cant");

struct FixtureDialect;

impl Dialect for FixtureDialect {
    fn quote(&self, ident: &str) -> Result<String, culprit_model::dialect::EmptyIdentifier> {
        GRAMMAR.quote_strict(ident)
    }

    fn create_index_with_keys(&self, index: &NewIndex, key_source: IndexKeys<'_>) -> Option<String> {
        let name = self.quote(index.name).ok()?;
        let keys = key_source.render(self, index, false).ok()?;
        Some(format!("CREATE INDEX {name}\n    ON {} ({keys});", index.target))
    }

    fn drop_index(&self, schema: &str, _table: &str, index: &str) -> String {
        match (self.quote(schema), self.quote(index)) {
            (Ok(schema), Ok(index)) => format!("DROP INDEX {schema}.{index};"),
            _ => String::new(),
        }
    }

    fn refresh_statistics(&self, _: &str) -> Option<String> {
        None
    }

    fn end_session(&self, _: &str) -> Option<String> {
        None
    }
}

static PROFILE: Profile = Profile {
    id: &FIXTURE_ID,
    debug_name: "FixtureLint",
    products: &[culprit_model::ProductDescriptor {
        id: "fixture-lint",
        label: "Fixture",
        plan_format: KEY_TEXT,
        prefix: None,
        wait_history_override: None,
        index_visibility: None,
        allows_set_persist: false,
        sequence_advice: None,
        histogram: None,
        slow_log_table_lock_time_counts_run: false,
        has_userstat_index_counters: false,
    }],
    connection: &CONNECTION,
    plan: &PLAN,
    grammar: &GRAMMAR,
    wire_sql_syntax: "fixture",
    catalog: &CATALOG,
    capabilities: &CAPABILITIES,
    reporting: &REPORTING,
};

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
    connect: ConnectValues { choice: "Fixture", file: None, ssh: false, example: "", accepts: KEY_TEXT },
    session_actions: &[],
    session_id_format: SessionIdFormat::NativeId,
    validate_session_id: |_| Ok(()),
    validate_session_generation: None,
    waiting_state: "active",
    validates_statements_on_server: false,
    server_read_statements: &["SELECT"],
    authentication: None,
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
    unused_index_advice: |_, _| unreachable!(),
    change_setting: |_, _, _| unreachable!(),
    public_setting_states: &[],
    default_setting_values: &[],
    database_setting: |_, _, _| None,
    supports_online_rebuild: |_| true,
    refresh_statistics: |_, _| unreachable!(),
    index_advice_sources: |_, _| None,
    metadata_only_type_widening: |_, _, _, _| false,
    force_plan_sql: |_, _| None,
    is_large_value_column_type: |_| false,
    table_ddl: None,
    fk_type_affinity: |_| None,
};

static CAPABILITIES: CapabilityProfile = CapabilityProfile {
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
    constraint_validation: ConstraintValidation::Unsupported,
    cleanup_evidence: CleanupEvidence::FileLock,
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
        deadlocks: false,
        over_indexed: false,
        index_usage: false,
        filtered_scan: false,
        scan_heavy: false,
        duplicate_index: false,
        unindexed_foreign_key: false,
        plan_insights: false,
        repeated_request: false,
        stale_stats: false,
        config: false,
        server_posture: false,
        network_posture: false,
        backup_posture: false,
        operational_signals: false,
        chatty_query: false,
        plan_warnings: false,
        regression: false,
        big_result: false,
        failing_query: false,
        large_rows: false,
        log_volume: false,
        planning_time: false,
    },
    preserves_generated_index_name_case: false,
    requires_sharding_for_index_catalog: false,
    counts_per_index_writes: false,
    foreign_keys_opt_in_per_connection: false,
    enforces_integer_column_bounds: false,
    tracks_heap_hot_updates: false,
    compresses_large_values_out_of_line: false,
    character_types_share_fk_text_family: false,
};

static REPORTING: ReportingProfile = ReportingProfile {
    unavailable_wait_categories: None,
    query_family_grouping: None,
    lock_history: |_| unreachable!(),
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
    native_readings: None,
    page_size_kb: None,
    limitation_keys: &[],
    wait_not_per_statement: |_, _| unreachable!(),
    workload_window_start_is_exact_reset: false,
    strips_bracketed_database_prefix: false,
    rounds_windowed_workload_to_intervals: false,
    statement_digests_reset_with_table_counters: false,
    per_node_index_usage_resets: false,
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
    connection_churn_spec: |_| None,
    replica_lag_kind: ReplicaLagKind::TransactionLogRedo,
    replica_table_write_counters_unavailable: false,
    storage_file_grouping: StorageFileGrouping::NamedFiles,
    connection_slot_uses_processes: None,
    session_wait_reports_lock_type: true,
    session_states: &[],
    is_public_progress_phase: culprit_model::profile::no_public_progress_text,
    is_public_progress_phase_basis: culprit_model::profile::no_public_progress_text,
    is_public_progress_wait: culprit_model::profile::no_public_progress_text,
    idle_in_transaction_prevention_advice: TextSpec { key: FIXTURE_KEY, args: &[] },
    reader_lock_rcsi_advice: None,
    session_activity: |_, _| culprit_model::profile::SessionActivity::Running,
    blocking_lock_kind: |_, _, _| None,
    is_lock_wait_type: |_| false,
    is_reader_lock_wait: |_| false,
    wait_log_category_meaning: TextSpec { key: FIXTURE_KEY, args: &[] },
    wait_log_category_gist: TextSpec { key: FIXTURE_KEY, args: &[] },
    explain_aggregate_run_variation: false,
    retains_statement_family_entries: false,
    monitoring: culprit_model::MonitoringProfile::EMPTY,
};

static GRAMMAR: GrammarProfile = make_grammar(
    &[
        SqlMode { backslash: Backslash::Literal, double_quote: DoubleQuote::Identifier },
        SqlMode { backslash: Backslash::Literal, double_quote: DoubleQuote::String },
    ],
    false,
    false,
    DollarQuote::Disabled,
    HashLineComment::Disabled,
);

const fn make_grammar(
    modes: &'static [SqlMode],
    accept_bracket_identifiers: bool,
    accept_backtick_identifiers: bool,
    dollar_quote: DollarQuote,
    hash_line_comment: HashLineComment,
) -> GrammarProfile {
    GrammarProfile {
        editor_batch_word: None,
        editor_configuration_section: None,
        strict_identifier_quote: IdentifierQuote::DoubleQuoteDoubling,
        modes,
        default_double_quote: DoubleQuote::Identifier,
        default_string_backslash_escapes: false,
        ansi_quotes_sql_mode: false,
        accept_bracket_identifiers,
        accept_backtick_identifiers,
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
        dollar_quote,
        as_dollar_routine_bodies: false,
        unicode_quotes: None,
        parenthesized_parameter_prefixes: b"",
        e_prefixed_string_escapes: false,
        escape_string_continuation_space: b"",
        hash_line_comment,
        slash_line_comments: false,
        line_comment_end: LineCommentEnd::Lf,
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

struct NoWorkload;

impl SqlLintWorkload for NoWorkload {
    fn active_queries_touching(&self, _: &str, _: &str, _: Option<&str>) -> Vec<QueryRef> {
        Vec::new()
    }
}

fn sample_server() -> ServerInfo {
    ServerInfo {
        engine: FIXTURE_ID.clone(),
        product: "Fixture 1.0".into(),
        version: "1.0".into(),
        edition: None,
        cloud: None,
        platform: None,
        database: "fixture".into(),
        database_size_bytes: None,
        started_at: None,
        read_only_session: false,
        capabilities: Vec::new(),
        missing: Vec::new(),
    }
}

fn large_orders_table() -> LintTable<'static> {
    LintTable {
        schema: "public",
        name: "orders",
        rows: Some(500_000.0),
        planner_rows: None,
        total_bytes: Some(200.0 * 1024.0 * 1024.0),
        data_bytes: None,
        kind: None,
    }
}

fn sample_custom_index_rule(ctx: &LintStatementContext<'_>, outcome: &mut SqlLintOutcome) {
    if !ctx.in_transaction || ctx.upper.first().map(String::as_str) != Some("CREATE") {
        return;
    }
    let Some(idx_pos) = ctx.upper.iter().position(|t| t == "INDEX") else {
        return;
    };
    let Some(raw_name) = ctx.tokens.get(idx_pos + 1) else {
        return;
    };
    let target = unquote_ident_for_grammar(raw_name, ctx.profile.grammar());
    if let Some(f) = lint_finding(
        ctx.check_id,
        "custom-index-in-tx",
        LintSubject::Single(&target),
        Category::Indexes,
        subject(SubjectKind::Index, &target),
        &mut outcome.limitations,
    ) {
        outcome.findings.push(f);
    }
}

static FIXTURE_CONTRIBUTION: SqlLintContribution = SqlLintContribution {
    auto_generated_column_keywords: &["AUTOSEQ"],
    volatile_default_functions: &["FIXTURE_RAND"],
    type_aliases: &[("int4", "integer")],
    statement_rules: &[sample_custom_index_rule],
    ..SqlLintContribution::EMPTY
};

fn lint(sql: &str) -> SqlLintOutcome {
    let check_id = CheckId::parse("sql-lint").unwrap();
    let server = sample_server();
    let tables = vec![large_orders_table()];
    let catalog = SqlLintCatalog { server: &server, tables, indexes: Vec::new(), columns: &[] };
    lint_sql_outcome_with(&check_id, &catalog, sql, &PROFILE, &FIXTURE_CONTRIBUTION, &NoWorkload)
}

// A table's size, as the linter's titles say it: what the snapshot knows of it, word for word.
#[test]
fn a_table_size_says_what_the_snapshot_knows() {
    assert_eq!(table_size_label(2_000_000.0, 400.0 * 1024.0 * 1024.0), "2.0M rows, 400 MB");
    assert_eq!(table_size_label(2_000_000.0, 0.0), "2.0M rows");
    assert_eq!(table_size_label(0.0, 400.0 * 1024.0 * 1024.0), "400 MB");
    assert_eq!(table_size_label(0.0, 0.0), "large table");
}

#[test]
fn oversized_untrusted_identifier_skips_with_limitation_instead_of_panicking_or_truncating() {
    let huge = "a".repeat(600);
    let sql = format!(
        "BEGIN;\nCREATE INDEX \"{huge}\" ON public.orders (id);\nCREATE INDEX idx_ok ON public.orders (id);\nCOMMIT;"
    );
    let outcome = lint(&sql);
    assert_eq!(outcome.findings.len(), 1, "subsequent valid statement still lints");
    assert_eq!(outcome.findings[0].id.as_str(), "sql-lint:custom-index-in-tx:idx_ok");
    assert!(
        outcome.limitations.iter().any(|lim| matches!(
            lim,
            SqlLintLimitation::OversizedSubject { rule: "custom-index-in-tx", bytes, max_bytes }
                if *bytes > MAX_SUBJECT_KEY_BYTES && *max_bytes == MAX_SUBJECT_KEY_BYTES
        )),
        "expected OversizedSubject limitation, got {:?}",
        outcome.limitations
    );

    let alter_sql = format!("ALTER TABLE public.orders ADD COLUMN \"{huge}\" INT NOT NULL;");
    let alter = lint(&alter_sql);
    assert!(alter.findings.is_empty(), "never truncates oversized column name into a valid finding ID");
    assert!(
        matches!(
            alter.limitations.as_slice(),
            [SqlLintLimitation::OversizedSubject { rule: "not-null-without-default", .. }]
        ),
        "expected OversizedSubject limitation, got {:?}",
        alter.limitations
    );
}

#[test]
fn control_character_in_identifier_skips_with_limitation_instead_of_panicking() {
    let sql = "BEGIN;\nCREATE INDEX \"idx\x07bad\" ON public.orders (id);\nCOMMIT;";
    let outcome = lint(sql);
    assert!(outcome.findings.is_empty());
    assert_eq!(outcome.limitations, vec![SqlLintLimitation::ControlCharacterSubject { rule: "custom-index-in-tx" }]);

    let alter = lint("ALTER TABLE public.orders ADD COLUMN \"col\x01bad\" INT NOT NULL;");
    assert!(alter.findings.is_empty());
    assert_eq!(
        alter.limitations,
        vec![SqlLintLimitation::ControlCharacterSubject { rule: "not-null-without-default" }]
    );
}

#[test]
fn empty_unquoted_identifier_skips_with_limitation_instead_of_emitting_empty_subject_id() {
    let sql = "BEGIN;\nCREATE INDEX \"\" ON public.orders (id);\nCOMMIT;";
    let outcome = lint(sql);
    assert!(outcome.findings.is_empty());
    assert_eq!(outcome.limitations, vec![SqlLintLimitation::EmptySubject { rule: "custom-index-in-tx" }]);

    let alter = lint("ALTER TABLE public.orders ADD COLUMN \"\" INT NOT NULL;");
    assert!(alter.findings.is_empty());
    assert_eq!(alter.limitations, vec![SqlLintLimitation::EmptySubject { rule: "not-null-without-default" }]);
}

#[test]
fn workload_column_references_require_an_unambiguous_name() {
    let sql = r#"SELECT public.orders.id, nickname, "maybe_column", 'literal', /* comment */ total
                 FROM public.orders WHERE note = 'canary' -- hidden"#;
    for name in ["ID", "nickname", "total", "note"] {
        assert!(contains_identifier(sql, name, &GRAMMAR), "{name}");
    }
    for name in ["public", "nick", "maybe_column", "literal", "comment", "canary", "hidden"] {
        assert!(!contains_identifier(sql, name, &GRAMMAR), "{name}");
    }
    let grammar = make_grammar(
        &[SqlMode { backslash: Backslash::Literal, double_quote: DoubleQuote::Identifier }],
        true,
        false,
        DollarQuote::Disabled,
        HashLineComment::Disabled,
    );
    let quoted = r#"SELECT [db].[records]."actual column" FROM records"#;
    assert!(contains_identifier(quoted, "actual column", &grammar));
    for name in ["db", "actual", "column"] {
        assert!(!contains_identifier(quoted, name, &grammar), "{name}");
    }
}

#[test]
fn input_byte_bound_refuses_before_lexing() {
    let oversized = "SELECT 1;\n".repeat((MAX_LINT_SQL_BYTES / 10) + 2);
    assert!(oversized.len() > MAX_LINT_SQL_BYTES);

    let refusal = SqlLintRefusal::InputTooLarge { bytes: oversized.len(), max_bytes: MAX_LINT_SQL_BYTES };
    assert_eq!(try_split_statement_spans(&oversized, &GRAMMAR).err(), Some(refusal.clone()));
    assert_eq!(try_confirmed_statement_spans(&oversized, &GRAMMAR), Err(refusal.clone()));
    assert!(!contains_identifier(&oversized, "select", &GRAMMAR));

    let check_id = CheckId::parse("sql-lint").unwrap();
    let server = sample_server();
    let tables = vec![large_orders_table()];
    let catalog = SqlLintCatalog { server: &server, tables, indexes: Vec::new(), columns: &[] };
    assert_eq!(
        try_lint_sql_with(&check_id, &catalog, &oversized, &PROFILE, &FIXTURE_CONTRIBUTION, &NoWorkload).err(),
        Some(refusal.clone())
    );
    assert_eq!(
        try_apply_sql_fixes_with(&check_id, &catalog, &oversized, &PROFILE, &FIXTURE_CONTRIBUTION, &NoWorkload),
        Err(refusal)
    );

    let outcome = lint_sql_outcome_with(&check_id, &catalog, &oversized, &PROFILE, &FIXTURE_CONTRIBUTION, &NoWorkload);
    assert!(outcome.findings.is_empty());
    assert_eq!(
        outcome.limitations,
        vec![SqlLintLimitation::InputTooLarge { bytes: oversized.len(), max_bytes: MAX_LINT_SQL_BYTES }]
    );
}

#[test]
fn confirmed_spans_scans_many_hashes_in_linear_time() {
    static HASH_GRAMMAR: GrammarProfile = make_grammar(
        &[SqlMode { backslash: Backslash::Escapes, double_quote: DoubleQuote::Identifier }],
        false,
        false,
        DollarQuote::Disabled,
        HashLineComment::SpaceOrBang,
    );
    let hashes = "#".repeat(100_000);
    let inside_literal = format!("SELECT '{hashes}'; SELECT 2;");
    let confirmed = confirmed_statement_spans(&inside_literal, &HASH_GRAMMAR);
    assert_eq!(confirmed.len(), 2);

    let active_hash = format!("SELECT 1; SELECT '{hashes}'; SELECT 2 #bad; SELECT 3;");
    let confirmed = confirmed_statement_spans(&active_hash, &HASH_GRAMMAR);
    assert_eq!(confirmed.len(), 2, "only statements before the active hash are confirmed");
}

#[test]
fn grammar_flags_govern_bracket_backtick_and_dollar_quotes() {
    // With default GRAMMAR (brackets, backticks, dollar quotes all disabled):
    assert_eq!(split_statements("SELECT arr[1; SELECT 2]", &GRAMMAR), ["SELECT arr[1", "SELECT 2]"]);
    assert_eq!(split_statements("SELECT `a; SELECT 2`", &GRAMMAR), ["SELECT `a", "SELECT 2`"]);
    assert_eq!(split_statements("SELECT $tag$a;b$tag$; SELECT 2", &GRAMMAR), ["SELECT $tag$a", "b$tag$", "SELECT 2"]);

    static BRACKET_GRAMMAR: GrammarProfile =
        make_grammar(GRAMMAR.modes, true, false, DollarQuote::Disabled, HashLineComment::Disabled);
    assert_eq!(split_statements("SELECT [a;b]; SELECT 2", &BRACKET_GRAMMAR), ["SELECT [a;b]", "SELECT 2"]);

    static BACKTICK_GRAMMAR: GrammarProfile =
        make_grammar(GRAMMAR.modes, false, true, DollarQuote::Disabled, HashLineComment::Disabled);
    assert_eq!(split_statements("SELECT `a;b`; SELECT 2", &BACKTICK_GRAMMAR), ["SELECT `a;b`", "SELECT 2"]);

    static DOLLAR_GRAMMAR: GrammarProfile =
        make_grammar(GRAMMAR.modes, false, false, DollarQuote::IdentifierTag, HashLineComment::Disabled);
    assert_eq!(
        split_statements("SELECT $tag$a;b$tag$; SELECT 2", &DOLLAR_GRAMMAR),
        ["SELECT $tag$a;b$tag$", "SELECT 2"]
    );
}

#[test]
fn contribution_keywords_volatile_functions_and_type_aliases_drive_portable_rules() {
    let ok = lint("ALTER TABLE public.orders ADD COLUMN seq_id AUTOSEQ NOT NULL;");
    assert!(ok.findings.is_empty(), "engine-declared auto-generated keyword satisfies NOT NULL: {ok:?}");

    let volatile = lint("ALTER TABLE public.orders ADD COLUMN token INT DEFAULT fixture_rand();");
    assert!(
        volatile.findings.iter().any(|f| f.id.as_str() == "sql-lint:volatile-default:public.orders.token"),
        "{volatile:?}"
    );

    assert_eq!(normalized_base_type("bigint(20) unsigned"), "bigint unsigned");
    assert_eq!(normalized_base_type("int4"), "int4");
    assert_eq!(normalized_base_type_with("int4", FIXTURE_CONTRIBUTION.type_aliases), "integer");
}

#[test]
fn confirmed_spans_fail_closed_on_mode_ambiguity_and_unclosed_delimiters() {
    static DUAL_BACKSLASH_GRAMMAR: GrammarProfile = make_grammar(
        &[
            SqlMode { backslash: Backslash::Escapes, double_quote: DoubleQuote::Identifier },
            SqlMode { backslash: Backslash::Literal, double_quote: DoubleQuote::Identifier },
        ],
        false,
        false,
        DollarQuote::IdentifierTag,
        HashLineComment::Disabled,
    );

    assert_eq!(confirmed_statement_spans("SELECT 1; SELECT 2;", &DUAL_BACKSLASH_GRAMMAR).len(), 2);
    // Semicolon aligns across backslash modes, but canonical scanner token spans diverge.
    assert!(confirmed_statement_spans(r"SELECT 'a\'', 'b\''; SELECT 2;", &DUAL_BACKSLASH_GRAMMAR).is_empty());
    // Unclosed string, block comment, dollar-quote, or quoted identifier anywhere in the script fails closed.
    for sql in [
        "SELECT 1; SELECT 'unclosed",
        "SELECT 1; /* unclosed",
        "SELECT 1; SELECT $tag$unclosed",
        "SELECT 1; SELECT \"unclosed",
    ] {
        assert!(confirmed_statement_spans(sql, &DUAL_BACKSLASH_GRAMMAR).is_empty(), "{sql}");
    }
}

#[test]
fn script_over_statement_cap_and_statement_over_token_cap_are_bounded() {
    let many_statements = "SELECT 1;".repeat(2_049);
    assert_eq!(
        try_split_statement_spans(&many_statements, &GRAMMAR).err(),
        Some(SqlLintRefusal::TooManyStatements { max_statements: MAX_LINT_STATEMENTS }),
        "scripts over the statement cap must be refused before unbounded allocation"
    );
    assert_eq!(
        try_confirmed_statement_spans(&many_statements, &GRAMMAR),
        Err(SqlLintRefusal::TooManyStatements { max_statements: MAX_LINT_STATEMENTS }),
    );

    let wide_statement = format!("SELECT {};", "1, ".repeat(9_000));
    assert!(wide_statement.len() <= MAX_LINT_SQL_BYTES);
    let outcome = lint(&wide_statement);
    assert_eq!(
        outcome.limitations,
        vec![SqlLintLimitation::TooManyTokens { max_tokens: MAX_LINT_TOKENS_PER_STATEMENT }],
        "statements over the token cap must record a typed limitation instead of allocating unbounded tokens"
    );
}

#[test]
fn confirmed_spans_compare_span_kind_with_double_quote_tolerance_only_when_declared() {
    static AMBIGUOUS_DOUBLE_QUOTE_GRAMMAR: GrammarProfile = GrammarProfile {
        unambiguous_double_quoted_identifiers: false,
        ..make_grammar(
            &[
                SqlMode { backslash: Backslash::Literal, double_quote: DoubleQuote::Identifier },
                SqlMode { backslash: Backslash::Literal, double_quote: DoubleQuote::String },
            ],
            false,
            false,
            DollarQuote::Disabled,
            HashLineComment::Disabled,
        )
    };
    static UNAMBIGUOUS_DQ_DUAL_BACKSLASH_GRAMMAR: GrammarProfile = GrammarProfile {
        unambiguous_double_quoted_identifiers: true,
        ..make_grammar(
            &[
                SqlMode { backslash: Backslash::Literal, double_quote: DoubleQuote::Identifier },
                SqlMode { backslash: Backslash::Literal, double_quote: DoubleQuote::String },
                SqlMode { backslash: Backslash::Escapes, double_quote: DoubleQuote::Identifier },
                SqlMode { backslash: Backslash::Escapes, double_quote: DoubleQuote::String },
            ],
            false,
            false,
            DollarQuote::Disabled,
            HashLineComment::Disabled,
        )
    };

    // Without unambiguous_double_quoted_identifiers, a double-quoted token disagrees in span kind
    // across DoubleQuote::{Identifier, String} even when byte ranges match.
    assert!(
        confirmed_statement_spans(r#"SELECT "orders" FROM t; SELECT 2;"#, &AMBIGUOUS_DOUBLE_QUOTE_GRAMMAR).is_empty()
    );
    assert_eq!(confirmed_statement_spans("SELECT orders FROM t; SELECT 2;", &AMBIGUOUS_DOUBLE_QUOTE_GRAMMAR).len(), 2);

    // With unambiguous_double_quoted_identifiers, identical-range QuotedIdentifier/StringLiteral
    // disagreement on double-quoted tokens is tolerated, while any byte-range disagreement still refuses.
    assert_eq!(
        confirmed_statement_spans(r#"SELECT "orders" FROM t; SELECT 2;"#, &UNAMBIGUOUS_DQ_DUAL_BACKSLASH_GRAMMAR).len(),
        2
    );
    assert!(
        confirmed_statement_spans(r"SELECT 'a\'', 'b\''; SELECT 2;", &UNAMBIGUOUS_DQ_DUAL_BACKSLASH_GRAMMAR).is_empty()
    );
    assert!(
        confirmed_statement_spans(r#"SELECT "a\"b", "c\"d"; SELECT 2;"#, &UNAMBIGUOUS_DQ_DUAL_BACKSLASH_GRAMMAR)
            .is_empty()
    );
}

#[test]
fn an_opaque_name_anywhere_withholds_all_script_edits() {
    static UNICODE_GRAMMAR: GrammarProfile = GrammarProfile {
        unicode_quotes: Some(culprit_model::dialect::UnicodeQuotes {
            string: ('‘', '’'), identifier: ('“', '”')
        }),
        ..make_grammar(
            &[SqlMode { backslash: Backslash::Literal, double_quote: DoubleQuote::Identifier }],
            false,
            false,
            DollarQuote::Disabled,
            HashLineComment::Disabled,
        )
    };
    let profile = Profile { grammar: &UNICODE_GRAMMAR, ..PROFILE };
    let check_id = CheckId::parse("sql-lint").unwrap();
    let server = sample_server();
    let tables = vec![large_orders_table()];
    let catalog = SqlLintCatalog { server: &server, tables, indexes: Vec::new(), columns: &[] };
    let editable =
        "ALTER TABLE public.orders ADD CONSTRAINT fk_cust FOREIGN KEY (customer_id) REFERENCES public.customers(id);";
    let opaque = "SELECT “customer_id” FROM public.orders;";
    assert!(matches!(try_tokenize(opaque, &UNICODE_GRAMMAR), Err(TokenizeError::OpaqueIdentifier)));
    let apply = |script: &str| {
        try_apply_sql_fixes_with(&check_id, &catalog, script, &profile, &FIXTURE_CONTRIBUTION, &NoWorkload).unwrap()
    };
    assert_eq!(apply(editable).1, 1);
    for script in [format!("{editable}\n{opaque}"), format!("{opaque}\n{editable}")] {
        let outcome =
            try_lint_sql_with(&check_id, &catalog, &script, &profile, &FIXTURE_CONTRIBUTION, &NoWorkload).unwrap();
        assert_eq!(outcome.limitations, [SqlLintLimitation::OpaqueIdentifier]);
        assert!(outcome.findings.iter().any(|f| f.id.as_str() == "sql-lint:unindexed-fk:public.orders.customer_id"));
        assert!(outcome.findings.iter().all(|f| f.fix.as_ref().and_then(|fix| fix.sql.as_ref()).is_none()));
        assert_eq!(apply(&script), (script, 0));
    }
}

#[test]
fn script_limitation_keeps_findings_but_withholds_all_edits() {
    let check_id = CheckId::parse("sql-lint").unwrap();
    let server = sample_server();
    let tables = vec![large_orders_table()];
    let catalog = SqlLintCatalog { server: &server, tables, indexes: Vec::new(), columns: &[] };
    let editable =
        "ALTER TABLE public.orders ADD CONSTRAINT fk_cust FOREIGN KEY (customer_id) REFERENCES public.customers(id);";

    // Baseline: without any script limitation, the unindexed-fk finding offers an editable fix.
    let baseline = try_lint_sql_with(&check_id, &catalog, editable, &PROFILE, &FIXTURE_CONTRIBUTION, &NoWorkload)
        .expect("editable baseline script");
    assert!(baseline.limitations.is_empty(), "{baseline:?}");
    let baseline_finding = baseline
        .findings
        .iter()
        .find(|f| f.id.as_str() == "sql-lint:unindexed-fk:public.orders.customer_id")
        .expect("baseline unindexed-fk finding");
    assert!(baseline_finding.fix.as_ref().and_then(super::user_edit).is_some(), "baseline finding must offer an edit");
    let (edited, applied) =
        try_apply_sql_fixes_with(&check_id, &catalog, editable, &PROFILE, &FIXTURE_CONTRIBUTION, &NoWorkload)
            .expect("baseline fix application");
    assert_eq!(applied, 1);
    assert_ne!(edited, editable);

    // Statement 1 declares an index but exceeds the token cap, recording a tokenize_script limitation;
    // statement 2 still emits its finding, but no edit is offered or applied for the script.
    let script_with_token_cap = format!(
        "CREATE INDEX ix_orders_cust ON public.orders (customer_id) WHERE id IN ({}1);\n{editable}",
        "1, ".repeat(9_000)
    );
    assert!(script_with_token_cap.len() <= MAX_LINT_SQL_BYTES);
    let limited =
        try_lint_sql_with(&check_id, &catalog, &script_with_token_cap, &PROFILE, &FIXTURE_CONTRIBUTION, &NoWorkload)
            .expect("limited script returns findings with limitations");
    assert_eq!(
        limited.limitations,
        vec![SqlLintLimitation::TooManyTokens { max_tokens: MAX_LINT_TOKENS_PER_STATEMENT }]
    );
    assert!(
        limited.findings.iter().any(|f| f.id.as_str() == "sql-lint:unindexed-fk:public.orders.customer_id"),
        "findings must remain when a script records a limitation: {limited:?}"
    );
    assert!(
        limited.findings.iter().all(|f| f.fix.as_ref().and_then(|fix| fix.sql.as_ref()).is_none()),
        "no edit may be offered when a script records a limitation: {:?}",
        limited.findings
    );
    assert_eq!(
        try_apply_sql_fixes_with(
            &check_id,
            &catalog,
            &script_with_token_cap,
            &PROFILE,
            &FIXTURE_CONTRIBUTION,
            &NoWorkload
        ),
        Ok((script_with_token_cap.clone(), 0)),
        "try_apply_sql_fixes_with must not apply edits when tokenize_script records a limitation"
    );

    // Any limitation recorded during statement linting (such as an oversized subject key) also
    // withholds all edits across the script while keeping valid findings.
    // The subject key is `{rule}:{name}` (`custom-index-in-tx` plus this name) and must exceed
    // MAX_SUBJECT_KEY_BYTES (512), the same length the oversized-identifier test uses.
    let long_index = "x".repeat(600);
    let script_with_subject_limitation =
        format!("BEGIN; CREATE INDEX {long_index} ON public.orders (id); COMMIT;\n{editable}");
    let subject_limited = try_lint_sql_with(
        &check_id,
        &catalog,
        &script_with_subject_limitation,
        &PROFILE,
        &FIXTURE_CONTRIBUTION,
        &NoWorkload,
    )
    .expect("subject-limited script returns findings with limitations");
    assert!(
        subject_limited
            .limitations
            .iter()
            .any(|lim| matches!(lim, SqlLintLimitation::OversizedSubject { rule: "custom-index-in-tx", .. })),
        "{subject_limited:?}"
    );
    assert!(
        subject_limited.findings.iter().any(|f| f.id.as_str() == "sql-lint:unindexed-fk:public.orders.customer_id"),
        "{subject_limited:?}"
    );
    assert!(
        subject_limited.findings.iter().all(|f| f.fix.as_ref().and_then(|fix| fix.sql.as_ref()).is_none()),
        "{:?}",
        subject_limited.findings
    );
    assert_eq!(
        try_apply_sql_fixes_with(
            &check_id,
            &catalog,
            &script_with_subject_limitation,
            &PROFILE,
            &FIXTURE_CONTRIBUTION,
            &NoWorkload
        ),
        Ok((script_with_subject_limitation, 0))
    );
}

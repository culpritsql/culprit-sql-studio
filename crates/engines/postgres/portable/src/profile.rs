//! Portable PostgreSQL profile and plan policy.

use crate::dialect::{Postgres, RESERVED_IDENTIFIERS};
use crate::timescale::Timescale;
use culprit_model::{
    Ability, CapabilityProfile, CatalogProfile, CheckSupport, CleanupEvidence, ConnectValues, ConnectionChurnDetail,
    ConnectionChurnFix, ConnectionChurnSpec, ConnectionProfile, ConstraintValidation, CounterResetBasis,
    DateCastIndexUse, Dialect, EngineAbilities, EvidenceValues, Fix, GrammarProfile, IndexWriteAccounting, LockCapture,
    LockHistory, ParallelWorkerRows, ParallelWorkerUnit, PartitionTail, PlanCatalogNumbers, PlanCostInput,
    PlanCoverageWording, PlanPolicy, PlanProfile, PlanningStep, ProductDescriptor, Profile, QueryFamilyGrouping,
    ReadSafetyProfile, ReadUnit, ReferencedKeyLockKind, RefusalKeys, ReplicaLagKind, ReportingProfile,
    ServerPolicyInput, SessionAction, SessionIdFormat, SettingChange, StatementMetricValues, StatisticsFreshness,
    StorageFileGrouping, StorageWaitComparison, TextSpec, UnstableQueryGuidance, UuidStorage, WaitSampling, WriteLog,
    WriteRows, catalog_key,
    dialect::{
        Backslash::{Escapes, Literal},
        DashCommentRule,
        DoubleQuote::Identifier,
        IdentifierQuote, PredicateCase, PreviewLimit, SettingTextLiteral, SqlMode,
    },
    key, profile, t,
};
#[cfg(feature = "native-profile")]
use culprit_model::{ConnectionSignalInput, CreateIndexGrammar, MaintenanceGrammar, WaitPolicyPeriod};
use culprit_model::{
    i18n::{Message, MessageValue},
    message,
};
use culprit_postgres_family_portable as family;

/// Settings of context `user` in pg_settings: a database's owner sets them for that database (`ALTER DATABASE … SET`),
/// no superuser needed, so they work on a managed service too. Settings of context `superuser` (track_io_timing,
/// pg_stat_statements.track, wal_compression) are left out: a managed service's admin role isn't a superuser.
const USER_SETTINGS: &[&str] = &[
    "random_page_cost",
    "seq_page_cost",
    "cpu_tuple_cost",
    "cpu_index_tuple_cost",
    "cpu_operator_cost",
    "parallel_setup_cost",
    "parallel_tuple_cost",
    "min_parallel_table_scan_size",
    "min_parallel_index_scan_size",
    "effective_cache_size",
    "effective_io_concurrency",
    "work_mem",
    "maintenance_work_mem",
    "hash_mem_multiplier",
    "temp_buffers",
    "max_parallel_workers_per_gather",
    "jit",
    "jit_above_cost",
    "jit_inline_above_cost",
    "jit_optimize_above_cost",
    "default_statistics_target",
    "from_collapse_limit",
    "join_collapse_limit",
    "plan_cache_mode",
    "statement_timeout",
    "lock_timeout",
    "idle_in_transaction_session_timeout",
];

pub const PRIMARY_PRODUCT: ProductDescriptor = ProductDescriptor {
    id: "postgres",
    label: "PostgreSQL",
    plan_format: key!("core.engines.postgres.plan_format"),
    prefix: None,
    wait_history_override: None,
    index_visibility: None,
    allows_set_persist: false,
    sequence_advice: None,
    histogram: None,
    slow_log_table_lock_time_counts_run: false,
    has_userstat_index_counters: false,
};

pub(crate) static PRODUCTS: &[ProductDescriptor] = &[
    PRIMARY_PRODUCT,
    ProductDescriptor {
        id: "timescale",
        label: "TimescaleDB",
        plan_format: key!("core.engines.postgres.timescale_plan_format"),
        prefix: Some("TimescaleDB"),
        wait_history_override: None,
        index_visibility: None,
        allows_set_persist: false,
        sequence_advice: None,
        histogram: None,
        slow_log_table_lock_time_counts_run: false,
        has_userstat_index_counters: false,
    },
];

pub const TIMESCALE_FRESHNESS_OPTION: &str = "culprit_aggregate_freshness";

const SYSTEM_DATABASES: &[&str] = &["template0", "template1"];
const READ_UNIT: ReadUnit = ReadUnit::Pages;
const READ_PER_RUN_KEY: &str = key!("common.metric.pages_read_per_run");
const PRESERVES_INDEX_NAME_CASE: bool = false;
const REQUIRES_SHARDING_FOR_INDEX_CATALOG: bool = false;

#[cfg(feature = "native-profile")]
fn is_public_postgres_progress_basis(basis: &str) -> bool {
    const VIEWS: &[&str] = &[
        "pg_stat_progress_vacuum",
        "pg_stat_progress_analyze",
        "pg_stat_progress_cluster",
        "pg_stat_progress_create_index",
        "pg_stat_progress_copy",
        "pg_stat_progress_basebackup",
    ];
    VIEWS.iter().any(|&view| basis == t!("provider.postgres.progress.basis", view = view))
}

#[cfg(not(feature = "native-profile"))]
fn is_public_postgres_progress_basis(_: &str) -> bool {
    false
}

pub(crate) static CONNECTION: ConnectionProfile = ConnectionProfile {
    display: culprit_model::profile::ConnectionDisplay {
        public_editions: &[],
        compatibility_label: Some("PostgreSQL"),
        check_family: None,
        saved_product: None,
        external_history_hint: None,
        url_schemes: &["postgres:", "postgresql:", "jdbc:postgresql:"],
        semicolon_jdbc_schemes: &[],
        jtds_jdbc_schemes: &[],
        supports_libpq_properties: true,
        supports_ado_server_properties: false,
        ado_host_keyword_selects_engine: true,
        compatible_wire_engines: &[],
        inferred_host_suffixes: &[],
        inferred_host_tokens: &["postgres"],
        passwordless_cloud_host_promotes_to_entra: false,
        ads_default_provider: false,
        ads_providers: &["PGSQL", "POSTGRES", "POSTGRESQL"],
        dbeaver_matches_driver: |driver| driver.contains("postgres"),
        datagrip_matches_driver: |driver| driver.contains("postgres"),
        parse_server_endpoint: None,
    },
    selection_aliases: &[],
    connection_options: &[
        (TIMESCALE_FRESHNESS_OPTION, TIMESCALE_FRESHNESS_OPTION),
        ("culpritaggregatefreshness", TIMESCALE_FRESHNESS_OPTION),
    ],
    ignored_connection_options: family::IGNORED_CONNECTION_OPTIONS,
    default_database: "postgres",
    system_databases: SYSTEM_DATABASES,
    default_port: Some(5432),
    connection_security: Some(family::TLS),
    session_advice: family::session_reset_advice,
    connect: ConnectValues {
        choice: "PostgreSQL",
        file: None,
        ssh: true,
        example: "postgres://app@db.example.com:5432/shop",
        accepts: key!("core.engines.postgres.accepts"),
    },
    session_actions: &[SessionAction::Cancel, SessionAction::Terminate],
    session_id_format: SessionIdFormat::NativeId,
    validate_session_id: profile::validate_numeric_session_id,
    validate_session_generation: Some(|_, generation, _, _| culprit_model::time::is_canonical_utc_instant(generation)),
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
        ".postgres.database.azure.com",
        ".postgres.database.usgovcloudapi.net",
        ".postgres.database.chinacloudapi.cn",
    ],
    allows_redirect_target: None,
    azure_database_label: "Azure Database for PostgreSQL",
    #[cfg(feature = "native-profile")]
    cloud_discovery: Some(&culprit_model::profile::CloudDiscovery {
        azure: Ok(culprit_model::profile::AzureDiscovery {
            resource_type: "Microsoft.DBforPostgreSQL/flexibleServers",
            host_suffix: "postgres.database.azure.com",
            flexible: Some(culprit_model::profile::FlexibleServerDiscovery {
                api_version: "2024-08-01",
                entra: culprit_model::profile::FlexibleEntraSource::ServerProperty,
                hidden_databases: &["azure_maintenance", "azure_sys"],
                skip_default: true,
            }),
        }),
        rds: Ok(&[
            culprit_model::profile::RdsTag::Exact("postgres"),
            culprit_model::profile::RdsTag::Exact("aurora-postgresql"),
        ]),
    }),
    #[cfg(not(feature = "native-profile"))]
    cloud_discovery: None,
    read_safety: &READ_SAFETY,
};

static TIMESCALE_PER_CHUNK: Timescale = Timescale { per_chunk: true };
static TIMESCALE_WITHOUT_PER_CHUNK: Timescale = Timescale { per_chunk: false };

fn trigram_index_sql(input: culprit_model::LeadingWildcardIndexInput<'_>) -> Option<culprit_model::AdviceSql> {
    use crate::advice_fragments as sql;
    use culprit_model::AdviceIdentifierQuote::Engine;
    let mut b = culprit_model::AdviceSql::builder();
    b.fragment(sql::TRIGRAM_INDEX);
    match input.table_kind {
        Some("timescale-unresolved") => return None,
        Some("hypertable" | "timescale-chunk") => {}
        _ => {
            b.fragment(sql::CONCURRENTLY);
        }
    }
    let column = input.column.as_str();
    let index = format!("ix_{}_{}_trgm", input.table_leaf.to_ascii_lowercase(), column.to_ascii_lowercase());
    b.schema_object(index, Engine)
        .fragment(sql::family::ON_NEWLINE)
        .relation(input.target, &sql::ADVICE_SYNTAX, &GRAMMAR, PLAN.plan_ident_keep_parts, Engine)
        .fragment(sql::GIN_OPEN)
        .schema_object(column, Engine)
        .fragment(sql::GIN_CLOSE);
    Some(b.build())
}

pub(crate) static PLAN: PlanProfile = PlanProfile {
    system_relation: |_, schema, _| {
        schema.is_some_and(|schema| {
            let schema = schema.to_ascii_lowercase();
            schema.starts_with("_timescaledb_")
                || schema == "timescaledb_information"
                || family::is_catalog_schema(&schema)
        })
    },
    catalog_numbers: PlanCatalogNumbers { logical_table_row_estimates: false, parallel_settings: None },
    plan_work_threshold,
    infer_unqualified_catalog_objects: false,
    date_cast_index_use: DateCastIndexUse::TreatAsWrapped,
    parallel_worker_rows: Some(ParallelWorkerRows { includes_leader: false, unit: ParallelWorkerUnit::Processes }),
    leading_wildcard_advice: Some(culprit_model::LeadingWildcardAdvice {
        wording: leading_wildcard_wording,
        index_sql: Some(trigram_index_sql),
    }),
    plan_export_flavor_labels: &[],
    coverage_wording: PlanCoverageWording {
        generic_override: None,
        regular: Some(|input| {
            Some(if input.observed_actuals {
                catalog_key!("insight.note.postgres_actual")
            } else {
                catalog_key!("insight.note.postgres_estimated")
            })
        }),
    },
    non_sargable_advice,
    statistics_advice: Some(statistics_advice),
    spill_advice: Some(culprit_model::PlanSpillAdvice::PerOperatorMemory),
    query_work: &family::QUERY_WORK,
    unsupported_format: Some(family::unsupported_explain_format),
    deadlock_retry_detail: Some(family::DEADLOCK_RETRY_DETAIL),
    deadlock_limitation: Some(TextSpec { key: catalog_key!("core.engines.postgres.deadlocks"), args: &[] }),
    keeps_deadlock_collection_sentence: |_| false,
    dialect: &Postgres,
    parent_advice_kinds: &["timescale-chunk"],
    table_dialects: &[
        ("hypertable", &TIMESCALE_PER_CHUNK),
        ("timescale-chunk", &TIMESCALE_PER_CHUNK),
        ("timescale-unresolved", &TIMESCALE_WITHOUT_PER_CHUNK),
    ],
    native_plan_extension: None,
    native_plan_save_label: key!("ui.plans.share.save_native"),
    native_plan_save_hint: key!("ui.plans.share.save_native_hint"),
    at_prefixed_compiled_parameters: false,
    primary_key_size_note: None,
    distributed_query_workers: false,
    plans_may_be_generic: true,
    plan_omits_filter_predicates: false,
    supports_plan_trigger_timings: true,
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
    plan_fact_catalog_keys: family::plan::redaction::POSTGRES_FACT_CATALOG_KEYS,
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
    // PostgreSQL bare identifiers: a letter or `_`, then letters, digits, `_` or `$`.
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
        "standby",
        "auto",
        "all",
        "top",
        "none",
        "minimal",
        "replica",
        "logical",
        "force_generic_plan",
        "force_custom_plan",
        "local",
        "remote_write",
        "remote_apply",
        "read uncommitted",
        "read committed",
        "repeatable read",
        "serializable",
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
    index_write_accounting: IndexWriteAccounting::NonHotRows,
    uuid_storage: Some(UuidStorage { data_type: "uuid", cost_context: "postgres" }),
    evidence_presentation: EvidenceValues {
        storage_about: key!("ui.beyond_time.storage.about_postgres"),
        storage_untimed: key!("ui.beyond_time.storage.untimed_postgres"),
        health_empty: key!("ui.health.empty_hint"),
        generic_plan_context: key!("ui.plan_surface.generic_settings"),
        statistics_freshness: StatisticsFreshness::PerTable,
        statistics_absence_known: true,
        workload_windowed_by_default: false,
        deadlock_source: key!("ui.deadlocks.source.postgres"),
        wait_history: key!("ui.waits_panel.no_history.postgres"),
        deadlock_time_window: false,
        retained_actual_plans: false,
    },
    partition_tail: PartitionTail::FromCatalog,
    constraint_validation: ConstraintValidation::CheckExclusion,
    cleanup_evidence: CleanupEvidence::TransactionHorizons,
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
    capability_labels: family::CAPABILITY_LABELS,
    estimated_plans_label: catalog_key!("core.engines.estimated_plans.explain"),
    advisor_strips_database_prefix: false,
    foreign_key_requires_backing_index: false,
    requires_native_index_definition: false,
    supports_vacuum_and_not_valid_constraints: true,
    refusals: &[
        (
            Ability::LastActualPlan,
            RefusalKeys {
                message: catalog_key!("core.engines.postgres.refusal.last_actual_plan"),
                hint: Some(catalog_key!("core.engines.postgres.refusal.last_actual_plan_hint")),
            },
        ),
        (
            Ability::OperatorProgress,
            RefusalKeys {
                message: catalog_key!("core.engines.postgres.refusal.operator_progress"),
                hint: Some(catalog_key!("core.engines.refusal.operator_progress_hint")),
            },
        ),
    ],
    refusal_fallback: RefusalKeys { message: catalog_key!("core.engines.refusal.cant"), hint: None },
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
        failing_query: false,
        large_rows: true,
        log_volume: true,
        planning_time: true,
    },
    preserves_generated_index_name_case: PRESERVES_INDEX_NAME_CASE,
    requires_sharding_for_index_catalog: REQUIRES_SHARDING_FOR_INDEX_CATALOG,
    counts_per_index_writes: false,
    foreign_keys_opt_in_per_connection: false,
    enforces_integer_column_bounds: true,
    tracks_heap_hot_updates: true,
    compresses_large_values_out_of_line: true,
    character_types_share_fk_text_family: true,
};

#[cfg(feature = "native-profile")]
static CONSTRAINT_GUIDANCE: culprit_model::profile::ConstraintGuidance = culprit_model::profile::ConstraintGuidance {
    server_planner_setting: Some(crate::CONSTRAINT_EXCLUSION),
    title: catalog_key!("check.untrusted_constraint.title.not_valid"),
    title_many: catalog_key!("check.untrusted_constraint.title.not_valid_many"),
    summary: |context| {
        if context.inheritance_child {
            catalog_key!("check.untrusted_constraint.summary.planner_child")
        } else if context
            .planner_value
            .is_some_and(|value| matches!(value.trim().to_ascii_lowercase().as_str(), "1" | "true" | "on" | "yes"))
        {
            catalog_key!("check.untrusted_constraint.summary.planner_on")
        } else {
            catalog_key!("check.untrusted_constraint.summary.data_only")
        }
    },
    fix: catalog_key!("check.untrusted_constraint.fix.validate"),
    cost: catalog_key!("check.untrusted_constraint.fix.cost_reads"),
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
        log: WriteLog::Wal,
        log_name: key!("core.engines.log.wal"),
        log_label: key!("core.engines.log_written.wal"),
        missing_costs_note: Some(key!("core.engines.pg_stat_statements.missing_costs_note")),
        errors_note: None,
        runtime_note: key!("core.engines.pg_stat_statements.runtime_note"),
        runtime_histogram_note: None,
        runtime_cache_note: None,
    },
    wait_sampling: Some(WaitSampling::Sessions),
    signal_scope,
    #[cfg(feature = "native-profile")]
    native_readings: Some(&culprit_model::profile::NativeReadingPresentation {
        signal_rules: super::signal_rules::SIGNAL_RULES,
        constraints: Some(&CONSTRAINT_GUIDANCE),
        scoped_signal_label: family::scoped_signal_label,
        storage_file_label,
        wait_report_scope_and_source,
        missing_storage_latency_reason,
        missing_connection_signal_reason,
        missing_unfinished_runs_reason,
        retained_interval_coverage: culprit_model::profile::no_retained_interval_coverage,
        retained_interval_incomplete: culprit_model::profile::no_retained_interval_incomplete,
        retained_interval_plan_switch: culprit_model::profile::no_retained_interval_plan_switch,
    }),
    #[cfg(not(feature = "native-profile"))]
    native_readings: None,
    page_size_kb: Some(8),
    limitation_keys: &[
        catalog_key!("core.engines.postgres.limitation.pg_stat_statements"),
        catalog_key!("core.engines.postgres.limitation.generic_plan"),
        catalog_key!("core.engines.postgres.limitation.logs"),
    ],
    wait_not_per_statement,
    workload_window_start_is_exact_reset: true,
    strips_bracketed_database_prefix: false,
    rounds_windowed_workload_to_intervals: false,
    statement_digests_reset_with_table_counters: false,
    per_node_index_usage_resets: false,
    counter_reset_basis: CounterResetBasis::CompareWithServerStart,
    counter_start_override: |_| None,
    many_keys_phrase: family::many_keys_phrase,
    bulk_insert_phrase: family::BULK_INSERT_PHRASE,
    sequence_allocation_advice: family::sequence_allocation_advice,
    deadlocks_keep_latest_only: false,
    unstable_query_guidance: UnstableQueryGuidance {
        verify_log_key: key!("check.unstable_query.verify.server_log"),
        storage_wait_key: key!("check.unstable_query.wait.storage_checkpoint"),
        referenced_lock: ReferencedKeyLockKind::KeyShare,
        query_store_waits_only: false,
        can_log_slow_waits: true,
        storage_comparison: StorageWaitComparison::Checkpoint,
    },
    connection_churn_spec,
    replica_lag_kind: ReplicaLagKind::WalSlots,
    replica_table_write_counters_unavailable: true,
    storage_file_grouping: StorageFileGrouping::ClusterFiles,
    connection_slot_uses_processes: Some(true),
    session_wait_reports_lock_type: true,
    idle_in_transaction_prevention_advice: family::IDLE_IN_TRANSACTION_ADVICE,
    reader_lock_rcsi_advice: None,
    session_activity: culprit_model::profile::default_session_activity,
    blocking_lock_kind: family::classify_postgres_lock,
    is_lock_wait_type: family::is_postgres_lock_wait,
    is_reader_lock_wait: culprit_model::profile::blocking_codes::no_wait_match,
    wait_log_category_meaning: TextSpec { key: catalog_key!("core.waits.category.log.meaning.postgres"), args: &[] },
    wait_log_category_gist: TextSpec { key: catalog_key!("core.waits.category.log.gist.postgres"), args: &[] },
    explain_aggregate_run_variation: true,
    retains_statement_family_entries: true,
    monitoring: PLAN_POLICY.monitoring,
    session_states: family::SESSION_STATES,
    is_public_progress_phase: family::is_public_maintenance_phase,
    is_public_progress_phase_basis: is_public_postgres_progress_basis,
    is_public_progress_wait: family::is_public_progress_wait,
};

pub static PROFILE: Profile = Profile {
    id: &crate::ID,
    debug_name: "Postgres",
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
    Some(250.0)
}

fn unused_index_advice(_: ServerPolicyInput<'_>, table_kind: Option<&str>) -> String {
    if matches!(table_kind, Some("hypertable" | "timescale-chunk" | "timescale-unresolved")) {
        t!("core.engines.postgres.unused_index.hypertable")
    } else {
        t!("core.engines.postgres.unused_index.concurrently")
    }
}

fn signal_scope(_: ServerPolicyInput<'_>, key: &str) -> culprit_model::MeasurementScope {
    if matches!(key, "connections" | "checkpoints" | "checkpoints-requested") {
        culprit_model::MeasurementScope::Server
    } else {
        culprit_model::MeasurementScope::Database
    }
}

fn lock_history(_: ServerPolicyInput<'_>) -> LockHistory {
    LockHistory { capture: LockCapture::LogLockWaits, label: key!("support.lock_holder.log.postgres") }
}

fn wait_not_per_statement(_: ServerPolicyInput<'_>, category: &str) -> String {
    match culprit_model::WaitClass::from_label(category) {
        Some(culprit_model::WaitClass::Io) => t!("core.engines.postgres.wait_not_per_statement.io"),
        _ => t!("core.engines.postgres.wait_not_per_statement.other", now = t!("core.dashboard.tile.now")),
    }
}

fn index_advice_sources(_: ServerPolicyInput<'_>, _: bool) -> Option<String> {
    Some(t!("core.engines.postgres.index_advice_sources"))
}

fn connection_churn_spec(_: ServerPolicyInput<'_>) -> Option<ConnectionChurnSpec> {
    Some(ConnectionChurnSpec {
        min_per_second: 2.0,
        check_long_session_length: true,
        check_high_pooled_reuse: false,
        check_thread_cache: false,
        detail: ConnectionChurnDetail::SessionLength { explanation: key!("check.connection_churn.detail.postgres") },
        fix: ConnectionChurnFix::Static(key!("check.connection_churn.fix.postgres")),
    })
}

fn change_setting(_: ServerPolicyInput<'_>, name: &str, value: &culprit_model::SettingValue<'_>) -> SettingChange {
    use crate::advice_fragments as frag;
    use culprit_model::{AdviceIdentifierQuote, AdviceSql};

    // ALTER SYSTEM writes postgresql.auto.conf, whose grammar rejects embedded line feeds.
    let text = value.display_text();
    let parts: Vec<_> = name.split('.').collect();
    let sql = (!text.contains(['\0', '\n']) && !parts.contains(&"")).then(|| {
        let mut sql = AdviceSql::builder();
        sql.fragment(frag::ALTER_SYSTEM_SET)
            .qualified_object(&parts, &frag::ADVICE_SYNTAX, AdviceIdentifierQuote::Engine)
            .fragment(frag::family::SETTING_EQUALS)
            .setting_value_literal(value, &frag::ADVICE_SYNTAX)
            .fragment(frag::RELOAD_CONFIG);
        sql.build()
    });
    SettingChange { how: t!("core.engines.postgres.change_setting", name = name, value = text), sql }
}

fn database_setting(
    server: ServerPolicyInput<'_>,
    name: &str,
    value: &culprit_model::SettingValue<'_>,
) -> Option<SettingChange> {
    use crate::advice_fragments as frag;

    let name = USER_SETTINGS.iter().copied().find(|s| s.eq_ignore_ascii_case(name))?;
    let text = value.display_text();
    let sql = (!text.contains('\0')).then(|| {
        let mut sql = frag::family::database_setting(server.database, name);
        if let culprit_model::SettingValue::UserDerived(text) = value {
            sql.value(text.as_ref(), culprit_model::AdviceLiteralStyle::DatabaseSetting);
        } else {
            sql.setting_value_literal(value, &frag::ADVICE_SYNTAX);
        }
        sql.fragment(frag::family::SEMICOLON);
        sql.build()
    });
    Some(SettingChange { how: t!("core.engines.postgres.database_setting", name = name, value = text), sql })
}

fn refresh_statistics(dialect: &dyn Dialect, target: culprit_model::AdviceRelation<'_>) -> Fix {
    Fix {
        summary: t!("core.engines.postgres.refresh_statistics.summary"),
        sql: dialect.refresh_statistics_advice(target).map(|analyze| {
            use crate::advice_fragments as sql;
            let mut b = culprit_model::AdviceSql::builder();
            b.push_advice(analyze)
                .fragment(sql::ALTER_TABLE_ANALYZE)
                .relation(
                    target,
                    &sql::ADVICE_SYNTAX,
                    &GRAMMAR,
                    PLAN.plan_ident_keep_parts,
                    culprit_model::AdviceIdentifierQuote::Engine,
                )
                .fragment(sql::LOWER_ANALYZE_SCALE);
            b.build().into()
        }),
        cost: Some(t!("core.engines.postgres.refresh_statistics.cost")),
    }
}

#[cfg(feature = "native-profile")]
fn wait_report_scope_and_source(period: WaitPolicyPeriod<'_>, _: bool) -> (culprit_model::WaitScope, String) {
    (
        culprit_model::WaitScope::Statements,
        match period.workload_hours {
            Some(hours) => {
                t!("view.waits.source.pg_stat_statements_since_reset", window = culprit_model::since_reset_span(hours))
            }
            None => t!("view.waits.source.pg_stat_statements"),
        },
    )
}

#[cfg(feature = "native-profile")]
fn storage_file_label(kind: culprit_model::FileKind, _: Option<&str>, _: &str) -> String {
    match kind {
        culprit_model::FileKind::Log => t!("view.dashboard.storage.file.wal"),
        culprit_model::FileKind::Temp => t!("view.dashboard.storage.file.temp"),
        _ => t!("view.dashboard.storage.file.data"),
    }
}

#[cfg(feature = "native-profile")]
fn missing_storage_latency_reason(track_io_timing_off: bool, _: bool, _: &str) -> String {
    if track_io_timing_off { t!("view.dashboard.storage.postgres_untimed") } else { t!("view.dashboard.storage.none") }
}

#[cfg(feature = "native-profile")]
fn missing_connection_signal_reason(input: ConnectionSignalInput<'_>) -> String {
    if !culprit_model::version_at_least(input.version, [14, 0, 0]) {
        t!("view.dashboard.connections.postgres_old")
    } else {
        t!("view.dashboard.connections.none")
    }
}

#[cfg(feature = "native-profile")]
fn missing_unfinished_runs_reason(_: bool, _: Option<&str>, _: &str) -> String {
    t!("view.dashboard.failures.postgres")
}

#[cfg(feature = "native-profile")]
fn table_ddl_generated_column_clauses(nullable: bool, default: Option<&str>) -> Option<culprit_model::AdviceSql> {
    use crate::advice_fragments::{self as frag, family as fam};
    let nullability = if nullable { fam::NULL_KW } else { fam::NOT_NULL };
    let mut b = culprit_model::AdviceSql::builder();
    match default {
        Some(expr) if expr.starts_with("nextval(") => {
            b.fragment(nullability).fragment(fam::DEFAULT_KW).expression(expr);
        }
        Some(expr) => {
            b.fragment(frag::GENERATED_ALWAYS_AS_OPEN)
                .expression(expr)
                .fragment(frag::GENERATED_STORED_SPACE)
                .fragment(nullability);
        }
        None => {
            b.fragment(frag::GENERATED_BY_DEFAULT_IDENTITY).fragment(nullability);
        }
    }
    Some(b.build())
}

fn mutating_function(_: &str) -> bool {
    false
}

fn leading_wildcard_wording(named: bool, column: &str) -> Message {
    message!(
        "insight.leading_wildcard.fix.postgres",
        named = MessageValue::keyword(if named { "true" } else { "other" }),
        column = column
    )
}

fn non_sargable_advice(input: culprit_model::NonSargableAdviceInput<'_>) -> Message {
    message!(
        "insight.non_sargable.fix.postgres",
        column = input.column,
        table = input.table,
        function = input.lowercase_function
    )
}

fn statistics_advice(input: culprit_model::StatisticsAdviceInput<'_>) -> (Message, Option<culprit_model::AdviceSql>) {
    let table = input.table_label();
    if input.on_expression {
        return (message!("insight.misestimate.fix.postgres_expression", table = &table), input.refresh());
    }
    if input.columns.len() < 2 {
        return (message!("insight.misestimate.fix.postgres", table = &table), input.refresh());
    }
    let sql = input.target.map(|target| {
        use crate::advice_fragments as sql;
        use culprit_model::AdviceIdentifierQuote::Engine;
        let mut b = culprit_model::AdviceSql::builder();
        let syntax = &sql::ADVICE_SYNTAX;
        let keep = PLAN.plan_ident_keep_parts;
        b.fragment(sql::family::ANALYZE)
            .relation(target, syntax, &GRAMMAR, keep, Engine)
            .fragment(sql::STATS_OPEN)
            .schema_object(input.statistic_name("", "_stats"), culprit_model::AdviceIdentifierQuote::Regular)
            .fragment(sql::DEPENDENCIES);
        input.write_columns(&mut b, syntax);
        b.fragment(sql::STATS_FROM)
            .relation(target, syntax, &GRAMMAR, keep, Engine)
            .fragment(syntax.semicolon)
            .fragment(syntax.newline)
            .fragment(sql::family::ANALYZE)
            .relation(target, syntax, &GRAMMAR, keep, Engine)
            .fragment(syntax.semicolon);
        b.build()
    });
    (message!("insight.misestimate.fix.postgres_columns", table = &table), sql)
}

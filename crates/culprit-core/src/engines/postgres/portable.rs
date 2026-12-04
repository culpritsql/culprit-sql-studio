//! Portable PostgreSQL policy, proven alongside the legacy trait during staging.

use super::{Postgres, USER_SETTINGS};
use crate::engines::PlanCoverageWording;
use crate::engines::{DateCastIndexUse, ParallelWorkerRows, ParallelWorkerUnit};
use crate::{
    Ability, Dialect, EngineAbilities, Fix, SessionAction, catalog_key,
    dialect::grammar::{
        Backslash::{Escapes, Literal},
        DashCommentRule,
        DoubleQuote::Identifier,
        GrammarProfile, IdentifierQuote, PredicateCase, PreviewLimit, ReadSafetyProfile, SettingTextLiteral, SqlMode,
    },
    engines::{
        CheckSupport, CleanupEvidence, ConnectionChurnDetail, ConnectionChurnFix, ConnectionChurnSpec,
        ConstraintValidation, CounterResetBasis, IndexWriteAccounting, LockCapture, LockHistory, OnlineIndexDdlKind,
        PartitionTail, PlanningStep, ProductDescriptor, QueryFamilyGrouping, ReadUnit, ReferencedKeyLockKind,
        ReplicaLagKind, SessionIdFormat, SettingChange, StatisticsFreshness, StorageFileGrouping,
        StorageWaitComparison, TextSpec, UnstableQueryGuidance, UuidStorage, WaitSampling, WriteLog, WriteRows,
        pg_identifiers::{self, family},
        profile::{
            self, CapabilityProfile, CatalogProfile, ConnectValues, ConnectionProfile, ConnectionSignalInput,
            EvidenceValues, PlanCostInput, PlanProfile, Profile, RefusalKeys, ReportingProfile, ServerPolicyInput,
            StatementMetricValues,
        },
        timescale::Timescale,
    },
    key, t,
};
#[cfg(feature = "telemetry")]
use crate::{
    dialect::{CreateIndexGrammar, MaintenanceGrammar},
    engines::profile::WaitPolicyPeriod,
};

pub(in crate::engines) const PRIMARY_PRODUCT: ProductDescriptor = ProductDescriptor {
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

pub(in crate::engines) static PRODUCTS: &[ProductDescriptor] = &[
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

pub(in crate::engines) static CONNECTION: ConnectionProfile = ConnectionProfile {
    connection_options: &[("culpritaggregatefreshness", TIMESCALE_FRESHNESS_OPTION)],
    default_database: "postgres",
    system_databases: &["template0", "template1"],
    default_port: Some(5432),
    connection_security: Some(family::TLS),
    session_advice: family::session_reset_advice,
    connect: ConnectValues {
        choice: "PostgreSQL",
        file: false,
        ssh: true,
        example: "postgres://app@db.example.com:5432/shop",
        accepts: key!("core.engines.postgres.accepts"),
    },
    session_actions: &[SessionAction::Cancel, SessionAction::Terminate],
    session_id_format: SessionIdFormat::NativeId,
    #[cfg(feature = "telemetry")]
    live_session_id: SessionIdFormat::display,
    validate_session_id: profile::validate_numeric_session_id,
    waiting_state: "active",
    validates_statements_on_server: false,
    server_read_statements: &["SELECT"],
    entra_allowed_host_suffixes: &[
        ".postgres.database.azure.com",
        ".postgres.database.usgovcloudapi.net",
        ".postgres.database.chinacloudapi.cn",
    ],
    azure_database_label: "Azure Database for PostgreSQL",
    azure_resource_type: Some("Microsoft.DBforPostgreSQL/flexibleServers"),
    read_safety: &READ_SAFETY,
};

static TIMESCALE_PER_CHUNK: Timescale = Timescale { per_chunk: true };
static TIMESCALE_WITHOUT_PER_CHUNK: Timescale = Timescale { per_chunk: false };

pub(in crate::engines) static PLAN: PlanProfile = PlanProfile {
    catalog_numbers: crate::engines::PlanCatalogNumbers { logical_table_row_estimates: false, parallel_settings: None },
    plan_work_threshold,
    infer_unqualified_catalog_objects: false,
    date_cast_index_use: DateCastIndexUse::TreatAsWrapped,
    parallel_worker_rows: Some(ParallelWorkerRows { includes_leader: false, unit: ParallelWorkerUnit::Processes }),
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
    deadlock_retry_detail: Some(family::DEADLOCK_RETRY_DETAIL),
    deadlock_limitation: Some(TextSpec { key: catalog_key!("core.engines.postgres.deadlocks"), args: &[] }),
    dialect: &Postgres,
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
    redact_parameter_type_schema: false,
    redact_xml_plan: false,
};

pub(in crate::engines) static GRAMMAR: GrammarProfile = GrammarProfile {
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
    reserved_identifiers: pg_identifiers::POSTGRES,
    dollar_quote: crate::dialect::DollarQuote::IdentifierTag,
    unicode_quotes: None,
    parenthesized_parameter_prefixes: b"",
    e_prefixed_string_escapes: true,
    escape_string_continuation_space: b" \t\x0b\x0c",
    hash_line_comment: crate::dialect::HashLineComment::Disabled,
    slash_line_comments: false,
    line_comment_end: crate::dialect::LineCommentEnd::CrOrLf,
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
    counter_update_last_insert_id: false,
    implicit_statement_boundary: None,
    #[cfg(feature = "telemetry")]
    maintenance: MaintenanceGrammar {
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
    },
};

pub(in crate::engines) static READ_SAFETY: ReadSafetyProfile = ReadSafetyProfile {
    mutating_function,
    read_starts: family::READ_STARTS,
    side_effect_functions: family::SIDE_EFFECT_FUNCTIONS,
    side_effect_family: family::side_effect_family,
    deny_advisory_function_names: true,
    deny_explain_pragma: false,
    deny_next_value_for: false,
};

pub(in crate::engines) static CATALOG: CatalogProfile = CatalogProfile {
    tables_dataset_proves_statistics_coverage: true,
    inactive_index_state: family::inactive_index_state,
    hide_index: family::hide_index,
    unused_index_advice,
    change_setting,
    default_setting_values: &[],
    database_setting,
    supports_online_rebuild: family::supports_online_rebuild,
    refresh_statistics,
    index_advice_sources,
    metadata_only_type_widening: family::metadata_only_type_widening,
    force_plan_sql: family::force_plan_sql,
    is_large_value_column_type: family::is_large_value_column_type,
    #[cfg(feature = "telemetry")]
    table_ddl_generated_column_clauses,
    #[cfg(feature = "telemetry")]
    index_clustering_keywords: ["", ""],
    fk_type_affinity: family::fk_type_affinity,
};

pub(in crate::engines) static CAPABILITIES: CapabilityProfile = CapabilityProfile {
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
    estimated_plans_label: catalog_key!("core.engines.estimated_plans.explain"),
    advisor_strips_database_prefix: false,
    foreign_key_requires_backing_index: false,
    requires_native_index_definition: false,
    online_index_ddl: OnlineIndexDdlKind::PostgresConcurrently,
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
        index_usage_or_filtered: true,
        scan_heavy: true,
        btree_duplicate_or_fk: true,
        stale_stats: true,
        config: true,
        server_posture: true,
        network_and_backup_posture: true,
        operational_signals: true,
        chatty_query: true,
        query_plans_or_regression: true,
        failing_query: false,
        large_rows_or_log_or_planning: true,
        untrusted_or_query_family: true,
    },
    preserves_generated_index_name_case: false,
    requires_sharding_for_index_catalog: false,
    counts_per_index_writes: false,
    foreign_keys_opt_in_per_connection: false,
    enforces_integer_column_bounds: true,
    tracks_heap_hot_updates: true,
    compresses_large_values_out_of_line: true,
    character_types_share_fk_text_family: true,
};

pub(in crate::engines) static REPORTING: ReportingProfile = ReportingProfile {
    unavailable_wait_categories: None,
    query_family_grouping: Some(QueryFamilyGrouping::NormalizedValueLists),
    lock_history,
    integrity_history_note: None,
    statement_metrics: StatementMetricValues {
        planning: PlanningStep::Planning,
        planning_label: key!("core.engines.planning.planning"),
        planning_setting: Some("pg_stat_statements.track_planning"),
        compilation_history: false,
        reads: ReadUnit::Pages,
        reads_label: key!("common.metric.pages_read_per_run"),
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
    #[cfg(feature = "telemetry")]
    scoped_signal_label: family::scoped_signal_label,
    page_size_kb: Some(8),
    limitation_keys: &[
        catalog_key!("core.engines.postgres.limitation.pg_stat_statements"),
        catalog_key!("core.engines.postgres.limitation.generic_plan"),
        catalog_key!("core.engines.postgres.limitation.logs"),
    ],
    wait_not_per_statement,
    #[cfg(feature = "telemetry")]
    storage_file_label,
    missing_storage_latency_reason,
    missing_connection_signal_reason,
    missing_unfinished_runs_reason,
    workload_window_start_is_exact_reset: true,
    #[cfg(feature = "telemetry")]
    wait_report_scope_and_source,
    strips_bracketed_database_prefix: false,
    rounds_windowed_workload_to_intervals: false,
    statement_digests_reset_with_table_counters: false,
    per_node_index_usage_resets: false,
    counter_reset_basis: CounterResetBasis::CompareWithServerStart,
    unknown_counter_start_key,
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
    failing_query_windowed_aborts_without_codes: false,
    replica_lag_kind: ReplicaLagKind::WalSlots,
    replica_table_write_counters_unavailable: true,
    storage_file_grouping: StorageFileGrouping::PostgresClusterFiles,
    connection_slot_uses_processes: Some(true),
    session_wait_reports_lock_type: true,
    idle_in_transaction_prevention_advice: family::IDLE_IN_TRANSACTION_ADVICE,
    reader_lock_rcsi_advice: None,
    numbers_query_store_plans: false,
    wait_log_category_meaning: TextSpec { key: catalog_key!("core.waits.category.log.meaning.postgres"), args: &[] },
    wait_log_category_gist: TextSpec { key: catalog_key!("core.waits.category.log.gist.postgres"), args: &[] },
    explain_aggregate_run_variation: true,
    compilation_recheck_directive: None,
    retains_statement_family_entries: true,
    unqualified_monitoring_relations: family::MONITORING_RELATIONS,
};

#[cfg(feature = "telemetry")]
const ARCHIVE_PLACEHOLDERS: &[&str] = crate::source_id::archive_sources![
    crate::source_id::TABLES,
    crate::source_id::INDEXES,
    crate::source_id::COLUMNS,
    crate::source_id::FOREIGN_KEYS,
    crate::source_id::TABLE_STORAGE,
    crate::source_id::CONSTRAINTS,
    crate::source_id::TIMESCALE_HYPERTABLES,
    crate::source_id::TIMESCALE_CHUNKS,
    crate::source_id::TIMESCALE_INDEXES,
    crate::telemetry::TIMESCALE_JOBS_SOURCE,
    crate::telemetry::TIMESCALE_JOB_RUNS_SOURCE,
    crate::telemetry::TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE,
    crate::source_id::WORKLOAD,
    crate::source_id::QUERY_COSTS,
    crate::source_id::SETTINGS,
    crate::source_id::ADVICE_SETTINGS,
    crate::source_id::SHARED_MEMORY_ALLOCATIONS,
    crate::source_id::READABLE_SECONDARY_RECOVERY,
    crate::source_id::DATABASE_STATS,
    crate::source_id::CHECKPOINTS,
    crate::source_id::OPEN_TRANSACTIONS,
    crate::source_id::CLEANUP_SLOTS,
    crate::source_id::CLEANUP_PREPARED,
    crate::source_id::FILE_LATENCY,
    crate::source_id::SESSIONS,
    crate::source_id::REPLICATION,
    crate::source_id::SEQUENCE_CAPACITY,
    crate::source_id::MULTIXACTS,
    crate::source_id::ARCHIVER,
    crate::source_id::SUBSCRIPTION_ERRORS,
    crate::source_id::STANDBY_CONFLICTS,
];

pub(in crate::engines) static PROFILE: Profile = Profile {
    products: PRODUCTS,
    connection: &CONNECTION,
    plan: &PLAN,
    grammar: &GRAMMAR,
    wire_sql_syntax: "postgres",
    catalog: &CATALOG,
    capabilities: &CAPABILITIES,
    reporting: &REPORTING,
    #[cfg(feature = "telemetry")]
    archive_placeholder_sources: ARCHIVE_PLACEHOLDERS,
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

fn signal_scope(_: ServerPolicyInput<'_>, key: &str) -> crate::MeasurementScope {
    if matches!(key, "connections" | "checkpoints" | "checkpoints-requested") {
        crate::MeasurementScope::Server
    } else {
        crate::MeasurementScope::Database
    }
}

fn lock_history(_: ServerPolicyInput<'_>) -> LockHistory {
    LockHistory { capture: LockCapture::LogLockWaits, label: key!("support.lock_holder.log.postgres") }
}

fn wait_not_per_statement(_: ServerPolicyInput<'_>, category: &str) -> String {
    match category {
        "io" => t!("core.engines.postgres.wait_not_per_statement.io"),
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
        detail: ConnectionChurnDetail::PostgresSessionLength,
        fix: ConnectionChurnFix::Static(key!("check.connection_churn.fix.postgres")),
    })
}

fn change_setting(_: ServerPolicyInput<'_>, name: &str, value: &str) -> SettingChange {
    // ALTER SYSTEM writes postgresql.auto.conf, whose grammar rejects embedded line feeds.
    let literal = GRAMMAR.setting_literal(value).filter(|_| !value.contains('\n'));
    SettingChange {
        how: t!("core.engines.postgres.change_setting", name = name, value = value),
        sql: literal.map(|literal| format!("ALTER SYSTEM SET {name} = {literal};\nSELECT pg_reload_conf();")),
    }
}

fn database_setting(server: ServerPolicyInput<'_>, name: &str, value: &str) -> Option<SettingChange> {
    if !USER_SETTINGS.iter().any(|s| s.eq_ignore_ascii_case(name)) {
        return None;
    }
    Some(SettingChange {
        how: t!("core.engines.postgres.database_setting", name = name, value = value),
        sql: GRAMMAR
            .setting_literal(value)
            .map(|literal| format!("ALTER DATABASE {} SET {name} = {literal};", Postgres.quote(server.database))),
    })
}

fn refresh_statistics(dialect: &dyn Dialect, target: &str) -> Fix {
    Fix {
        summary: t!("core.engines.postgres.refresh_statistics.summary"),
        sql: dialect
            .refresh_statistics(target)
            .map(|analyze| format!("{analyze}\nALTER TABLE {target} SET (autovacuum_analyze_scale_factor = 0.02);")),
        cost: Some(t!("core.engines.postgres.refresh_statistics.cost")),
    }
}

#[cfg(feature = "telemetry")]
fn wait_report_scope_and_source(period: WaitPolicyPeriod<'_>, _: bool) -> (crate::WaitScope, String) {
    (
        crate::WaitScope::Statements,
        match period.workload_hours {
            Some(hours) => {
                t!("view.waits.source.pg_stat_statements_since_reset", window = crate::since_reset_span(hours))
            }
            None => t!("view.waits.source.pg_stat_statements"),
        },
    )
}

#[cfg(feature = "telemetry")]
fn storage_file_label(kind: crate::FileKind, _: Option<&str>, _: &str) -> String {
    match kind {
        crate::FileKind::Log => t!("view.dashboard.storage.file.wal"),
        crate::FileKind::Temp => t!("view.dashboard.storage.file.temp"),
        _ => t!("view.dashboard.storage.file.data"),
    }
}

fn missing_storage_latency_reason(track_io_timing_off: bool, _: bool, _: &str) -> String {
    if track_io_timing_off { t!("view.dashboard.storage.postgres_untimed") } else { t!("view.dashboard.storage.none") }
}

fn missing_connection_signal_reason(input: ConnectionSignalInput<'_>) -> String {
    if !crate::version_at_least(input.version, [14, 0, 0]) {
        t!("view.dashboard.connections.postgres_old")
    } else {
        t!("view.dashboard.connections.none")
    }
}

fn missing_unfinished_runs_reason(_: bool, _: Option<&str>, _: &str) -> String {
    t!("view.dashboard.failures.postgres")
}

#[cfg(feature = "telemetry")]
fn table_ddl_generated_column_clauses(nullability: &str, default: Option<&str>) -> Option<Vec<String>> {
    Some(match default {
        Some(expr) if expr.starts_with("nextval(") => vec![nullability.into(), format!("DEFAULT {expr}")],
        Some(expr) => vec![format!("GENERATED ALWAYS AS ({expr}) STORED"), nullability.into()],
        None => vec!["GENERATED BY DEFAULT AS IDENTITY".into(), nullability.into()],
    })
}

fn mutating_function(_: &str) -> bool {
    false
}

fn unknown_counter_start_key(_: ServerPolicyInput<'_>) -> Option<&'static str> {
    None
}

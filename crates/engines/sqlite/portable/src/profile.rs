//! SQLite's portable connection, catalog, plan and reporting policies.

use crate::{
    ID,
    dialect::{GRAMMAR, READ_SAFETY, Sqlite},
};
#[cfg(feature = "native-profile")]
use culprit_model::WaitScope;
use culprit_model::dialect::Dialect;
use culprit_model::profile::{
    CapabilityProfile, CatalogProfile, ConnectValues, ConnectionProfile, DateCastIndexUse, EvidenceValues,
    PlanCoverageWording, PlanProfile, RefusalKeys, ReportingProfile, ServerPolicyInput, StatementMetricValues,
    validate_numeric_session_id,
};
#[cfg(feature = "native-profile")]
use culprit_model::profile::{
    WaitPolicyPeriod, default_missing_connection_signal_reason, default_missing_unfinished_runs_reason,
    no_storage_latency_samples, storage_file_name,
};
use culprit_model::{
    Ability, CheckSupport, CleanupEvidence, ConnectionChurnDetail, ConnectionChurnFix, ConnectionChurnSpec,
    ConstraintValidation, CounterResetBasis, EngineAbilities, Fix, IndexState, IndexWriteAccounting, LockCapture,
    LockHistory, MeasurementScope, PartitionTail, PlanPolicy, PlanningStep, ProductDescriptor, Profile, ReadUnit,
    ReferencedKeyLockKind, ReplicaLagKind, SequenceAllocationAdvice, SessionIdFormat, SettingChange,
    StatisticsFreshness, StorageFileGrouping, StorageWaitComparison, TextSpec, UnstableQueryGuidance, WriteLog,
    WriteRows, catalog_key, key, t,
};
use culprit_model::{i18n::Message, message};

const PRIMARY_PRODUCT: ProductDescriptor = ProductDescriptor {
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
};

static PRODUCTS: &[ProductDescriptor] = &[PRIMARY_PRODUCT];

static DATABASE_FILE: culprit_model::profile::FileConnection = culprit_model::profile::FileConnection {
    extensions: &["db", "sqlite", "sqlite3", "db3"],
    prefix: "sqlite:",
    prefixed_path: |input| {
        ["jdbc:sqlite:", "sqlite://", "sqlite:", "file:"].iter().find_map(|prefix| {
            let (head, path) = input.split_at_checked(prefix.len())?;
            head.eq_ignore_ascii_case(prefix).then(|| path.strip_prefix("file:").unwrap_or(path))
        })
    },
    invalid_path: catalog_key!("engine.connstr.sqlite_path"),
};

static CONNECTION: ConnectionProfile = ConnectionProfile {
    display: culprit_model::profile::ConnectionDisplay {
        public_editions: &[],
        compatibility_label: None,
        check_family: None,
        saved_product: None,
        #[cfg(feature = "native-profile")]
        external_history_hint: Some(key!("cli.connections.sqlite_history")),
        #[cfg(not(feature = "native-profile"))]
        external_history_hint: None,
        url_schemes: &[],
        semicolon_jdbc_schemes: &[],
        jtds_jdbc_schemes: &[],
        supports_libpq_properties: false,
        supports_ado_server_properties: false,
        ado_host_keyword_selects_engine: false,
        compatible_wire_engines: &[],
        inferred_host_suffixes: &[],
        inferred_host_tokens: &[],
        passwordless_cloud_host_promotes_to_entra: false,
        ads_default_provider: false,
        ads_providers: &[],
        dbeaver_matches_driver: culprit_model::profile::no_driver_match,
        datagrip_matches_driver: culprit_model::profile::no_driver_match,
        parse_server_endpoint: None,
    },
    selection_aliases: &[],
    connection_options: &[],
    ignored_connection_options: &[],
    default_database: "main",
    system_databases: PLAN_POLICY.system_databases,
    default_port: None,
    connection_security: None,
    session_advice: |_| None,
    connect: ConnectValues {
        choice: "SQLite",
        file: Some(&DATABASE_FILE),
        ssh: false,
        example: "~/code/shop/db/production.sqlite3",
        accepts: key!("core.engines.sqlite.accepts"),
    },
    session_actions: &[],
    session_id_format: SessionIdFormat::NativeId,
    validate_session_id: validate_numeric_session_id,
    validate_session_generation: None,
    waiting_state: "active",
    validates_statements_on_server: false,
    server_read_statements: &["SELECT"],
    #[cfg(feature = "native-profile")]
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
    #[cfg(not(feature = "native-profile"))]
    authentication: None,
    connection_auth_selector: None,
    connection_auth_selector_values: &[],
    unsupported_auth_selector_values: &[],
    application_intent_option: None,
    entra_allowed_host_suffixes: &[],
    allows_redirect_target: None,
    azure_database_label: "SQLite",
    #[cfg(feature = "native-profile")]
    cloud_discovery: Some(&culprit_model::profile::CloudDiscovery {
        azure: Err(culprit_model::catalog_key!("engine.connstr.sqlite_path")),
        rds: Err(culprit_model::catalog_key!("engine.connstr.sqlite_path")),
    }),
    #[cfg(not(feature = "native-profile"))]
    cloud_discovery: None,
    read_safety: &READ_SAFETY,
};

static PLAN: PlanProfile = PlanProfile {
    system_relation: |_, _, relation| relation.get(..7).is_some_and(|prefix| prefix.eq_ignore_ascii_case("sqlite_")),
    catalog_numbers: culprit_model::profile::PlanCatalogNumbers {
        logical_table_row_estimates: false,
        parallel_settings: None,
    },
    plan_work_threshold: |_| None,
    infer_unqualified_catalog_objects: false,
    date_cast_index_use: DateCastIndexUse::TreatAsWrapped,
    parallel_worker_rows: None,
    leading_wildcard_advice: Some(culprit_model::LeadingWildcardAdvice::text(leading_wildcard_wording)),
    plan_export_flavor_labels: &[],
    coverage_wording: PlanCoverageWording {
        generic_override: Some(catalog_key!("insight.note.generic_sqlite")),
        regular: Some(|_| Some(catalog_key!("insight.note.sqlite"))),
    },
    non_sargable_advice,
    statistics_advice: None,
    spill_advice: None,
    query_work: &culprit_model::PlanQueryWork::NONE,
    unsupported_format: None,
    deadlock_retry_detail: Some(TextSpec {
        key: catalog_key!("core.deadlock.fix.retry.detail_code"),
        args: &[("code", "SQLITE_BUSY")],
    }),
    deadlock_limitation: None,
    keeps_deadlock_collection_sentence: |_| false,
    dialect: &Sqlite,
    parent_advice_kinds: &[],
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
    deadlock_write_lock_hint_sql: "BEGIN IMMEDIATE;",
    has_uncosted_plan_sort_and_temp_steps: false,
    supports_memory_grant_feedback: false,
    nested_loop_conditions_support_cross_join_inference: false,
    redact_database_qualifiers: false,
    preserve_subplan_references: false,
    redact_function_to_two_parts: false,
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
    plan_ident_keep_parts: 1,
    plan_text_syntax: culprit_model::plan::plan_redaction_codes::TEXT_SYNTAX_BAR_TREE,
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
    unused_index_advice,
    change_setting,
    public_setting_states: &[
        "delete",
        "truncate",
        "persist",
        "memory",
        "wal",
        "off",
        "UTF-8",
        "UTF-16le",
        "UTF-16be",
        "none",
        "full",
        "incremental",
        "normal",
        "extra",
        "exclusive",
    ],
    default_setting_values: &[],
    database_setting: |_, _, _| None,
    supports_online_rebuild: |_| false,
    refresh_statistics,
    index_advice_sources,
    metadata_only_type_widening: |_, _, _, _| false,
    force_plan_sql: |_, _| None,
    is_large_value_column_type: |_| false,
    #[cfg(feature = "native-profile")]
    table_ddl: Some(&culprit_model::profile::TableDdlProfile {
        table_ddl_generated_column_clauses: |_, _| None,
        index_clustering_keywords: ["", ""],
    }),
    #[cfg(not(feature = "native-profile"))]
    table_ddl: None,
    fk_type_affinity,
};

static CAPABILITIES: CapabilityProfile = CapabilityProfile {
    capability_labels: &[],
    query_log_status: Some(crate::query_log::status),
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
        index_usage: false,
        filtered_scan: false,
        scan_heavy: false,
        duplicate_index: true,
        unindexed_foreign_key: true,
        plan_insights: true,
        repeated_request: true,
        stale_stats: false,
        config: true,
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
    preserves_generated_index_name_case: PLAN_POLICY.preserves_generated_index_name_case,
    requires_sharding_for_index_catalog: PLAN_POLICY.requires_sharding_for_index_catalog,
    counts_per_index_writes: false,
    foreign_keys_opt_in_per_connection: true,
    enforces_integer_column_bounds: false,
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
        compilation_history: false,
        reads: PLAN_POLICY.read_unit,
        reads_label: PLAN_POLICY.read_per_run_key,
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
    #[cfg(feature = "native-profile")]
    native_readings: Some(&culprit_model::profile::NativeReadingPresentation {
        signal_rules: &[],
        constraints: None,
        scoped_signal_label: |_, _| None,
        storage_file_label: storage_file_name,
        wait_report_scope_and_source,
        missing_storage_latency_reason: no_storage_latency_samples,
        missing_connection_signal_reason: default_missing_connection_signal_reason,
        missing_unfinished_runs_reason: default_missing_unfinished_runs_reason,
        retained_interval_coverage: culprit_model::profile::no_retained_interval_coverage,
        retained_interval_incomplete: culprit_model::profile::no_retained_interval_incomplete,
        retained_interval_plan_switch: culprit_model::profile::no_retained_interval_plan_switch,
    }),
    #[cfg(not(feature = "native-profile"))]
    native_readings: None,
    page_size_kb: None,
    limitation_keys: &[
        catalog_key!("core.engines.sqlite.limitation.connections"),
        catalog_key!("core.engines.sqlite.limitation.library"),
        catalog_key!("core.engines.sqlite.limitation.access_paths"),
        catalog_key!("core.engines.sqlite.limitation.wal"),
    ],
    wait_not_per_statement,
    workload_window_start_is_exact_reset: false,
    strips_bracketed_database_prefix: false,
    rounds_windowed_workload_to_intervals: false,
    statement_digests_reset_with_table_counters: false,
    per_node_index_usage_resets: false,
    counter_reset_basis: CounterResetBasis::ServerRestart,
    counter_start_override: |_| None,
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
    replica_lag_kind: ReplicaLagKind::None,
    replica_table_write_counters_unavailable: false,
    storage_file_grouping: StorageFileGrouping::NamedFiles,
    connection_slot_uses_processes: None,
    session_wait_reports_lock_type: true,
    idle_in_transaction_prevention_advice: TextSpec {
        key: catalog_key!("core.blocking.advice.prevent.sqlite"),
        args: &[],
    },
    reader_lock_rcsi_advice: None,
    session_activity: culprit_model::profile::default_session_activity,
    blocking_lock_kind: culprit_model::profile::blocking_codes::no_lock_kind,
    is_lock_wait_type: culprit_model::profile::blocking_codes::no_wait_match,
    is_reader_lock_wait: culprit_model::profile::blocking_codes::no_wait_match,
    wait_log_category_meaning: TextSpec { key: catalog_key!("core.waits.category.log.meaning.sqlite"), args: &[] },
    wait_log_category_gist: TextSpec { key: catalog_key!("core.waits.category.log.gist.sqlite"), args: &[] },
    explain_aggregate_run_variation: false,
    retains_statement_family_entries: false,
    monitoring: PLAN_POLICY.monitoring,
    session_states: &[],
    is_public_progress_phase: culprit_model::profile::no_public_progress_text,
    is_public_progress_phase_basis: culprit_model::profile::no_public_progress_text,
    is_public_progress_wait: culprit_model::profile::no_public_progress_text,
};

pub static PROFILE: Profile = Profile {
    id: &ID,
    debug_name: "Sqlite",
    products: PRODUCTS,
    connection: &CONNECTION,
    plan: &PLAN,
    grammar: &GRAMMAR,
    wire_sql_syntax: "sqlite",
    catalog: &CATALOG,
    capabilities: &CAPABILITIES,
    reporting: &REPORTING,
};

pub static PLAN_POLICY: PlanPolicy = PlanPolicy {
    id: &ID,
    plan: &PLAN,
    label: PRIMARY_PRODUCT.label,
    native_plan_extension: PLAN.native_plan_extension,
    preserves_generated_index_name_case: false,
    requires_sharding_for_index_catalog: false,
    grammar: &GRAMMAR,
    system_databases: &[],
    products: PRODUCTS,
    read_unit: ReadUnit::Pages,
    read_per_run_key: key!("common.metric.pages_read_per_run"),
    monitoring: culprit_model::MonitoringProfile {
        schemas: &[],
        relations: &["sqlite_master", "sqlite_schema", "sqlite_temp_master"],
        relation_prefixes: &["pragma_"],
        statement_keywords: &["pragma"],
        functions: &["sqlite_version"],
        bookkeeping_tables: culprit_model::MonitoringProfile::PORTABLE.bookkeeping_tables,
    },
};

fn unused_index_advice(_server: ServerPolicyInput<'_>, _table_kind: Option<&str>) -> String {
    t!("core.engines.sqlite.unused_index")
}

fn change_setting(_: ServerPolicyInput<'_>, name: &str, value: &culprit_model::SettingValue<'_>) -> SettingChange {
    use crate::advice_fragments as frag;

    let mut sql = culprit_model::AdviceSql::builder();
    sql.fragment(frag::PRAGMA)
        .schema_object(name, culprit_model::AdviceIdentifierQuote::Regular)
        .fragment(frag::SETTING_EQUALS)
        .setting_value_pragma(value)
        .fragment(frag::SEMICOLON);
    SettingChange {
        how: t!("core.engines.sqlite.change_setting", name = name, value = value.display_text()),
        sql: Some(sql.build()),
    }
}

fn refresh_statistics(dialect: &dyn Dialect, target: culprit_model::AdviceRelation<'_>) -> Fix {
    Fix {
        summary: t!("core.engines.sqlite.refresh_statistics.summary"),
        sql: dialect.refresh_statistics_advice(target).map(Into::into),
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

#[cfg(feature = "native-profile")]
fn wait_report_scope_and_source(_period: WaitPolicyPeriod<'_>, _attributed: bool) -> (WaitScope, String) {
    (WaitScope::SinceStartup, t!("view.waits.source.sqlite"))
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

fn leading_wildcard_wording(_: bool, _: &str) -> Message {
    message!("insight.leading_wildcard.fix.sqlite")
}

fn non_sargable_advice(input: culprit_model::NonSargableAdviceInput<'_>) -> Message {
    message!(
        "insight.non_sargable.fix.sqlite",
        column = input.column,
        table = input.table,
        function = input.lowercase_function
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn narrow_plan_registration_uses_the_owner_values() {
        assert_eq!(PLAN_POLICY.id(), ID);
        assert_eq!(PLAN_POLICY.label(), "SQLite");
        assert_eq!(PLAN_POLICY.native_plan_extension(), None);
        assert_eq!(PLAN_POLICY.read_unit(), ReadUnit::Pages);
        assert!(std::ptr::eq(PLAN_POLICY.grammar(), &GRAMMAR));
        assert!(std::ptr::eq(PLAN_POLICY.products(), PROFILE.products()));
    }

    #[test]
    fn connection_profile_keeps_its_route_facts() {
        assert_eq!(PROFILE.default_port(), None);
        assert!(PROFILE.connection_security().is_none());
        assert!(PROFILE.connection.connect.file.is_some());
    }

    #[test]
    fn sqlite_profile_declares_sqlite_own_platform_lock_and_replication_facts() {
        assert_eq!(PROFILE.azure_database_label(), "SQLite");
        assert!(!PROFILE.azure_database_label().contains("Azure"));
        assert_eq!(PROFILE.deadlock_write_lock_hint_sql(), "BEGIN IMMEDIATE;");
        assert!(!PROFILE.deadlock_write_lock_hint_sql().contains("FOR UPDATE"));
        assert_eq!(PROFILE.replica_lag_kind(), ReplicaLagKind::None);
    }
}

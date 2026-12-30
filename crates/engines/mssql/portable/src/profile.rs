//! SQL Server's portable connection, catalog, plan and reporting policies.

use crate::{
    ID,
    dialect::{GRAMMAR, Mssql, READ_SAFETY},
};
use culprit_model::dialect::Dialect;
use culprit_model::profile::{
    CapabilityProfile, CatalogProfile, ClassifiedLockKind, ConnectValues, ConnectionProfile, DateCastIndexUse,
    EvidenceValues, LockScope, ParallelWorkerRows, ParallelWorkerUnit, PlanCostInput, PlanCoverageWording, PlanProfile,
    RefusalKeys, ReportingProfile, ServerPolicyInput, StatementMetricValues, TlsModeValues, TlsValues, TypeParameters,
    validate_numeric_session_id,
};
#[cfg(feature = "native-profile")]
use culprit_model::profile::{
    WaitPolicyPeriod, default_missing_connection_signal_reason, default_missing_unfinished_runs_reason,
    no_storage_latency_samples, wait_per_unit,
};
use culprit_model::{
    Capability, CleanupEvidence, ConstraintValidation, EngineAbilities, Fix, IndexState, IndexWriteAccounting,
    LockCapture, LockHistory, MeasurementScope, PartitionTail, PlanPolicy, PlanningStep, Platform, ProductDescriptor,
    Profile, QueryFamilyGrouping, ReadUnit, ReferencedKeyLockKind, ReplicaLagKind, SequenceAllocationAdvice,
    SessionAction, SessionIdFormat, SettingChange, StatisticsFreshness, StorageFileGrouping, StorageWaitComparison,
    TextSpec, UnstableQueryGuidance, UuidStorage, WaitSampling, WriteLog, WriteRows, catalog_key, key, t,
};
#[cfg(feature = "native-profile")]
use culprit_model::{FileKind, SignalScope, WaitScope};
use culprit_model::{
    i18n::{Message, MessageValue},
    message,
};

pub const PRIMARY_PRODUCT: ProductDescriptor = ProductDescriptor {
    id: "mssql",
    label: "SQL Server",
    plan_format: key!("core.engines.mssql.plan_format"),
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

/// Parse SQL Server `tcp:host,1433`, `host,1433`, or `host\instance` endpoint strings in ADS/VS Code settings.
fn parse_mssql_server_endpoint(server: &str) -> Option<(String, Option<u16>)> {
    let server = server.trim();
    let server = server.strip_prefix("tcp:").or_else(|| server.strip_prefix("TCP:")).unwrap_or(server);
    let (host, port) = match server.rsplit_once(',') {
        Some((h, p)) => (h.trim(), p.trim().parse::<u16>().ok()),
        None => (server, None),
    };
    let host = host.split('\\').next().unwrap_or(host).trim();
    (!host.is_empty()).then(|| (host.to_owned(), port))
}

const MSSQL_PUBLIC_WAITS: &[&str] = &[
    "ASYNC_IO_COMPLETION",
    "ASYNC_NETWORK_IO",
    "BACKUPBUFFER",
    "BACKUPIO",
    "BMPBUILD",
    "BMPTASK",
    "BPSORT",
    "CMEMTHREAD",
    "CXCONSUMER",
    "CXPACKET",
    "CXSYNC_CONSUMER",
    "CXSYNC_PORT",
    "EXCHANGE",
    "HADR_SYNC_COMMIT",
    "HADR_THROTTLE_LOG_RATE_GOVERNOR",
    "HADR_THROTTLE_LOG_RATE_LOG_SIZE",
    "HADR_THROTTLE_LOG_RATE_MISMATCHED_SLO",
    "HADR_THROTTLE_LOG_RATE_SEND_RECV_QUEUE_SIZE",
    "HTBUILD",
    "HTBUILD_AGG",
    "HTBUILD_JOIN",
    "HTDELETE",
    "HTDELETE_AGG",
    "HTDELETE_JOIN",
    "HTMEMO",
    "HTREINIT",
    "HTREPARTITION",
    "INSTANCE_LOG_RATE_GOVERNOR",
    "IO_COMPLETION",
    "LATCH_DT",
    "LATCH_EX",
    "LATCH_KP",
    "LATCH_NL",
    "LATCH_SH",
    "LATCH_UP",
    "LCK_M_BU",
    "LCK_M_IS",
    "LCK_M_IU",
    "LCK_M_IX",
    "LCK_M_RIN_NL",
    "LCK_M_RIN_S",
    "LCK_M_RIN_U",
    "LCK_M_RIN_X",
    "LCK_M_RS_S",
    "LCK_M_RS_U",
    "LCK_M_RX_S",
    "LCK_M_RX_U",
    "LCK_M_RX_X",
    "LCK_M_S",
    "LCK_M_SCH_M",
    "LCK_M_SCH_S",
    "LCK_M_SIU",
    "LCK_M_SIX",
    "LCK_M_U",
    "LCK_M_UIX",
    "LCK_M_X",
    "LOGBUFFER",
    "LOG_RATE_GOVERNOR",
    "MSQL_XP",
    "OLEDB",
    "PAGEIOLATCH_DT",
    "PAGEIOLATCH_EX",
    "PAGEIOLATCH_KP",
    "PAGEIOLATCH_NL",
    "PAGEIOLATCH_SH",
    "PAGEIOLATCH_UP",
    "PAGELATCH_DT",
    "PAGELATCH_EX",
    "PAGELATCH_KP",
    "PAGELATCH_NL",
    "PAGELATCH_SH",
    "PAGELATCH_UP",
    "POOL_LOG_RATE_GOVERNOR",
    "PREEMPTIVE_OS_PIPEOPS",
    "RBIO_RG_DESTAGE",
    "RBIO_RG_GEOREPLICA",
    "RBIO_RG_LOCALDESTAGE",
    "RBIO_RG_MIGRATION_TARGET",
    "RBIO_RG_REPLICA",
    "RBIO_RG_STORAGE",
    "RBIO_RG_STORAGE_CHECKPOINT",
    "RESOURCE_GOVERNOR",
    "RESOURCE_GOVERNOR_IDLE",
    "RESOURCE_SEMAPHORE",
    "RESOURCE_SEMAPHORE_QUERY_COMPILE",
    "SOS_SCHEDULER_YIELD",
    "THREADPOOL",
    "WAITFOR",
    "WAIT_ON_SYNC_STATISTICS_REFRESH",
    "WRITELOG",
];

fn is_public_mssql_progress_wait(wait: &str) -> bool {
    MSSQL_PUBLIC_WAITS.iter().any(|known| wait.eq_ignore_ascii_case(known))
}

static CONNECTION: ConnectionProfile = ConnectionProfile {
    display: culprit_model::profile::ConnectionDisplay {
        check_family: None,
        saved_product: None,
        external_history_hint: None,
        url_schemes: &["mssql:", "sqlserver:"],
        address_formats: crate::server_address::FORMATS,
        compatible_wire_engines: &[],
        inferred_host_suffixes: &[".database.windows.net"],
        inferred_host_tokens: &[],
        cloud_sign_in: Some(culprit_model::AuthKind::ENTRA),
        ads_matches_provider: |provider| provider.is_none_or(|name| name.eq_ignore_ascii_case("MSSQL")),
        dbeaver_matches_driver: |driver| {
            driver.contains("sqlserver") || driver.contains("mssql") || driver.contains("azure")
        },
        datagrip_matches_driver: |driver| driver.contains("sqlserver") || driver.contains("azure"),
        parse_server_endpoint: Some(parse_mssql_server_endpoint),
    },
    selection_aliases: &[],
    connection_options: &[
        (crate::redirect::APPLICATION_INTENT_OPTION, crate::redirect::APPLICATION_INTENT_OPTION),
        ("application intent", crate::redirect::APPLICATION_INTENT_OPTION),
        // AWS RDS SQL Server records the RDS region for CloudWatch/discovery metadata (not AWS IAM auth).
        (culprit_model::auth_kind::AWS_REGION_OPTION, culprit_model::auth_kind::AWS_REGION_OPTION),
    ],
    ignored_connection_options: &[
        "connect timeout",
        "connecttimeout",
        "connection timeout",
        "connectiontimeout",
        "timeout",
        "loginTimeout",
        "command timeout",
        "commandtimeout",
        "multipleactiveresultsets",
        "persist security info",
        "persistsecurityinfo",
        "pooling",
        "min pool size",
        "minpoolsize",
        "max pool size",
        "maxpoolsize",
        "connection lifetime",
        "connectionlifetime",
        "application name",
        "applicationname",
        "workstation id",
        "workstationid",
        "packet size",
        "packetsize",
        "multisubnetfailover",
        "connectretrycount",
        "connectretryinterval",
        "keepalive",
        "keepaliveinterval",
        "language",
        "current language",
    ],
    default_database: "master",
    system_databases: PLAN_POLICY.system_databases,
    default_port: Some(1433),
    connection_security: Some(TlsValues {
        raw_mode_trims_whitespace: true,
        raw_mode_ignores_separators: false,
        modes: &[
            TlsModeValues {
                value: "false",
                aliases: &["optional"],
                raw_aliases: &["optional", "no", "0"],
                label: key!("ui.connection_security.mode.optional"),
                description: key!("ui.connection_security.description.optional"),
                allows_plaintext: true,
                verifies_identity: false,
                verifies_chain: false,
                certificate_options: true,
                uses_ca: true,
                allows_trust_certificate: true,
                ca_verifies_certificate: false,
            },
            TlsModeValues {
                value: "true",
                aliases: &["mandatory"],
                raw_aliases: &["mandatory", "yes", "1"],
                label: key!("ui.connection_security.mode.required"),
                description: key!("ui.connection_security.description.mssql_required"),
                allows_plaintext: false,
                verifies_identity: true,
                verifies_chain: false,
                certificate_options: true,
                uses_ca: true,
                allows_trust_certificate: true,
                ca_verifies_certificate: false,
            },
            TlsModeValues {
                value: "strict",
                aliases: &[],
                raw_aliases: &[],
                label: key!("ui.connection_security.mode.strict"),
                description: key!("ui.connection_security.description.strict"),
                allows_plaintext: false,
                verifies_identity: true,
                verifies_chain: false,
                certificate_options: true,
                uses_ca: true,
                allows_trust_certificate: false,
                ca_verifies_certificate: false,
            },
        ],
        default_mode: "true",
        local_default_mode: "true",
        mode_option: "encrypt",
        mode_aliases: &["encrypt"],
        ca_option: "trustServerCertificateCA",
        ca_aliases: &["trustServerCertificateCA"],
        ca_is_exclusive: false,
        system_ca_selector: false,
        trust_certificate_option: Some("trustServerCertificate"),
        hostname_option: Some("hostNameInCertificate"),
    }),
    session_advice,
    connect: ConnectValues {
        choice: "SQL Server",
        file: None,
        ssh: true,
        example: "Server=tcp:shop.database.windows.net;Database=shop;User ID=app",
        accepts: key!("core.engines.mssql.accepts"),
    },
    session_actions: &[SessionAction::Terminate],
    session_id_format: SessionIdFormat::NativeId,
    validate_session_id: validate_numeric_session_id,
    validate_session_generation: Some(|_, generation, _, _| crate::is_established_login_time(generation)),
    waiting_state: "suspended",
    validates_statements_on_server: true,
    server_read_statements: &["SELECT", "SELECT WITHOUT QUERY", "XML SELECT", "JSON SELECT"],
    #[cfg(feature = "native-profile")]
    authentication: Some(&culprit_model::profile::ConnectionAuthentication {
        password_supported: true,
        none_supported: false,
        aws_iam_token_supported: false,
        aws_iam_token_refusal: Some(culprit_model::RefusalKeys {
            message: culprit_model::catalog_key!("engine.aws.iam_sql_server"),
            hint: Some(culprit_model::catalog_key!("engine.aws.iam_sql_server_hint")),
        }),
        aws_iam_connection_refusal: None,
        entra_resource: Some("https://database.windows.net/"),
        entra_username_from_token: false,
        custom_auth_kinds: &[],
    }),
    #[cfg(not(feature = "native-profile"))]
    authentication: None,
    connection_auth_selector: Some(culprit_model::auth_kind::ENTRA_CONNECTION_AUTH_OPTION),
    connection_auth_selector_values: &[
        ("SqlPassword", "sql_password", culprit_model::AuthKind::PASSWORD_ID),
        ("Sql Password", "sql_password", culprit_model::AuthKind::PASSWORD_ID),
        ("Password", "sql_password", culprit_model::AuthKind::PASSWORD_ID),
        ("ActiveDirectoryDefault", "active_directory_default", culprit_model::AuthKind::ENTRA_ID),
        ("Active Directory Default", "active_directory_default", culprit_model::AuthKind::ENTRA_ID),
        ("ActiveDirectoryInteractive", "active_directory_interactive", culprit_model::AuthKind::ENTRA_ID),
        ("Active Directory Interactive", "active_directory_interactive", culprit_model::AuthKind::ENTRA_ID),
        ("ActiveDirectoryManagedIdentity", "active_directory_managed_identity", culprit_model::AuthKind::ENTRA_ID),
        ("Active Directory Managed Identity", "active_directory_managed_identity", culprit_model::AuthKind::ENTRA_ID),
        ("ActiveDirectoryMSI", "active_directory_managed_identity", culprit_model::AuthKind::ENTRA_ID),
        ("Active Directory MSI", "active_directory_managed_identity", culprit_model::AuthKind::ENTRA_ID),
        ("ActiveDirectoryWorkloadIdentity", "active_directory_workload_identity", culprit_model::AuthKind::ENTRA_ID),
        ("Active Directory Workload Identity", "active_directory_workload_identity", culprit_model::AuthKind::ENTRA_ID),
        ("ActiveDirectoryAzCli", "active_directory_azcli", culprit_model::AuthKind::ENTRA_ID),
        ("Active Directory AzCli", "active_directory_azcli", culprit_model::AuthKind::ENTRA_ID),
        ("ActiveDirectoryDeviceCodeFlow", "active_directory_device_code_flow", culprit_model::AuthKind::ENTRA_ID),
        ("Active Directory Device Code Flow", "active_directory_device_code_flow", culprit_model::AuthKind::ENTRA_ID),
        ("Entra", "entra", culprit_model::AuthKind::ENTRA_ID),
        ("EntraId", "entra", culprit_model::AuthKind::ENTRA_ID),
        ("Entra ID", "entra", culprit_model::AuthKind::ENTRA_ID),
    ],
    unsupported_auth_selector_values: &[
        ("ActiveDirectoryIntegrated", "ActiveDirectoryIntegrated"),
        ("Active Directory Integrated", "ActiveDirectoryIntegrated"),
        ("ActiveDirectoryPassword", "ActiveDirectoryPassword"),
        ("Active Directory Password", "ActiveDirectoryPassword"),
        ("ActiveDirectoryServicePrincipal", "ActiveDirectoryServicePrincipal"),
        ("Active Directory Service Principal", "ActiveDirectoryServicePrincipal"),
        ("Kerberos", "Kerberos"),
        ("SqlServerIntegrated", "SqlServerIntegrated"),
        ("Integrated", "Integrated"),
    ],
    application_intent_option: Some(crate::redirect::APPLICATION_INTENT_OPTION),
    entra_allowed_host_suffixes: crate::redirect::CLOUD_HOST_SUFFIXES,
    allows_redirect_target: Some(crate::redirect::allows_redirect_target),
    azure_database_label: "Azure SQL",
    #[cfg(feature = "native-profile")]
    cloud_discovery: Some(&culprit_model::profile::CloudDiscovery {
        azure: Ok(culprit_model::profile::AzureDiscovery {
            resource_type: "Microsoft.Sql/servers",
            host_suffix: "database.windows.net",
            flexible: None,
        }),
        rds: Ok(&[culprit_model::profile::RdsTag::Prefix("sqlserver")]),
    }),
    #[cfg(not(feature = "native-profile"))]
    cloud_discovery: None,
    read_safety: &READ_SAFETY,
};

pub(crate) static PLAN: PlanProfile = PlanProfile {
    system_relation: |catalog, schema, _| {
        catalog.is_some_and(|name| name.eq_ignore_ascii_case("mssqlsystemresource"))
            || schema.is_some_and(|name| name.eq_ignore_ascii_case("sys"))
    },
    logical_table_row_estimates: false,
    plan_work_threshold,
    infer_unqualified_catalog_objects: true,
    date_cast_index_use: DateCastIndexUse::MaySeek,
    parallel_worker_rows: Some(ParallelWorkerRows { includes_leader: true, unit: ParallelWorkerUnit::Threads }),
    leading_wildcard_advice: Some(culprit_model::LeadingWildcardAdvice::text(leading_wildcard_wording)),
    plan_export_flavor_labels: &[],
    coverage_wording: PlanCoverageWording {
        generic_override: None,
        regular: Some(|input| (!input.observed_actuals).then_some(catalog_key!("insight.note.mssql_estimated"))),
    },
    non_sargable_advice,
    statistics_advice: Some(statistics_advice),
    spill_advice: Some(culprit_model::PlanSpillAdvice::StatementMemoryGrant),
    query_work: &QUERY_WORK,
    unsupported_format: Some(crate::plan::unsupported_format),
    deadlock_retry_detail: Some(TextSpec {
        key: catalog_key!("core.deadlock.fix.retry.detail_error"),
        args: &[("code", "1205")],
    }),
    dialect: &Mssql,
    parent_advice_kinds: &[],
    table_dialects: &[],
    native_plan_extension: Some("sqlplan"),
    native_plan_save_label: key!("ui.plans.share.save_sqlplan"),
    native_plan_save_hint: key!("ui.plans.share.save_sqlplan_hint"),
    captured_parameters: Some(crate::captured_parameters::read),
    primary_key_size_note: None,
    distributed_query_workers: false,
    plans_may_be_generic: false,
    plan_omits_filter_predicates: false,
    supports_plan_trigger_timings: false,
    deadlock_key_lookup_avoided_by_row_versions: true,
    deadlock_write_lock_hint_sql: "SELECT … FROM … WITH (UPDLOCK, ROWLOCK) WHERE …;",
    has_uncosted_plan_sort_and_temp_steps: false,
    nested_loop_conditions_support_cross_join_inference: false,
    preserve_subplan_references: false,
    redact_parameter_type: Some(crate::plan::redact_parameter_type),
    xml_plan_redaction: Some(&crate::plan::showplan::REDACTION),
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
    plan_text_syntax: culprit_model::plan::PlanTextSyntax::None,
    plan_sensitive_operators: &[],
    plan_synthetic_targets: &[],
    plan_table_operators: &[],
    plan_safe_descriptions: &[],
    plan_object_labels: &[],
};

static CATALOG: CatalogProfile = CatalogProfile {
    tables_dataset_proves_statistics_coverage: false,
    inactive_index_state,
    #[cfg(feature = "native-profile")]
    before_an_index_change: crate::index_builds::before_an_index_change,
    #[cfg(not(feature = "native-profile"))]
    before_an_index_change: |_, _| None,
    hide_index,
    unused_index_advice,
    change_setting,
    default_setting_values: &[
        ("cost threshold for parallelism", "5"),
        ("max degree of parallelism", "0"),
        ("optimize for ad hoc workloads", "0"),
        ("max server memory (MB)", "2147483647"),
    ],
    database_setting: no_database_setting,
    supports_online_rebuild,
    refresh_statistics,
    index_advice_sources,
    metadata_only_type_widening,
    force_plan_sql,
    is_large_value_column_type,
    #[cfg(feature = "native-profile")]
    generated_column_clauses: Some(generated_column_clauses),
    #[cfg(not(feature = "native-profile"))]
    generated_column_clauses: None,
    fk_type_affinity: no_fk_type_affinity,
};

static CAPABILITIES: CapabilityProfile = CapabilityProfile {
    capability_labels: &[(Capability::IntervalHistory, catalog_key!("core.model.capability.query_store"))],
    query_log_status: None,
    index_write_accounting: IndexWriteAccounting::Statements,
    uuid_storage: Some(UuidStorage {
        data_type: "uniqueidentifier",
        cost: catalog_key!("check.unindexed_fk.summary.uuid_text_cost.mssql"),
    }),
    evidence_presentation: EvidenceValues {
        storage_about: key!("ui.beyond_time.storage.about"),
        health_empty: key!("ui.health.empty_hint"),
        generic_plan_context: key!("ui.plan_surface.generic_settings"),
        statistics_freshness: StatisticsFreshness::PerObject,
        statistics_absence_known: false,
        windowed_history: Some(key!("core.model.capability.query_store")),
        spill_hint: Some(key!("ui.measured_run.spill.mssql")),
        reads_hint: Some(key!("ui.measured_run.reads.mssql")),
        large_values_hint: Some(key!("ui.large_values.mssql")),
        deadlock_source: key!("ui.deadlocks.source.mssql"),
        wait_history: key!("ui.waits_panel.no_history.mssql"),
        deadlock_time_window: true,
        retained_actual_plans: true,
    },
    partition_tail: PartitionTail::Unbounded,
    constraint_validation: ConstraintValidation::OptimizerTrust,
    cleanup_evidence: CleanupEvidence::LoggedAndVersionedTransactions,
    abilities: EngineAbilities {
        sessions: true,
        wait_sample: true,
        deadlocks: true,
        measures_runs: true,
        plan_estimates: true,
        writes: true,
        periods: true,
        last_actual_plan: true,
        operator_progress: true,
        sign_in: true,
    },
    estimated_plans_label: catalog_key!("core.model.capability.showplan"),
    advisor_strips_database_prefix: true,
    foreign_key_requires_backing_index: false,
    requires_native_index_definition: false,
    supports_vacuum_and_not_valid_constraints: false,
    refusals: &[],
    refusal_fallback: RefusalKeys { message: catalog_key!("core.engines.refusal.cant"), hint: None },
    preserves_generated_index_name_case: PLAN_POLICY.preserves_generated_index_name_case,
    every_index_matters: false,
    requires_sharding_for_index_catalog: PLAN_POLICY.requires_sharding_for_index_catalog,
    counts_per_index_writes: true,
    enforces_integer_column_bounds: true,
    tracks_heap_hot_updates: false,
    compresses_large_values_out_of_line: false,
    character_types_share_fk_text_family: false,
};

#[cfg(feature = "native-profile")]
static MSSQL_CHECK_WORDS: culprit_model::CheckWords = culprit_model::CheckWords {
    counted_deadlocks_title: None,
    parent_cold_updates: None,
    compressed_large_values: None,
    compress_log_images: None,
    slot_cannot_cap: None,
    lost_slot_summary: None,
    memory_grant_feedback: Some(|| t!("insight.memory_grant_feedback.detail")),
    missing_statistics_summary: Some(|| t!("check.plan_warnings.summary.statistics")),
    stale_statistics_since_many: Some(stale_statistics_since_many),
};

#[cfg(feature = "native-profile")]
fn stale_statistics_since_many(name: &str, date: Option<String>, others: usize) -> String {
    let others = culprit_model::format::digits(others.to_string());
    match date {
        Some(date) => t!("check.stale_stats.since.many_on", name = name, date = date, others = others),
        None => t!("check.stale_stats.since.many", name = name, others = others),
    }
}

#[cfg(feature = "native-profile")]
static CONSTRAINT_GUIDANCE: culprit_model::profile::ConstraintGuidance = culprit_model::profile::ConstraintGuidance {
    server_planner_setting: None,
    title: catalog_key!("check.untrusted_constraint.title.untrusted"),
    title_many: catalog_key!("check.untrusted_constraint.title.untrusted_many"),
    summary: |_| catalog_key!("check.untrusted_constraint.summary.nocheck"),
    fix: catalog_key!("check.untrusted_constraint.fix.check"),
    cost: catalog_key!("check.untrusted_constraint.fix.cost_reads"),
};

static REPORTING: ReportingProfile = ReportingProfile {
    unavailable_wait_categories: None,
    query_family_grouping: Some(QueryFamilyGrouping::CachedStatements),
    lock_history,
    integrity_history_note: Some(key!("core.engines.mssql.integrity_history")),
    statement_metrics: StatementMetricValues {
        planning: PlanningStep::Compiling,
        planning_label: key!("core.engines.planning.compiling"),
        planning_setting: None,
        statement_history: Some(crate::run_end::of_measurement),
        reads: PLAN_POLICY.read_unit,
        reads_label: PLAN_POLICY.read_per_run_key,
        write_rows: Some(WriteRows::Rows),
        write_rows_label: Some(TextSpec { key: catalog_key!("core.engines.write_rows.rows"), args: &[] }),
        lock_time: true,
        log: WriteLog::TransactionLog,
        log_name: key!("core.engines.log.transaction_log"),
        log_label: key!("core.engines.log_written.transaction_log"),
        missing_costs_note: None,
        errors_note: Some(key!("core.engines.mssql.errors_note")),
        runtime_note: key!("core.engines.mssql.runtime_note"),
        runtime_histogram_note: None,
        runtime_cache_note: Some(key!("core.engines.mssql.runtime_cache_note")),
    },
    wait_sampling: Some(WaitSampling::Counters),
    signal_scope,
    #[cfg(feature = "native-profile")]
    native_readings: Some(&culprit_model::profile::NativeReadingPresentation {
        signal_rules: super::signal_rules::SIGNAL_RULES,
        check_words: &MSSQL_CHECK_WORDS,
        constraints: Some(&CONSTRAINT_GUIDANCE),
        scoped_signal_label,
        storage_file_label,
        wait_report_scope_and_source,
        missing_storage_latency_reason: no_storage_latency_samples,
        missing_connection_signal_reason: default_missing_connection_signal_reason,
        missing_unfinished_runs_reason: default_missing_unfinished_runs_reason,
    }),
    #[cfg(not(feature = "native-profile"))]
    native_readings: None,
    page_size_kb: Some(8),
    limitation_keys: &[
        catalog_key!("core.engines.mssql.limitation.query_store"),
        catalog_key!("core.engines.mssql.limitation.estimated_plan"),
        catalog_key!("core.engines.mssql.limitation.host"),
    ],
    wait_not_per_statement,
    workload_window_start_is_exact_reset: false,
    strips_bracketed_database_prefix: true,
    rounds_windowed_workload_to_intervals: true,
    statement_digests_reset_with_table_counters: false,
    counter_start_override: |_| None,
    many_keys_phrase,
    bulk_insert_phrase: TextSpec { key: catalog_key!("queries.bulk_insert.mssql"), args: &[] },
    sequence_allocation_advice,
    undated_latest_deadlock: None,
    unstable_query_guidance: UnstableQueryGuidance {
        verify_log_key: key!("check.unstable_query.verify.server_log"),
        storage_wait_key: key!("check.unstable_query.wait.storage_commit"),
        referenced_lock: ReferencedKeyLockKind::Shared,
        can_log_slow_waits: false,
        storage_comparison: StorageWaitComparison::LogAndStorage,
    },
    replica_lag_kind: ReplicaLagKind::TransactionLogRedo,
    replica_table_write_counters_unavailable: false,
    storage_file_grouping: StorageFileGrouping::DatabaseFiles,
    connection_slot_uses_processes: None,
    session_wait_reports_lock_type: true,
    idle_in_transaction_prevention_advice: TextSpec {
        key: catalog_key!("core.blocking.advice.prevent.mssql"),
        args: &[],
    },
    prepared_transaction_advice: None,
    reader_lock_advice: Some(TextSpec { key: catalog_key!("core.blocking.advice.readers_rcsi"), args: &[] }),
    session_activity: classify_mssql_session,
    blocking_lock_kind: classify_mssql_lock,
    is_lock_wait_type: |wait_type| wait_type.starts_with("LCK_M_"),
    is_reader_lock_wait: |wait_type| wait_type == "LCK_M_S" || wait_type == "LCK_M_IS",
    // A datetime holds only every third or fourth millisecond.
    start_times_round_to_ms: 4,
    lock_can_belong_to_session: |_, resource| resource.is_some_and(is_application_or_database_lock),
    wait_log_category_meaning: TextSpec { key: catalog_key!("core.waits.category.log.meaning.mssql"), args: &[] },
    wait_log_category_gist: TextSpec { key: catalog_key!("core.waits.category.log.gist.mssql"), args: &[] },
    explain_aggregate_run_variation: false,
    retains_statement_family_entries: false,
    monitoring: PLAN_POLICY.monitoring,
    is_public_progress_phase: culprit_model::profile::no_public_progress_text,
    is_public_progress_phase_basis: culprit_model::profile::no_public_progress_text,
    is_public_progress_wait: is_public_mssql_progress_wait,
};

pub static PROFILE: Profile = Profile {
    id: &ID,
    debug_name: "Mssql",
    products: PRODUCTS,
    connection: &CONNECTION,
    plan: &PLAN,
    grammar: &GRAMMAR,
    catalog: &CATALOG,
    capabilities: &CAPABILITIES,
    reporting: &REPORTING,
};

pub static PLAN_POLICY: PlanPolicy = PlanPolicy {
    id: &ID,
    plan: &PLAN,
    label: PRIMARY_PRODUCT.label,
    native_plan_extension: PLAN.native_plan_extension,
    preserves_generated_index_name_case: true,
    requires_sharding_for_index_catalog: false,
    grammar: &GRAMMAR,
    read_safety: &READ_SAFETY,
    system_databases: &["master"],
    products: PRODUCTS,
    read_unit: ReadUnit::Pages,
    read_per_run_key: key!("common.metric.pages_read_per_run"),
    monitoring: culprit_model::MonitoringProfile {
        schemas: &["information_schema", "sys"],
        relation_prefixes: &["query_store_"],
        relations: &[],
        bookkeeping_tables: culprit_model::MonitoringProfile::PORTABLE.bookkeeping_tables,
        statement_keywords: &[],
        functions: &[],
    },
};

fn session_advice(_: &str) -> Option<String> {
    Some(t!("core.engines.mssql.session_advice"))
}

fn plan_work_threshold(_: PlanCostInput<'_>) -> Option<f64> {
    Some(0.1)
}

fn inactive_index_state(_: ServerPolicyInput<'_>) -> IndexState {
    IndexState::Disabled
}

fn hide_index(_: ServerPolicyInput<'_>, schema: &str, table: &str, index: &str) -> Option<culprit_model::AdviceSql> {
    use crate::advice_fragments as frag;
    use culprit_model::AdviceIdentifierQuote::Engine;
    let mut statement = culprit_model::AdviceSql::builder();
    statement
        .fragment(frag::ALTER_INDEX)
        .identifier(index, Engine)
        .fragment(frag::ON_INLINE)
        .qualified_object(&[schema, table], &frag::ADVICE_SYNTAX, Engine)
        .fragment(frag::DISABLE_INDEX);
    Some(statement.build())
}

fn unused_index_advice(_: ServerPolicyInput<'_>, _: Option<&str>) -> String {
    t!("core.engines.mssql.unused_index")
}

fn change_setting(_: ServerPolicyInput<'_>, name: &str, value: &culprit_model::SettingValue<'_>) -> SettingChange {
    use crate::advice_fragments as frag;
    use culprit_model::{AdviceIdentifierQuote, AdviceSql};

    let mut sql = AdviceSql::builder();
    sql.fragment(frag::EXEC_SP_CONFIGURE)
        .identifier(name, AdviceIdentifierQuote::StringLiteral)
        .fragment(frag::COMMA_SPACE)
        .setting_value_literal(value, &frag::ADVICE_SYNTAX)
        .fragment(frag::RECONFIGURE);
    SettingChange {
        how: t!("core.engines.mssql.change_setting", name = name, value = value.display_text()),
        sql: Some(sql.build()),
    }
}

fn no_database_setting(
    _: ServerPolicyInput<'_>,
    _: &str,
    _: &culprit_model::SettingValue<'_>,
) -> Option<SettingChange> {
    None
}

fn no_fk_type_affinity(_: &str) -> Option<&'static str> {
    None
}

fn classify_mssql_session(state: &str, has_transaction_ms: bool) -> culprit_model::profile::SessionActivity {
    use culprit_model::profile::SessionActivity;
    let lower = state.to_ascii_lowercase();
    if lower.contains("idle in transaction") || (matches!(lower.as_str(), "sleeping" | "idle") && has_transaction_ms) {
        SessionActivity::IdleInTransaction
    } else if matches!(lower.as_str(), "sleeping" | "idle" | "dormant") {
        SessionActivity::Idle
    } else {
        SessionActivity::Running
    }
}

fn classify_mssql_lock(
    wait_type: Option<&str>,
    mode: Option<&str>,
    resource: Option<&str>,
) -> Option<ClassifiedLockKind> {
    let of_strength = |strength: &str, scope| match strength {
        "X" => Some(ClassifiedLockKind::Exclusive(scope)),
        "S" => Some(ClassifiedLockKind::Shared(scope)),
        "IX" => Some(ClassifiedLockKind::IntentExclusive(scope)),
        "IS" => Some(ClassifiedLockKind::IntentShared(scope)),
        "U" => Some(ClassifiedLockKind::Update(scope)),
        _ => None,
    };
    if let Some(suffix) = wait_type.and_then(|wait| wait.strip_prefix("LCK_M_")) {
        return Some(of_strength(suffix, LockScope::None).unwrap_or_else(|| match suffix {
            "IU" => ClassifiedLockKind::IntentUpdate,
            "SIX" | "SIU" | "UIX" => ClassifiedLockKind::SharedAndIntent,
            "SCH_S" => ClassifiedLockKind::SchemaStability,
            "SCH_M" => ClassifiedLockKind::SchemaChange,
            "BU" => ClassifiedLockKind::BulkLoad,
            m if m.starts_with('R') => ClassifiedLockKind::KeyRange,
            _ => ClassifiedLockKind::Any,
        }));
    }
    let mode = mode?;
    let scope = if resource.is_some_and(|r| r.eq_ignore_ascii_case("OBJECT") || r.eq_ignore_ascii_case("TABLE")) {
        LockScope::Table
    } else {
        LockScope::None
    };
    Some(of_strength(mode, scope).unwrap_or_else(|| ClassifiedLockKind::NamedMode(mode.to_string())))
}

fn supports_online_rebuild(server: ServerPolicyInput<'_>) -> bool {
    server.platform.is_some_and(Platform::is_azure)
        || server.edition.is_some_and(|edition| {
            edition.contains("Enterprise") || edition.contains("Developer") || edition.contains("Azure")
        })
}

fn refresh_statistics(dialect: &dyn Dialect, target: culprit_model::AdviceRelation<'_>) -> Fix {
    Fix {
        summary: t!("core.engines.mssql.refresh_statistics.summary"),
        sql: dialect.refresh_statistics_advice(target).map(Into::into),
        cost: Some(t!("core.engines.mssql.refresh_statistics.cost")),
    }
}

fn index_advice_sources(server: ServerPolicyInput<'_>, _: bool) -> Option<String> {
    (!server.has(Capability::MissingIndexes)).then(|| t!("core.engines.mssql.index_advice_sources"))
}

fn metadata_only_type_widening(
    old_base: &str,
    old_params: TypeParameters,
    new_base: &str,
    new_params: TypeParameters,
) -> bool {
    match (old_base, new_base) {
        ("varchar", "varchar") => matches!(
            (old_params, new_params),
            (Some((old_len, None)), Some((new_len, None))) if new_len >= old_len && new_len <= 8000
        ),
        ("nvarchar", "nvarchar") => matches!(
            (old_params, new_params),
            (Some((old_len, None)), Some((new_len, None))) if new_len >= old_len && new_len <= 4000
        ),
        _ => false,
    }
}

fn force_plan_sql(query_id: &str, plan_id: &str) -> Option<culprit_model::AdviceSql> {
    crate::query_store_advice::Command::Force(plan_id).advice(query_id, None)
}

fn is_large_value_column_type(data_type: &str) -> bool {
    let lower = data_type.to_ascii_lowercase();
    lower.ends_with("(max)") || matches!(lower.as_str(), "xml" | "text" | "ntext" | "image" | "geography" | "geometry")
}

#[cfg(feature = "native-profile")]
fn generated_column_clauses(nullable: bool, _: Option<&str>) -> Option<culprit_model::AdviceSql> {
    use crate::advice_fragments as frag;
    let nullability = if nullable { frag::NULL_KW } else { frag::NOT_NULL };
    let mut b = culprit_model::AdviceSql::builder();
    b.fragment(frag::IDENTITY).fragment(nullability);
    Some(b.build())
}

fn lock_history(server: ServerPolicyInput<'_>) -> LockHistory {
    let (capture, label) = if server.on(Platform::AzureSqlDatabase) {
        (key!("support.lock_holder.azure_sql_database"), key!("support.lock_holder.log.azure_sql_database"))
    } else {
        (key!("support.lock_holder.mssql"), key!("support.lock_holder.log.mssql"))
    };
    LockHistory { capture: LockCapture::Existing(capture), label }
}

fn signal_scope(server: ServerPolicyInput<'_>, key: &str) -> MeasurementScope {
    let azure = server.on(Platform::AzureSqlDatabase);
    let shared = matches!(
        key,
        "batch-requests"
            | "compiles-per-batch"
            | "recompiles-per-batch"
            | "page-life"
            | "new-connections"
            | "pooled-reuse"
    ) || (!azure
        && matches!(key, "signal-wait" | "threadpool-waits" | "threadpool-wait-ms" | "grant-wait-ms"));
    if shared { MeasurementScope::Server } else { MeasurementScope::Database }
}

#[cfg(feature = "native-profile")]
fn scoped_signal_label(key: &str, scope: SignalScope) -> Option<culprit_model::i18n::Message> {
    use culprit_model::i18n::MessageValue;
    let whole = if scope == SignalScope::Sampled { "instance" } else { "server" };
    Some(match key {
        "batch-requests" => {
            culprit_model::message!("provider.mssql.signal.batch_requests", whole = MessageValue::keyword("server"))
        }
        "compiles-per-batch" => {
            culprit_model::message!("provider.mssql.signal.plans_compiled", whole = MessageValue::keyword(whole))
        }
        "recompiles-per-batch" => {
            culprit_model::message!("provider.mssql.signal.plans_recompiled", whole = MessageValue::keyword("server"))
        }
        "page-life" => {
            culprit_model::message!("provider.mssql.signal.page_life", whole = MessageValue::keyword("server"))
        }
        "new-connections" => {
            culprit_model::message!("provider.mssql.signal.new_connections", whole = MessageValue::keyword("server"))
        }
        "pooled-reuse" => {
            culprit_model::message!("provider.mssql.signal.pooled_reuse", whole = MessageValue::keyword("server"))
        }
        "threadpool-wait-ms" => culprit_model::message!(
            "provider.mssql.signal.threadpool_wait_ms",
            whole = MessageValue::keyword("instance")
        ),
        "grant-wait-ms" => {
            culprit_model::message!("provider.mssql.signal.grant_wait_ms", whole = MessageValue::keyword("instance"))
        }
        _ => return None,
    })
}

fn wait_not_per_statement(_: ServerPolicyInput<'_>, _: &str) -> String {
    t!("core.engines.mssql.wait_not_per_statement")
}

#[cfg(feature = "native-profile")]
fn storage_file_label(kind: FileKind, database: Option<&str>, name: &str) -> String {
    match (kind, database) {
        (FileKind::Log, Some(db)) => t!("view.dashboard.storage.file.log", database = db),
        (_, Some(db)) if db.eq_ignore_ascii_case("tempdb") => "tempdb".into(),
        _ => name.to_owned(),
    }
}

#[cfg(feature = "native-profile")]
fn wait_report_scope_and_source(period: WaitPolicyPeriod<'_>, attributed: bool) -> (WaitScope, String) {
    if attributed {
        let keys = [
            catalog_key!("view.waits.source.query_store_days"),
            catalog_key!("view.waits.source.query_store_hours"),
            catalog_key!("view.waits.source.query_store_minutes"),
        ];
        return (WaitScope::Window, wait_per_unit(period.workload_hours.unwrap_or_default(), keys, &[]));
    }
    if period.server.on(Platform::AzureSqlDatabase) {
        return (
            WaitScope::SinceStartup,
            match period.hours_up {
                Some(hours) => {
                    let keys = [
                        catalog_key!("view.waits.source.database_totals_days_ago"),
                        catalog_key!("view.waits.source.database_totals_hours_ago"),
                        catalog_key!("view.waits.source.database_totals_minutes_ago"),
                    ];
                    wait_per_unit(hours, keys, &[])
                }
                None => t!("view.waits.source.database_totals"),
            },
        );
    }
    (
        WaitScope::SinceStartup,
        match period.hours_up {
            Some(hours) => {
                let keys = [
                    catalog_key!("view.waits.source.server_totals_days_ago"),
                    catalog_key!("view.waits.source.server_totals_hours_ago"),
                    catalog_key!("view.waits.source.server_totals_minutes_ago"),
                ];
                wait_per_unit(hours, keys, &[])
            }
            None => t!("view.waits.source.server_totals"),
        },
    )
}

fn many_keys_phrase(verb: &str) -> String {
    t!("queries.many_keys.mssql", verb = culprit_model::format::name(verb))
}

fn sequence_allocation_advice(_: ServerPolicyInput<'_>) -> SequenceAllocationAdvice {
    SequenceAllocationAdvice::CounterSequence(t!("check.chatty_query.sequence.mssql"))
}

static QUERY_WORK: culprit_model::PlanQueryWork = culprit_model::PlanQueryWork {
    locking_read_clauses: &[],
    #[cfg(not(feature = "native-profile"))]
    locking_table_hint: None,
    #[cfg(feature = "native-profile")]
    locking_table_hint: Some(|text| {
        crate::plan::sql::mssql_retained_lock_relations(text).map(|tables| !tables.is_empty())
    }),
    reports_row_locks: false,
    inspect_hints: Some(crate::plan::sql::statement_hints),
    not_in: Some(culprit_model::PlanNotInWork {
        kind: culprit_model::NotInWorkKind::AntiJoin,
        repeated_nodes: not_in_spools,
        title: || culprit_model::message!("insight.not_in.title.mssql"),
        detail: |op| culprit_model::message!("insight.not_in.detail.mssql", op = op),
    }),
    correlated_subquery: None,
    buffered_loop: None,
    judges_loop: Some(|join| {
        join.children.last().is_some_and(|inner| inner.any(&is_row_count_spool))
            || join.children.iter().any(crate::plan::has_relational_input)
    }),
};

fn is_row_count_spool(node: &culprit_model::plan::PlanNode) -> bool {
    node.op == "Row Count Spool"
}

fn not_in_spools(node: &culprit_model::plan::PlanNode) -> Option<Vec<&culprit_model::plan::PlanNode>> {
    let spools: Vec<_> = node
        .children
        .iter()
        .flat_map(|child| std::iter::once(child).chain(child.children.iter()))
        .filter(|child| is_row_count_spool(child))
        .collect();
    (!spools.is_empty()).then_some(spools)
}

fn leading_wildcard_wording(named: bool, column: &str) -> Message {
    message!(
        "insight.leading_wildcard.fix.mssql",
        named = MessageValue::keyword(if named { "true" } else { "other" }),
        column = column
    )
}

fn non_sargable_advice(input: culprit_model::NonSargableAdviceInput<'_>) -> Message {
    message!("insight.non_sargable.fix.mssql", column = input.column, function = input.function)
}

fn statistics_advice(input: culprit_model::StatisticsAdviceInput<'_>) -> (Message, Option<culprit_model::AdviceSql>) {
    let table = input.table_label();
    let combined = input.columns.len() >= 2;
    let fix = if combined {
        message!("insight.misestimate.fix.mssql_columns", table = &table)
    } else {
        message!("insight.misestimate.fix.mssql", table = &table)
    };
    let sql = input.target.map(|target| {
        use crate::advice_fragments as sql;
        use culprit_model::AdviceIdentifierQuote::Engine;
        let mut b = culprit_model::AdviceSql::builder();
        let syntax = &sql::ADVICE_SYNTAX;
        b.fragment(sql::UPDATE_STATISTICS).relation(target, syntax, Engine).fragment(sql::FULLSCAN);
        if combined {
            b.fragment(sql::CREATE_STATISTICS)
                .identifier(input.statistic_name("st_", ""), culprit_model::AdviceIdentifierQuote::Regular)
                .fragment(sql::ON_INLINE)
                .relation(target, syntax, Engine)
                .fragment(syntax.space_open_paren);
            input.write_columns(&mut b, syntax);
            b.fragment(syntax.close_paren).fragment(syntax.semicolon);
        }
        b.build()
    });
    (fix, sql)
}

/// sp_getapplock can take a lock for the session, and every session has one on its database. The text is a wait resource
/// or only its kind.
fn is_application_or_database_lock(resource: &str) -> bool {
    let kind = resource.split_once(':').map_or(resource, |(kind, _)| kind);
    matches!(kind.trim(), "APPLICATION" | "DATABASE")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_application_lock_can_belong_to_the_session_and_a_row_lock_cannot() {
        let can = |resource| PROFILE.lock_can_belong_to_session(Some("LCK_M_X"), resource);
        for resource in ["APPLICATION: 5:0:(8dc3a1f2)", "APPLICATION", "DATABASE: 5:0", "DATABASE"] {
            assert!(can(Some(resource)), "{resource}");
        }
        for resource in ["KEY: 5:72057594043432960 (8194443284a0)", "OBJECT: 5:245575913:0", "OBJECT", "PAGE: 5:1:104"]
        {
            assert!(!can(Some(resource)), "{resource}");
        }
        assert!(!can(None), "nothing says what is locked");
    }

    #[test]
    fn narrow_plan_registration_uses_the_owner_values() {
        assert_eq!(PLAN_POLICY.id(), ID);
        assert_eq!(PLAN_POLICY.label(), "SQL Server");
        assert_eq!(PLAN_POLICY.native_plan_extension(), Some("sqlplan"));
        assert_eq!(PLAN_POLICY.read_unit(), ReadUnit::Pages);
        assert!(std::ptr::eq(PLAN_POLICY.grammar(), &GRAMMAR));
        assert!(std::ptr::eq(PLAN_POLICY.products(), PROFILE.products()));
    }

    #[test]
    fn connection_profile_keeps_its_route_facts() {
        assert_eq!(PROFILE.default_port(), Some(1433));
        let security = PROFILE.connection_security().unwrap();
        assert_eq!(
            security.modes.iter().map(|mode| mode.value.as_str()).collect::<Vec<_>>(),
            ["false", "true", "strict"]
        );
        assert!(security.modes[1].allows_trust_certificate);
        assert!(!security.modes[2].allows_trust_certificate);
        assert!(!security.ca_is_exclusive);
    }
}

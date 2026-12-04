use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::*;
use crate::{
    Capability, Error, FileKind, Fix, Platform, SignalScope,
    dialect::{IndexKeys, NewIndex, Online},
    i18n::CatalogKey,
};

const LOCALES: &[(&str, &str)] = &[
    ("en", include_str!("portable_profile_parity/en.json")),
    #[cfg(feature = "locales")]
    ("fr", include_str!("portable_profile_parity/fr.json")),
];

#[derive(Serialize, Deserialize, Debug, PartialEq)]
struct Answer {
    engine: EngineId,
    method: String,
    case: String,
    value: Value,
}

// Keep case inputs and serialized answers stable when changing the dispatch behind this adapter.
use crate::engines::ProductFacts;
use crate::engines::profile::{PlanCostInput, Profile, TypeParameters, WaitPolicyPeriod};

macro_rules! shared_answers {
    ($expand:ident $(, $source:ident)?) => {
        $expand! {
            $($source;)?
            label() -> &'static str;
            connection_option(normalized: &str) -> Option<&'static str>;
            default_database() -> &'static str;
            system_databases() -> &'static [&'static str];
            default_port() -> Option<u16>;
            connection_security() -> Option<crate::ConnectionSecuritySpec>;
            session_advice(command: &str) -> Option<String>;
            connect() -> Connect;
            session_actions() -> Vec<SessionAction>;
            session_id_format() -> SessionIdFormat;
            live_session_id(id: &str, generation: &str) -> String;
            validate_session_id(session: &str) -> crate::Result<()>;
            waiting_state() -> &'static str;
            validates_statements_on_server() -> bool;
            is_server_read_statement(statement_type: &str) -> bool;
            entra_allowed_host_suffixes() -> &'static [&'static str];
            azure_database_label() -> &'static str;
            mutating_function(name: &str) -> bool;
            parallel_thread_rows_include_leader() -> Option<bool>;
            deadlock_retry_detail() -> Option<String>;
            deadlock_limitation() -> Option<String>;
            dialect() -> &'static dyn Dialect;
            table_dialect(kind: Option<&str>) -> &'static dyn Dialect;
            native_plan_extension() -> Option<&'static str>;
            native_plan_save_label() -> &'static str;
            native_plan_save_hint() -> &'static str;
            at_prefixed_compiled_parameters() -> bool;
            primary_key_size_note() -> Option<&'static str>;
            distributed_query_workers() -> bool;
            plans_may_be_generic() -> bool;
            plan_omits_filter_predicates() -> bool;
            supports_plan_trigger_timings() -> bool;
            deadlock_key_lookup_uses_rcsi() -> bool;
            deadlock_write_lock_hint_sql() -> &'static str;
            has_uncosted_plan_sort_and_temp_steps() -> bool;
            supports_memory_grant_feedback() -> bool;
            is_reserved_identifier(token: &str) -> bool;
            default_setting_value(name: &str) -> Option<&'static str>;
            refresh_statistics(target: &str) -> Fix;
            metadata_only_type_widening(old_base: &str, old_params: TypeParameters, new_base: &str, new_params: TypeParameters) -> bool;
            force_plan_sql(query_id: &str, plan_id: &str) -> Option<String>;
            is_large_value_column_type(data_type: &str) -> bool;
            table_ddl_generated_column_clauses(nullability: &str, default: Option<&str>) -> Option<Vec<String>>;
            table_ddl_index_clustering_keyword(is_clustered: bool) -> &'static str;
            fk_type_affinity(lower_trimmed: &str) -> Option<&'static str>;
            index_write_accounting() -> IndexWriteAccounting;
            uuid_storage() -> Option<UuidStorage>;
            evidence_presentation() -> EvidencePresentation;
            partition_tail() -> PartitionTail;
            constraint_validation() -> ConstraintValidation;
            cleanup_evidence() -> CleanupEvidence;
            abilities() -> EngineAbilities;
            estimated_plans_label() -> CatalogKey<'static>;
            advisor_strips_database_prefix() -> bool;
            foreign_key_requires_backing_index() -> bool;
            requires_native_index_definition() -> bool;
            online_index_ddl() -> OnlineIndexDdlKind;
            supports_vacuum_and_not_valid_constraints() -> bool;
            refusal(ability: Ability) -> Refusal;
            check_support() -> CheckSupport;
            preserves_generated_index_name_case() -> bool;
            requires_docdb_sharding_for_index_catalog() -> bool;
            counts_per_index_writes() -> bool;
            foreign_keys_opt_in_per_connection() -> bool;
            enforces_integer_column_bounds() -> bool;
            tracks_heap_hot_updates() -> bool;
            compresses_large_values_out_of_line() -> bool;
            unavailable_wait_categories() -> Option<CatalogKey<'static>>;
            query_family_grouping() -> Option<QueryFamilyGrouping>;
            integrity_history_note() -> Option<&'static str>;
            statement_metrics() -> StatementMetrics;
            wait_sampling() -> Option<WaitSampling>;
            scoped_signal_label(key: &str, scope: crate::SignalScope) -> Option<crate::i18n::Message>;
            page_size_kb() -> Option<u32>;
            limitation_keys() -> &'static [CatalogKey<'static>];
            limitations() -> Vec<String>;
            storage_file_label(kind: crate::FileKind, database: Option<&str>, name: &str) -> String;
            missing_storage_latency_reason(track_io_timing_off: bool, has_performance_schema: bool, family: &str) -> String;
            missing_connection_signal_reason(version: &str) -> String;
            missing_unfinished_runs_reason(is_slow_log: bool, app_log: Option<&str>, family: &str) -> String;
            workload_window_start_is_exact_reset() -> bool;
            strips_bracketed_database_prefix() -> bool;
            rounds_windowed_workload_to_intervals() -> bool;
            statement_digests_reset_with_table_counters() -> bool;
            per_node_index_usage_resets() -> bool;
            counter_reset_basis() -> CounterResetBasis;
            many_keys_phrase(verb: &str) -> String;
            bulk_insert_phrase() -> String;
            deadlocks_keep_latest_only() -> bool;
            unstable_query_guidance() -> UnstableQueryGuidance;
            failing_query_windowed_aborts_without_codes() -> bool;
            replica_lag_kind() -> ReplicaLagKind;
            storage_file_grouping() -> StorageFileGrouping;
            connection_slot_uses_processes() -> Option<bool>;
            session_wait_reports_lock_type() -> bool;
            idle_in_transaction_prevention_advice() -> String;
            reader_lock_rcsi_advice() -> Option<String>;
            numbers_query_store_plans() -> bool;
            wait_log_category_meaning() -> String;
            wait_log_category_gist() -> String;
        }
    };
}

macro_rules! server_answers {
    ($expand:ident $(, $source:ident)?) => {
        $expand! {
            $($source;)?
            inactive_index_state(server: &ServerInfo) -> crate::IndexState;
            hide_index(server: &ServerInfo, schema: &str, table: &str, index: &str) -> Option<String>;
            unused_index_advice(server: &ServerInfo, table_kind: Option<&str>) -> String;
            change_setting(server: &ServerInfo, name: &str, value: &str) -> SettingChange;
            database_setting(server: &ServerInfo, name: &str, value: &str) -> Option<SettingChange>;
            supports_online_rebuild(server: &ServerInfo) -> bool;
            index_advice_sources(server: &ServerInfo, has_workload: bool) -> Option<String>;
            lock_history(server: &ServerInfo) -> LockHistory;
            signal_scope(server: &ServerInfo, key: &str) -> crate::MeasurementScope;
            wait_not_per_statement(server: &ServerInfo, category: &str) -> String;
            unknown_counter_start_key(server: &ServerInfo) -> Option<&'static str>;
            sequence_allocation_advice(server: &ServerInfo) -> SequenceAllocationAdvice;
            connection_churn_spec(server: &ServerInfo) -> Option<ConnectionChurnSpec>;
        }
    };
}

macro_rules! declare_answers {
    ($($method:ident($($arg:ident: $input:ty),*) -> $output:ty;)*) => {
        $(fn $method(&self $(, $arg: $input)*) -> $output;)*
    };
}

macro_rules! forward_answers {
    ($source:ident; $($method:ident($($arg:ident: $input:ty),*) -> $output:ty;)*) => {
        $(
            fn $method(&self $(, $arg: $input)*) -> $output {
                $source::$method(self $(, $arg)*)
            }
        )*
    };
}

macro_rules! profile_server_answers {
    ($($method:ident($server:ident: &ServerInfo $(, $arg:ident: $input:ty)*) -> $output:ty;)*) => {
        $(
            fn $method(&self, $server: &ServerInfo $(, $arg: $input)*) -> $output {
                Profile::$method(self, self.server_policy($server) $(, $arg)*)
            }
        )*
    };
}

trait AnswerSource {
    shared_answers!(declare_answers);
    server_answers!(declare_answers);

    fn product(&self, recorded: &str) -> Option<ProductFacts>;
    fn plan_work_threshold(
        &self,
        flavor: Option<&str>,
        server_version: Option<&str>,
        has_row_cost_basis: bool,
    ) -> Option<f64>;
    fn wait_report_scope_and_source(
        &self,
        server: &ServerInfo,
        workload_hours: Option<f64>,
        uptime_hours: Option<f64>,
        attributed: bool,
    ) -> (crate::WaitScope, String);
}

impl AnswerSource for Profile {
    shared_answers!(forward_answers, Profile);
    server_answers!(profile_server_answers);

    fn product(&self, recorded: &str) -> Option<ProductFacts> {
        Profile::product(self, recorded).map(ProductFacts::from)
    }

    fn plan_work_threshold(
        &self,
        flavor: Option<&str>,
        server_version: Option<&str>,
        has_row_cost_basis: bool,
    ) -> Option<f64> {
        Profile::plan_work_threshold(self, PlanCostInput { flavor, server_version, has_row_cost_basis })
    }

    fn wait_report_scope_and_source(
        &self,
        server: &ServerInfo,
        workload_hours: Option<f64>,
        uptime_hours: Option<f64>,
        attributed: bool,
    ) -> (crate::WaitScope, String) {
        let period = WaitPolicyPeriod { server: self.server_policy(server), workload_hours, uptime_hours };
        Profile::wait_report_scope_and_source(self, period, attributed)
    }
}

fn server_cases(engine: EngineId) -> Vec<(&'static str, ServerInfo)> {
    let roster = culprit_portable_roster::builtin_roster();
    let source =
        super::server(engine.clone(), crate::test_support::engine(&roster, &engine).label(), "unknown", vec![]);
    let mut cases = vec![("unrecognized-version", source.clone())];
    for (name, product, version) in [
        ("mysql-just-before-invisible", "MySQL", "5.7.44-log"),
        ("mysql-first-invisible", "MySQL", "8.0.0"),
        ("mariadb-before-ignored", "MariaDB 10.5", "10.5.29"),
        ("mariadb-first-ignored", "MariaDB 10.6", "10.6.0"),
        ("mariadb-unrecognized-version", "MariaDB", "unknown"),
    ] {
        let mut server = source.clone();
        server.product = product.into();
        server.version = version.into();
        cases.push((name, server));
    }
    for (name, platform) in [
        ("azure-database", Platform::AzureSqlDatabase),
        ("azure-managed-instance", Platform::AzureSqlManagedInstance),
        ("other-managed", Platform::AmazonRds),
    ] {
        let mut server = source.clone();
        server.platform = Some(platform);
        cases.push((name, server));
    }
    for (name, edition) in [
        ("enterprise", "Enterprise Edition"),
        ("developer", "Developer Edition"),
        ("azure-edition", "Azure"),
        ("standard", "Standard Edition"),
    ] {
        let mut server = source.clone();
        server.edition = Some(edition.into());
        cases.push((name, server));
    }
    for (name, capabilities) in [
        ("with-performance-schema", vec![Capability::PerformanceSchema]),
        ("with-index-usage", vec![Capability::IndexUsage]),
        ("with-both-counter-sources", vec![Capability::IndexUsage, Capability::PerformanceSchema]),
        ("with-missing-indexes", vec![Capability::MissingIndexes]),
    ] {
        let mut server = source.clone();
        server.capabilities = capabilities;
        cases.push((name, server));
    }
    let mut maria = source;
    maria.product = "MariaDB 11.8.9".into();
    maria.version = "11.8.9".into();
    maria.capabilities = vec![Capability::PerformanceSchema];
    cases.push(("mariadb-with-performance-schema", maria));
    cases
}

fn public_error(error: Error) -> Value {
    let rule = error.diagnostic().and_then(|diagnostic| diagnostic.code_rule());
    json!({ "error": error, "rule": rule })
}

fn dialect_cases(dialect: &dyn Dialect) -> Vec<(String, Value)> {
    let mut cases = Vec::new();
    for name in ["orders", "select", "odd.name", "a]b", "p`q", "r\\s", "a\"b"] {
        cases.push((format!("quote {name:?}"), json!([dialect.quote(name), dialect.qualified(&["shop", name])])));
    }
    let keys = ["customer_id".into(), "placed_at DESC".into()];
    let include = ["customer_id".into(), "state".into()];
    for (case, target, unique, filter, online) in [
        ("online", "\"shop\".\"orders\"", true, Some("state = 'open'"), Online::Yes),
        ("blocking", "orders", false, None, Online::No),
        ("edition-unknown", "[shop].[orders]", true, None, Online::Unknown),
        ("quoted-period", "\"shop.with.dot\".\"orders\"", false, Some("state IS NOT NULL"), Online::Unknown),
        ("wrapped-schema", "[database].[shop].[orders]", false, None, Online::Yes),
    ] {
        let index =
            NewIndex { target, unique, name: "orders_by_customer", keys: &keys, include: &include, filter, online };
        let tokens = ["customer_id", "placed_at DESC"];
        let statement = ["main", "shop"].map(|table_schema| {
            dialect.create_index_with_keys(&index, IndexKeys::Statement { keys: &tokens, table_schema })
        });
        cases.push((
            format!("index {case}"),
            json!({
                "catalog": dialect.create_index(&index),
                "statement": statement,
                "refresh": dialect.refresh_statistics(target),
            }),
        ));
    }
    cases.push((
        "drop".into(),
        json!([
            dialect.drop_index("shop", "orders", "orders_by_customer"),
            dialect.drop_index_from_tokens("\"shop\".\"orders\"", "\"orders_by_customer\""),
        ]),
    ));
    for id in
        ["", "93", "id'quoted", "id\\quoted", "id\tcontrol", "aabbccddeeff00112233445566778899/42/2026-01-02T03:04:05Z"]
    {
        cases.push((format!("end session {id:?}"), json!(dialect.end_session(id))));
    }
    cases
}

fn capture(owner: crate::ResolvedEngine, spec: &(impl AnswerSource + ?Sized)) -> Vec<Answer> {
    let engine = owner.id();
    let mut rows = Vec::new();
    let mut record = Recorder { engine, rows: &mut rows };
    macro_rules! answer {
        ($method:ident, $case:expr, $value:expr) => {
            record.record(stringify!($method), $case, $value)
        };
        ($method:ident) => {
            answer!($method, "default", spec.$method())
        };
    }

    answer!(unavailable_wait_categories);
    answer!(index_write_accounting, "default", format!("{:?}", spec.index_write_accounting()));
    answer!(
        query_family_grouping,
        "default",
        spec.query_family_grouping().map(|grouping| match grouping {
            QueryFamilyGrouping::CachedStatements => "cached-statements",
            QueryFamilyGrouping::NormalizedValueLists => "normalized-value-lists",
        })
    );
    answer!(uuid_storage, "default", spec.uuid_storage().map(|storage| (storage.data_type, storage.cost_context)));
    answer!(default_database);
    answer!(system_databases);
    answer!(default_port);
    answer!(integrity_history_note);
    answer!(evidence_presentation);
    answer!(connection_security);
    answer!(partition_tail);
    let facts = owner.facts();
    answer!(products, "default", facts.products);
    answer!(sql_syntax, "default", facts.sql_syntax);
    answer!(statement_metrics);
    answer!(constraint_validation);
    answer!(cleanup_evidence);
    answer!(wait_sampling);
    answer!(page_size_kb);
    answer!(parallel_thread_rows_include_leader);
    answer!(limitation_keys);
    answer!(limitations);
    answer!(deadlock_retry_detail);
    answer!(deadlock_limitation);
    answer!(label);
    answer!(abilities);
    answer!(estimated_plans_label);
    answer!(advisor_strips_database_prefix);
    answer!(foreign_key_requires_backing_index);
    answer!(requires_native_index_definition);
    answer!(workload_window_start_is_exact_reset);
    answer!(online_index_ddl, "default", format!("{:?}", spec.online_index_ddl()));
    answer!(supports_vacuum_and_not_valid_constraints);
    answer!(connect);
    answer!(session_actions);
    answer!(session_id_format);
    answer!(waiting_state);
    answer!(validates_statements_on_server);
    answer!(check_support, "default", format!("{:?}", spec.check_support()));
    answer!(native_plan_extension);
    answer!(native_plan_save_label);
    answer!(native_plan_save_hint);
    answer!(at_prefixed_compiled_parameters);
    answer!(primary_key_size_note);
    answer!(distributed_query_workers);
    answer!(preserves_generated_index_name_case);
    answer!(strips_bracketed_database_prefix);
    answer!(rounds_windowed_workload_to_intervals);
    answer!(statement_digests_reset_with_table_counters);
    answer!(per_node_index_usage_resets);
    answer!(counter_reset_basis, "default", format!("{:?}", spec.counter_reset_basis()));
    answer!(requires_docdb_sharding_for_index_catalog);
    answer!(bulk_insert_phrase);
    answer!(deadlocks_keep_latest_only);
    answer!(plans_may_be_generic);
    answer!(counts_per_index_writes);
    answer!(plan_omits_filter_predicates);
    answer!(foreign_keys_opt_in_per_connection);
    answer!(enforces_integer_column_bounds);
    answer!(tracks_heap_hot_updates);
    answer!(compresses_large_values_out_of_line);
    answer!(unstable_query_guidance, "default", format!("{:?}", spec.unstable_query_guidance()));
    answer!(failing_query_windowed_aborts_without_codes);
    answer!(replica_lag_kind, "default", format!("{:?}", spec.replica_lag_kind()));
    answer!(storage_file_grouping, "default", format!("{:?}", spec.storage_file_grouping()));
    answer!(connection_slot_uses_processes);
    answer!(supports_plan_trigger_timings);
    answer!(session_wait_reports_lock_type);
    answer!(idle_in_transaction_prevention_advice);
    answer!(reader_lock_rcsi_advice);
    answer!(numbers_query_store_plans);
    answer!(entra_allowed_host_suffixes);
    answer!(deadlock_key_lookup_uses_rcsi);
    answer!(deadlock_write_lock_hint_sql);
    answer!(has_uncosted_plan_sort_and_temp_steps);
    answer!(supports_memory_grant_feedback);
    answer!(azure_database_label);
    answer!(wait_log_category_meaning);
    answer!(wait_log_category_gist);

    record_table_answers(engine.clone(), spec, &mut rows);
    record_sql_answers(engine.clone(), spec, &mut rows);
    record_server_answers(engine.clone(), spec, &mut rows);
    rows
}

struct Recorder<'a> {
    engine: EngineId,
    rows: &'a mut Vec<Answer>,
}

impl Recorder<'_> {
    fn record(&mut self, method: &str, case: impl Into<String>, value: impl Serialize) {
        self.rows.push(Answer {
            engine: self.engine.clone(),
            method: method.into(),
            case: case.into(),
            value: serde_json::to_value(value).expect("serializable portable answer"),
        });
    }
}

fn record_table_answers(engine: EngineId, spec: &(impl AnswerSource + ?Sized), rows: &mut Vec<Answer>) {
    let mut record = Recorder { engine, rows };
    for key in [
        "culpritaggregatefreshness",
        "culprit_aggregate_freshness",
        "CULPRITAGGREGATEFRESHNESS",
        "culpritendpoints",
        "sslmode",
        "sslrootcert",
        "sslca",
        "",
        "unknown",
    ] {
        record.record("connection_option", format!("{key:?}"), spec.connection_option(key));
    }
    for product in [
        "",
        "Unknown 8",
        "MariaDB",
        "MariaDB-extra",
        "MariaDB 11.8.9",
        "mariaDB 11",
        " MariaDB 11",
        "TimescaleDB",
        "TimescaleDB-tail",
        "TimescaleDB 2.31",
        "timescaledb",
        " TimescaleDB",
    ] {
        record.record("product", format!("{product:?}"), spec.product(product));
    }
    for key in [
        "select",
        "SeLeCt",
        "between",
        "analyse",
        "current_schema",
        "notnull",
        "system_user",
        "NONCONCURRENTLY",
        "orders",
        " select",
        "",
        "É",
    ] {
        record.record("is_reserved_identifier", format!("{key:?}"), spec.is_reserved_identifier(key));
    }
    for kind in [
        None,
        Some("table"),
        Some("hypertable"),
        Some("timescale-chunk"),
        Some("timescale-unresolved"),
        Some("HYPERTABLE"),
    ] {
        for (case, value) in dialect_cases(spec.table_dialect(kind)) {
            record.record("table_dialect", format!("{kind:?} {case}"), value);
        }
    }
    for (case, value) in dialect_cases(spec.dialect()) {
        record.record("dialect", case, value);
    }
    for name in [
        "cost threshold for parallelism",
        "max degree of parallelism",
        "optimize for ad hoc workloads",
        "max server memory (MB)",
        "max server memory (mb)",
        "Unknown",
    ] {
        record.record("default_setting_value", name, spec.default_setting_value(name));
    }
    for ability in Ability::ALL {
        record.record("refusal", wire_name(&ability), spec.refusal(ability));
    }
    for kind in [" SELECT ", "select", "SELECT WITHOUT QUERY", "XML SELECT", " JSON select ", "EXPLAIN", "UPDATE", ""] {
        record.record("is_server_read_statement", format!("{kind:?}"), spec.is_server_read_statement(kind));
    }
    for clustered in [false, true] {
        record.record(
            "table_ddl_index_clustering_keyword",
            clustered.to_string(),
            spec.table_ddl_index_clustering_keyword(clustered),
        );
    }
}

fn record_sql_answers(engine: EngineId, spec: &(impl AnswerSource + ?Sized), rows: &mut Vec<Answer>) {
    let mut record = Recorder { engine, rows };
    for command in ["", "SELECT", "SET X=1", "reset", "discard", "DISCARD", "reset all"] {
        record.record("session_advice", format!("{command:?}"), spec.session_advice(command));
    }
    for name in [
        "sleep",
        "load_extension",
        "unknown",
        "yb_create_restore_point",
        "yb_servers",
        "yb_servers_metrics",
        "yb_lock_status",
        "yb_table_properties",
        "yb_is_local_table",
        "yb_get_local_tserver_uuid",
        "yb_server_region",
        "yb_server_cloud",
        "yb_server_zone",
        "yb_hash_code",
        "yb_is_database_colocated",
        "YB_UNRECOGNIZED",
    ] {
        record.record("mutating_function", name, spec.mutating_function(name));
    }
    for (flavor, version) in [
        (None, None),
        (Some("MariaDB"), None),
        (Some("mArIaDb"), Some("8.4.0")),
        (Some(" MariaDB"), None),
        (None, Some("11.8.9-MariaDB")),
        (None, Some("11.8.9-mariadb")),
        (Some("mysql"), Some("11.8.9-MariaDB")),
    ] {
        for basis in [false, true] {
            record.record(
                "plan_work_threshold",
                format!("{flavor:?} {version:?} {basis}"),
                spec.plan_work_threshold(flavor, version, basis),
            );
        }
    }
    for target in ["shop.orders", "\"shop.with.dot\".\"orders\"", "[db].[shop].[orders]"] {
        record.record("refresh_statistics", target, spec.refresh_statistics(target));
    }
    let short = Some((4, None));
    let long = Some((8, None));
    let scale = Some((8, Some(2)));
    for (old, old_params, new, new_params) in [
        ("varchar", short, "varchar", long),
        ("varchar", long, "varchar", short),
        ("varchar", short, "varchar", Some((8000, None))),
        ("varchar", short, "varchar", Some((8001, None))),
        ("varchar", None, "varchar", None),
        ("varchar", short, "varchar", None),
        ("varchar", None, "varchar", long),
        ("varchar", short, "varchar", scale),
        ("nvarchar", short, "nvarchar", Some((4000, None))),
        ("nvarchar", short, "nvarchar", Some((4001, None))),
        ("nvarchar", long, "nvarchar", short),
        ("nvarchar", None, "nvarchar", long),
        ("nvarchar", short, "nvarchar", scale),
        ("nvarchar", short, "nvarchar", None),
        ("varchar", short, "text", None),
        ("text", None, "text", None),
        ("varchar", short, "text", long),
        ("numeric", Some((4, Some(2))), "numeric", scale),
        ("numeric", scale, "numeric", Some((4, Some(2)))),
        ("numeric", scale, "numeric", long),
        ("numeric", short, "numeric", Some((8, Some(0)))),
        ("numeric", scale, "numeric", None),
        ("numeric", None, "numeric", scale),
        ("varbit", short, "varbit", long),
        ("varbit", long, "varbit", short),
        ("varbit", short, "varbit", None),
        ("varbit", None, "varbit", long),
        ("text", None, "varchar", None),
        ("int", None, "bigint", None),
    ] {
        let case = format!("{old} {old_params:?} → {new} {new_params:?}");
        record.record(
            "metadata_only_type_widening",
            case,
            spec.metadata_only_type_widening(old, old_params, new, new_params),
        );
    }
    for (id, generation) in [("", ""), ("42", "2026-01-02T03:04:05Z"), ("native-id", ""), ("native-id", "generation")] {
        record.record("live_session_id", format!("{id:?} {generation:?}"), spec.live_session_id(id, generation));
    }
    let ysql_at_limit = "x".repeat(160);
    let ysql_over_limit = "x".repeat(161);
    let clickhouse_at_limit = "é".repeat(128);
    let clickhouse_over_limit = format!("{clickhouse_at_limit}x");
    for (case, id) in [
        ("empty", ""),
        ("zero", "0"),
        ("number", "42"),
        ("spaced", " 42 "),
        ("negative", "-1"),
        ("overflow", "18446744073709551616"),
        ("maximum", "18446744073709551615"),
        ("nineteen-digits", "9999999999999999999"),
        ("fractional", "1.5"),
        ("quoted", "id'quoted"),
        ("tab", "id\tcontrol"),
        ("ysql-at-limit", &ysql_at_limit),
        ("ysql-over-limit", &ysql_over_limit),
        ("clickhouse-at-limit", &clickhouse_at_limit),
        ("clickhouse-over-limit", &clickhouse_over_limit),
        ("rfc3339", "aabbccddeeff00112233445566778899/42/2026-01-02T03:04:05Z"),
        ("timestamp-with-offset", "AABBCCDD-EEFF-0011-2233-445566778899/42/2026-01-02 03:04:05.123+00"),
        ("missing-clock", "aabbccddeeff00112233445566778899/42"),
        ("extra-segment", "aabbccddeeff00112233445566778899/42/2026-01-02T03:04:05Z/extra"),
        ("invalid-clock", "aabbccddeeff00112233445566778899/42/unknown"),
        ("invalid-node", "gabbccddeeff00112233445566778899/42/2026-01-02T03:04:05Z"),
        ("short-node", "db01/42/2026-01-02T03:04:05Z"),
        ("zero-backend", "aabbccddeeff00112233445566778899/0/2026-01-02T03:04:05Z"),
        ("invalid-backend", "aabbccddeeff00112233445566778899/backend/2026-01-02T03:04:05Z"),
    ] {
        record.record("validate_session_id", case, spec.validate_session_id(id).map_err(public_error));
    }
    for verb in ["UPDATE", "DELETE", "update", ""] {
        record.record("many_keys_phrase", format!("{verb:?}"), spec.many_keys_phrase(verb));
    }
    for data_type in ["int", "char", "clob", "text", "blob", "real", "float", "double", "decimal", "charint", ""] {
        record.record("fk_type_affinity", format!("{data_type:?}"), spec.fk_type_affinity(data_type));
    }
    for (query, plan) in [("42", "31"), ("0", "00"), ("x", "31"), ("42", ""), ("", "31"), ("42", "-1"), ("42", "1.0")] {
        record.record("force_plan_sql", format!("{query:?} {plan:?}"), spec.force_plan_sql(query, plan));
    }
    for data_type in [
        "VARCHAR(MAX)",
        "xml",
        "text",
        "ntext",
        "image",
        "geography",
        "geometry",
        "bytea",
        "JSON",
        "jsonb",
        "varchar",
        "character varying",
        "int",
        "",
    ] {
        record.record(
            "is_large_value_column_type",
            format!("{data_type:?}"),
            spec.is_large_value_column_type(data_type),
        );
    }
    for nullability in ["NOT NULL", "NULL"] {
        for default in [None, Some("nextval('orders_id')"), Some("quantity * price"), Some("NEXTVAL('orders_id')")] {
            record.record(
                "table_ddl_generated_column_clauses",
                format!("{nullability} {default:?}"),
                spec.table_ddl_generated_column_clauses(nullability, default),
            );
        }
    }
}

fn record_server_answers(engine: EngineId, spec: &(impl AnswerSource + ?Sized), rows: &mut Vec<Answer>) {
    let mut record = Recorder { engine, rows };
    let servers = server_cases(engine.clone());
    let native = &servers[0].1;
    let signal_keys = [
        "batch-requests",
        "compiles-per-batch",
        "recompiles-per-batch",
        "page-life",
        "new-connections",
        "pooled-reuse",
        "threadpool-wait-ms",
        "grant-wait-ms",
        "signal-wait",
        "threadpool-waits",
        "connections",
        "checkpoints",
        "checkpoints-requested",
        "oldest-transaction",
        "history-length",
        "row-lock-time",
        "row-lock-waits",
        "unknown",
    ];
    // One representative of each independent server value, and combinations only for questions that depend on both.
    for (case, server) in &servers {
        let lock = spec.lock_history(server);
        let capture = match lock.capture {
            LockCapture::LogLockWaits => ("log waits", None),
            LockCapture::SlowQueryLog => ("slow log", None),
            LockCapture::Existing(key) => ("existing", Some(key)),
        };
        record.record("lock_history", *case, (lock.label, capture));
        record.record("inactive_index_state", *case, spec.inactive_index_state(server));
        record.record("hide_index", *case, spec.hide_index(server, "shop", "orders", "orders_by_customer"));
        record.record("supports_online_rebuild", *case, spec.supports_online_rebuild(server));
        record.record("unknown_counter_start_key", *case, spec.unknown_counter_start_key(server));
        record.record("sequence_allocation_advice", *case, format!("{:?}", spec.sequence_allocation_advice(server)));
        record.record("connection_churn_spec", *case, format!("{:?}", spec.connection_churn_spec(server)));
        record.record("unused_index_advice", *case, spec.unused_index_advice(server, None));
        record.record("change_setting", *case, setting_parts(spec.change_setting(server, "work_mem", "4MB")));
        for workload in [false, true] {
            record.record(
                "index_advice_sources",
                format!("{case} workload={workload}"),
                spec.index_advice_sources(server, workload),
            );
        }
    }
    for (case, server) in servers.iter().filter(|(case, _)| matches!(*case, "unrecognized-version" | "azure-database"))
    {
        for key in signal_keys {
            record.record("signal_scope", format!("{case} {key}"), spec.signal_scope(server, key));
        }
    }
    for key in signal_keys {
        for scope in [SignalScope::Sampled, SignalScope::SinceStartup] {
            record.record(
                "scoped_signal_label",
                format!("{key} {scope:?}"),
                spec.scoped_signal_label(key, scope).map(|message| {
                    let rendered = message.render();
                    (message, rendered)
                }),
            );
        }
    }
    for kind in ["table", "hypertable", "timescale-chunk", "timescale-unresolved", "HYPERTABLE"] {
        record.record("unused_index_advice", kind, spec.unused_index_advice(native, Some(kind)));
    }
    for (name, value) in [
        ("application_name", "open"),
        ("application_name", "café's"),
        ("application_name", "a\\b"),
        ("application_name", "a\0b"),
        ("application_name", "a\nb"),
        ("application_name", "a\u{1a}b"),
        ("work_mem", "1.5"),
        ("work_mem", ".5"),
        ("work_mem", "1."),
        ("work_mem", "-1"),
        ("work_mem", "."),
        ("work_mem", "1.2.3"),
        ("work_mem", ""),
        ("cache_size", "-500"),
        ("statement_timeout", "10"),
        ("lock_timeout", "10"),
        ("idle_in_transaction_session_timeout", "10"),
        ("default_statistics_target", "10"),
        ("WORK_MEM", "4MB"),
        ("track_io_timing", "on"),
        ("random_page_cost", "1.2"),
    ] {
        let case = format!("{name} = {value:?}");
        record.record("change_setting", &case, setting_parts(spec.change_setting(native, name, value)));
        record.record("database_setting", &case, spec.database_setting(native, name, value).map(setting_parts));
    }
    for (case, server) in
        servers.iter().filter(|(case, _)| matches!(*case, "unrecognized-version" | "mariadb-first-ignored"))
    {
        for category in ["lock", "cpu", "io", "unknown"] {
            record.record(
                "wait_not_per_statement",
                format!("{case} {category}"),
                spec.wait_not_per_statement(server, category),
            );
        }
    }
    for kind in [FileKind::Log, FileKind::Temp, FileKind::Data, FileKind::Other] {
        for database in [None, Some("orders"), Some("TEMPDB")] {
            record.record(
                "storage_file_label",
                format!("{kind:?} {database:?}"),
                spec.storage_file_label(kind, database, "data.db"),
            );
        }
    }
    for track_io_timing_off in [false, true] {
        for performance_schema in [false, true] {
            record.record(
                "missing_storage_latency_reason",
                format!("timing off={track_io_timing_off}, performance schema={performance_schema}"),
                spec.missing_storage_latency_reason(track_io_timing_off, performance_schema, "statement history"),
            );
        }
    }
    for version in ["13.99", "14", "14.1", "unknown"] {
        record.record("missing_connection_signal_reason", version, spec.missing_connection_signal_reason(version));
    }
    for slow_log in [false, true] {
        for app_log in [None, Some("application log")] {
            record.record(
                "missing_unfinished_runs_reason",
                format!("slow log={slow_log}, app log={app_log:?}"),
                spec.missing_unfinished_runs_reason(slow_log, app_log, "statement history"),
            );
        }
    }
    for (case, server) in servers.iter().filter(|(case, _)| {
        matches!(*case, "unrecognized-version" | "azure-database" | "mariadb-with-performance-schema")
    }) {
        for (clock, hours) in [("unset", None), ("minutes", Some(0.5)), ("hours", Some(3.0)), ("days", Some(48.0))] {
            for attributed in [false, true] {
                record.record(
                    "wait_report_scope_and_source",
                    format!("{case} {clock}, attributed={attributed}"),
                    spec.wait_report_scope_and_source(server, hours, hours, attributed),
                );
            }
        }
        record.record(
            "wait_report_scope_and_source",
            format!("{case} independent clocks"),
            spec.wait_report_scope_and_source(server, Some(2.0), Some(76.0), true),
        );
        record.record(
            "wait_report_scope_and_source",
            format!("{case} independent clocks unattributed"),
            spec.wait_report_scope_and_source(server, Some(2.0), Some(76.0), false),
        );
    }
}

fn setting_parts(change: SettingChange) -> (String, Option<String>) {
    (change.how, change.sql)
}

fn transcript(locale: &str) -> Vec<Answer> {
    crate::i18n::scope(locale, || {
        let roster = culprit_portable_roster::builtin_roster();
        let mut rows: Vec<_> = roster.engines().flat_map(|engine| capture(engine, engine.spec())).collect();
        for engine in roster.engines() {
            let policy = engine.plan_policy();
            let mut recorder = Recorder { engine: engine.id(), rows: &mut rows };
            recorder.record(
                "infer_unqualified_catalog_objects",
                "default",
                json!(policy.infer_unqualified_catalog_objects()),
            );
            recorder.record("date_cast_index_use", "default", json!(format!("{:?}", policy.date_cast_index_use())));
            recorder.record(
                "parallel_worker_rows",
                "default",
                json!(policy.parallel_worker_rows().map(|workers| {
                    json!({"includes_leader": workers.includes_leader, "unit": format!("{:?}", workers.unit)})
                })),
            );
        }
        for engine in roster.engines() {
            let mut recorder = Recorder { engine: engine.id(), rows: &mut rows };
            record_plan_wording_answers(engine.plan_policy(), &mut recorder);
        }
        for engine in roster.engines() {
            let mut recorder = Recorder { engine: engine.id(), rows: &mut rows };
            recorder.record(
                "tables_dataset_proves_statistics_coverage",
                "default",
                engine.tables_dataset_proves_statistics_coverage(),
            );
            recorder.record(
                "replica_table_write_counters_unavailable",
                "default",
                engine.replica_table_write_counters_unavailable(),
            );
        }
        rows
    })
}

fn record_plan_wording_answers(policy: crate::PlanPolicy, recorder: &mut Recorder<'_>) {
    use crate::engines::CoverageInput;

    for (case, flavor) in [
        None,
        Some("mariadb"),
        Some("mArIaDb"),
        Some("x-mariadb"),
        Some("mariadb-11"),
        Some(" mariadb"),
        Some("mariadb "),
        Some("timescale"),
        Some("TimescaleDB"),
        Some(""),
    ]
    .into_iter()
    .enumerate()
    {
        recorder.record("label_for_saved_flavor", case.to_string(), policy.label_for_saved_flavor(flavor));
    }

    let wording = policy.coverage_wording();
    let note = |key| json!({"key": crate::i18n::catalog_key_text(key), "text": crate::i18n::t(key, &[])});
    recorder.record("generic_coverage_override", "default", wording.generic_override.map(note));
    for (case, (flavor, version, observed_actuals)) in [
        (None, None, false),
        (None, None, true),
        (Some("mArIaDb"), Some("8.0.17"), false),
        (Some("mariadb"), Some("8.0.18"), true),
        (Some("mysql"), Some("10.6.1-MariaDB"), false),
        (None, Some("10.6.1-MariaDB"), true),
        (None, Some("10.6.1-mariadb"), false),
        (Some("mariadb-prefix"), Some("8.0.18"), false),
        (Some("prefix-mariadb"), None, false),
        (Some(" mariadb "), None, false),
        (Some("timescale"), None, false),
        (Some("TimescaleDB"), None, true),
        (None, Some("5.7.44-log"), false),
        (None, Some("8.0.17"), false),
        (None, Some("8.0.18"), false),
        (None, Some("unreported"), false),
        (None, Some("5.7.44-log"), true),
    ]
    .into_iter()
    .enumerate()
    {
        let input = CoverageInput { observed_actuals, flavor, version };
        recorder.record("plan_coverage_note", case.to_string(), wording.regular_note(input).map(note));
    }
}

fn encode(rows: &[Answer]) -> String {
    let mut json = String::from("[\n");
    for (index, row) in rows.iter().enumerate() {
        if index != 0 {
            if row.engine == crate::engine_ids::MSSQL
                && (matches!(
                    row.method.as_str(),
                    "infer_unqualified_catalog_objects" | "tables_dataset_proves_statistics_coverage"
                ) || (row.method == "label_for_saved_flavor" && row.case == "0"))
            {
                // Keep the last line of each prior transcript unchanged.
                json.push_str("\n,\n");
            } else {
                json.push_str(",\n");
            }
        }
        json.push_str("  ");
        json.push_str(&serde_json::to_string(row).unwrap());
    }
    json.push_str("\n]\n");
    json
}

fn compare_answers(locale: &str, expected: &[Answer], actual: &[Answer]) {
    for (expected, actual) in expected.iter().zip(actual) {
        assert_eq!(actual, expected, "{} · {locale} · {} · {}", actual.engine, actual.method, actual.case);
    }
    assert_eq!(actual.len(), expected.len(), "case count for {locale}");
}

#[test]
fn all_portable_answers_match_baseline() {
    for &(locale, fixture) in LOCALES {
        let expected: Vec<Answer> = serde_json::from_str(fixture).unwrap_or_else(|error| panic!("{locale}: {error}"));
        let actual = transcript(locale);
        compare_answers(locale, &expected, &actual);
        assert!(encode(&actual) == fixture, "fixture bytes for {locale}");
    }
}

#[test]
fn complete_admitted_tables_dataset_statistics_coverage_matrix() {
    for engine in culprit_portable_roster::builtin_roster().engines() {
        let expected = matches!(engine.id(), owner if owner == crate::engine_ids::POSTGRES || owner == crate::engine_ids::YUGABYTE);
        assert_eq!(engine.tables_dataset_proves_statistics_coverage(), expected, "{engine}");
    }
}

#[test]
fn table_write_counters_unavailable_with_replica_marker_matrix() {
    for engine in culprit_portable_roster::builtin_roster().engines() {
        let expected = engine.id() == crate::engine_ids::POSTGRES;
        assert_eq!(engine.replica_table_write_counters_unavailable(), expected, "{engine}");
    }
}

#[test]
fn portable_answer_table_covers_profile_accessors() {
    let roster = culprit_portable_roster::builtin_roster();
    // These helpers and post-trait policies have their own callers and pins.
    const OUTSIDE_TRANSCRIPT: &[&str] = &[
        "character_types_share_fk_text_family",
        "compilation_recheck_directive",
        "explain_aggregate_run_variation",
        "grammar", // The reading and read-admission pins exercise EngineId::grammar().
        "nested_loop_conditions_support_cross_join_inference",
        "preserve_subplan_references",
        "read_safety",
        "redact_database_qualifiers",
        "redact_function_to_two_parts",
        "redact_parameter_type_schema",
        "redact_xml_plan",
        "retains_statement_family_entries",
        "server_policy",
        "unqualified_monitoring_relations",
    ];
    let accessors =
        include_str!("../profile.rs").split_once("impl Profile {\n").unwrap().1.split_once("\n}\n").unwrap().0;
    let declared: BTreeSet<_> = accessors
        .lines()
        .filter_map(|line| {
            let function = line.strip_prefix("    pub fn ").or_else(|| line.strip_prefix("    pub(crate) fn "))?;
            let name = function.split(['(', '<']).next()?;
            if OUTSIDE_TRANSCRIPT.contains(&name) {
                return None;
            }
            Some(name)
        })
        .chain(["sql_syntax"]) // The legacy tag is an EngineFacts field, independent of grammar.
        .collect();
    assert_eq!(declared.len(), 118);
    for engine in roster.engines() {
        let rows = crate::i18n::scope("en", || capture(engine, engine.spec()));
        let covered: BTreeSet<_> = rows.iter().map(|row| row.method.as_str()).collect();
        let unique: BTreeSet<_> = rows.iter().map(|row| (&row.method, &row.case)).collect();
        assert_eq!(covered, declared, "{engine}");
        assert_eq!(unique.len(), rows.len(), "{engine}: duplicate case names");
    }
}

// Read-only capture for a deliberate regeneration. The comparison test never calls this.
#[test]
#[ignore = "prints base captures for an explicit fixture regeneration"]
fn print_portable_profile_baseline() {
    for &(locale, _) in LOCALES {
        println!("BEGIN PORTABLE PROFILE {locale}\n{}END PORTABLE PROFILE {locale}", encode(&transcript(locale)));
    }
}

//! Everything Culprit knows about each engine, one file per engine: its name, what it can answer, how it spells the SQL
//! Culprit suggests ([`Dialect`]), and how it says what every check needs to say about it (applying a setting,
//! refreshing statistics, what its statement statistics don't record). Checks ask the engine's [`EngineSpec`] instead of
//! matching the engine. A new engine adds a file here and an arm in each of [`Engine::spec`] and [`native_spec`].
//! Advice a single check gives for one engine (how to fix a spill on PostgreSQL) stays with that check.
//!
//! Its words are messages in the language catalogs (`core.engines.*`): what Rust asks for is said in the current
//! language, and what the app reads (`app/src/gen/engines.json`, [`EngineFacts`]) are message keys, with ids its messages
//! `select` on where another language's words agree with the engine's (its log, its planning step).

mod clickhouse;
#[cfg(feature = "telemetry")]
mod existing_index;
#[cfg(feature = "telemetry")]
pub use existing_index::{ExistingIndexAdvice, ExistingIndexChange};
mod live_values;
mod mssql;
mod mysql;
mod native;
pub use native::{NativeEngineSpec, native_spec};
mod pg_identifiers;
mod policy_values;
mod postgres;
mod presentation;
mod products;
mod sqlite;
mod statement_metrics;
#[cfg(all(test, feature = "telemetry"))]
mod tests;
mod timescale;
mod yugabyte;

pub use crate::dialect::grammar::SqlSyntax;
#[cfg(feature = "telemetry")]
pub use live_values::WaitReportPeriod;
pub use live_values::{SessionIdFormat, WaitSampling};
pub use mssql::QueryStoreReadMode;
#[cfg(feature = "telemetry")]
pub use mssql::integrity_check_age_days as mssql_integrity_check_age_days;
#[cfg(feature = "telemetry")]
pub use mysql::{
    activity_statement_identity as mysql_activity_statement_identity, wait_category as mysql_wait_category,
};
pub use policy_values::{
    CheckSupport, CleanupEvidence, ConnectionChurnDetail, ConnectionChurnFix, ConnectionChurnSpec,
    ConstraintValidation, CounterResetBasis, IndexWriteAccounting, LockCapture, LockHistory, OnlineIndexDdlKind,
    PartitionTail, QueryFamilyGrouping, ReferencedKeyLockKind, ReplicaLagKind, SequenceAllocationAdvice, SettingChange,
    StorageFileGrouping, StorageWaitComparison, UnstableQueryGuidance, UuidStorage,
};
#[cfg(feature = "telemetry")]
pub use postgres::activity_statement_identity as postgres_activity_statement_identity;
pub use presentation::{Connect, EvidencePresentation, Refusal, StatisticsFreshness};
pub use products::{DatabaseProduct, ProductFacts, ProductSpec};
pub use statement_metrics::{PlanningStep, ReadUnit, StatementMetrics, WriteLog, WriteRows};
pub use yugabyte::node_member as ysql_node_member;
pub use yugabyte::session_target as ysql_session_target;

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::dialect::Dialect;
use crate::error::{Error, ErrorCode};
use crate::finding::Fix;
use crate::i18n::{self, Arg, CatalogKey};
use crate::model::{Ability, Engine, EngineAbilities, ServerInfo, SessionAction, wire_name};
use crate::{catalog_key, key, t};

/// Read-only catalog SQL in the engine's dialect. Column rows are schema, table, table kind, column and native type.
#[derive(Clone, Copy)]
pub struct EditorCatalogQueries {
    pub columns: &'static str,
    pub databases: &'static str,
    /// Some table types can only be inspected individually, for example SQLite virtual tables.
    pub supplemental: Option<SupplementalCatalogQueries>,
}

#[derive(Clone, Copy)]
pub struct SupplementalCatalogQueries {
    pub list_tables: &'static str,
    pub columns_for: fn(&str) -> String,
}

#[cfg(feature = "telemetry")]
pub enum MissingWaitEvidence {
    SampledSessions,
    InstrumentedWaits,
    WaitCounters,
    Unavailable { explanation: &'static str, source: Option<&'static str> },
}

/// Source of the dashboard's health and replication evidence. Lag counters also describe what an empty set proves.
#[cfg(feature = "telemetry")]
pub enum OperationalDashboard {
    ReplicaLag { empty_status: crate::TileStatus, empty_message: &'static str },
    ClickHouseSystemTables,
}

/// Portable capabilities, SQL grammar, and presentation policy for one engine.
pub trait EngineSpec: Send + Sync {
    /// A native source without wait categories can explain which request measurements it does retain.
    fn unavailable_wait_categories(&self) -> Option<CatalogKey<'static>> {
        None
    }
    fn index_write_accounting(&self) -> IndexWriteAccounting;
    fn query_family_grouping(&self) -> Option<QueryFamilyGrouping> {
        None
    }
    fn lock_history(&self, server: &ServerInfo) -> LockHistory;
    /// Native wire option explicitly admitted from a connection URI.
    fn connection_option(&self, _normalized: &str) -> Option<&'static str> {
        None
    }
    fn uuid_storage(&self) -> Option<UuidStorage> {
        None
    }

    /// Database selected by discovery when the source supplies no application database.
    fn default_database(&self) -> &'static str;
    fn system_databases(&self) -> &'static [&'static str] {
        &[]
    }
    /// Source-free network endpoint default. None means this provider does not have a network port.
    fn default_port(&self) -> Option<u16>;
    /// Native provenance of a recorded integrity-check result, where this engine exposes one.
    fn integrity_history_note(&self) -> Option<&'static str> {
        None
    }
    fn evidence_presentation(&self) -> EvidencePresentation;
    /// TLS policy and native option names; file engines have no network security settings.
    fn connection_security(&self) -> Option<crate::ConnectionSecuritySpec> {
        None
    }

    /// Whether a finite last catalog boundary can establish that inserts will run out of range partitions.
    fn partition_tail(&self) -> PartitionTail;
    /// The provider's default product followed by any independently identified products it also serves.
    fn products(&self) -> &'static [ProductSpec];

    fn product(&self, recorded: &str) -> Option<&'static ProductSpec> {
        let products = self.products();
        products
            .iter()
            .find(|p| p.prefix.is_some_and(|prefix| recorded.starts_with(prefix)))
            .or_else(|| products.first())
    }
    fn sql_syntax(&self) -> SqlSyntax;
    /// Meaning and presentation of statement counters, independently of SQL grammar or storage.
    fn statement_metrics(&self) -> StatementMetrics;
    fn constraint_validation(&self) -> ConstraintValidation;
    fn cleanup_evidence(&self) -> CleanupEvidence;
    /// How a live wait sample is collected. Required so a new engine cannot inherit another engine's description.
    fn wait_sampling(&self) -> Option<WaitSampling>;
    /// Whether a health counter measures this database or a shared server, independently of its temporal scope.
    fn signal_scope(&self, server: &ServerInfo, key: &str) -> crate::MeasurementScope;
    /// A native label that already names its shared scope.
    #[cfg(feature = "telemetry")]
    fn scoped_signal_label(&self, _key: &str, _scope: crate::SignalScope) -> Option<crate::i18n::Message> {
        None
    }
    /// Advice for the driver's session settings or reset command, after generic transactions and pings are handled.
    fn session_advice(&self, _command: &str) -> Option<String> {
        None
    }
    fn mutating_function(&self, _name: &str) -> bool {
        false
    }
    /// Fixed storage page size in KiB when this engine reports buffer/read counts in fixed-size pages (`Some(8)` on
    /// PostgreSQL and SQL Server; `None` on DocDB/Yugabyte, MySQL, ClickHouse, SQLite).
    fn page_size_kb(&self) -> Option<u32> {
        None
    }
    /// Estimated plan cost of reading ~10,000 rows (`MANY_ROWS`) in this engine's native plan units, or `None` when
    /// the engine's plan cost scale has no calibrated materiality threshold.
    fn plan_work_threshold(&self, _is_mariadb: bool, _has_row_cost_basis: bool) -> Option<f64> {
        None
    }
    /// Whether `NodeRuntime::thread_rows` records participating parallel workers (`Some(true)` when the vector already
    /// includes all threads, `Some(false)` when the leader's rows must be derived from `act_rows - sum(workers)`, or
    /// `None` when per-worker row skew is not modeled).
    fn parallel_thread_rows_include_leader(&self) -> Option<bool> {
        None
    }
    fn inactive_index_state(&self, server: &ServerInfo) -> crate::IndexState;
    /// A reversible alternative to dropping an index, only when this server supports it.
    fn hide_index(&self, _server: &ServerInfo, _schema: &str, _table: &str, _index: &str) -> Option<String> {
        None
    }
    fn unused_index_advice(&self, server: &ServerInfo, table_kind: Option<&str>) -> String;
    /// What a scan of it can't establish, as message keys: the app says them from its facts.
    fn limitation_keys(&self) -> &'static [CatalogKey<'static>];
    /// What a scan of it can't establish, in the current language.
    fn limitations(&self) -> Vec<String> {
        self.limitation_keys().iter().copied().map(|key| i18n::t(key, &[])).collect()
    }
    /// Public collection limits, safe to show after private collector details have been removed for sharing.
    fn deadlock_retry_detail(&self) -> Option<String> {
        None
    }
    fn deadlock_limitation(&self) -> Option<String> {
        None
    }
    /// "SQL Server": the engine's name in sentences (a server's product can say more: MariaDB).
    fn label(&self) -> &'static str {
        self.products().first().map_or("Database", |p| p.label)
    }

    /// What it can answer: sessions, wait samples, measured runs… (see [`EngineAbilities`]).
    fn abilities(&self) -> EngineAbilities;

    /// Message key: what estimated plans are called here, by the command that asks for one ("Estimated plans
    /// (EXPLAIN)"): the label of [`crate::model::Capability::Showplan`] on this engine.
    fn estimated_plans_label(&self) -> CatalogKey<'static>;

    /// How it spells the SQL Culprit suggests.
    fn dialect(&self) -> &'static dyn Dialect;

    /// Whether a bare token is a known reserved identifier word in this grammar.
    fn is_reserved_identifier(&self, _token: &str) -> bool {
        false
    }

    /// A storage-managed table may constrain DDL even when it speaks the server's usual SQL dialect.
    fn table_dialect(&self, _kind: Option<&str>) -> &'static dyn Dialect {
        self.dialect()
    }

    /// How to set `name` to `value` on a server Culprit reaches with SQL.
    fn change_setting(&self, server: &ServerInfo, name: &str, value: &str) -> SettingChange;
    /// A known fresh-install default. Equality with it does not establish the administrator's intent.
    fn default_setting_value(&self, _name: &str) -> Option<&'static str> {
        None
    }

    /// How to set `name` to `value` for the scanned database alone, where the engine keeps settings per database and
    /// its owner may set this one without being a superuser (PostgreSQL's `ALTER DATABASE … SET` for a setting of
    /// context `user`). It works on a managed service too, where the server's own settings are the platform's. `None`
    /// where the setting is only the server's.
    fn database_setting(&self, _server: &ServerInfo, _name: &str, _value: &str) -> Option<SettingChange> {
        None
    }
    fn supports_online_rebuild(&self, _server: &ServerInfo) -> bool {
        false
    }

    /// The fix for a table whose optimizer statistics are stale: recompute them (`target` already qualified), and how
    /// to keep them fresh.
    fn refresh_statistics(&self, target: &str) -> Fix;

    /// Why a wait in `category` ("io", "lock", "cpu"…) isn't put on any statement.
    fn wait_not_per_statement(&self, server: &ServerInfo, category: &str) -> String;

    /// Where the index advisor's candidates come from here, when that needs saying (no missing-index requests, no
    /// statement history). `has_workload`: the scan has statement statistics.
    fn index_advice_sources(&self, server: &ServerInfo, has_workload: bool) -> Option<String>;

    /// Human label for a storage latency file entry on the dashboard storage tile.
    #[cfg(feature = "telemetry")]
    fn storage_file_label(&self, _kind: crate::FileKind, _database: Option<&str>, name: &str) -> String {
        name.to_owned()
    }

    /// Dashboard explanation when a scan recorded zero timed storage latency entries.
    fn missing_storage_latency_reason(
        &self,
        _track_io_timing_off: bool,
        _has_performance_schema: bool,
        _family: &str,
    ) -> String {
        t!("view.dashboard.storage.none")
    }

    /// Dashboard explanation when a scan recorded neither connection rate nor active connection signals.
    fn missing_connection_signal_reason(&self, _version: &str) -> String {
        if !self.abilities().sessions && self.default_port().is_none() {
            t!("view.dashboard.connections.serverless", engine = self.label())
        } else {
            t!("view.dashboard.connections.none")
        }
    }

    /// Dashboard explanation when no query carries unfinished/failed execution counts.
    fn missing_unfinished_runs_reason(&self, is_slow_log: bool, app_log: Option<&str>, family: &str) -> String {
        if is_slow_log {
            t!("view.dashboard.failures.slow_log", family = family)
        } else if let Some(log) = app_log {
            t!("view.dashboard.failures.app_log", log = log)
        } else {
            t!("view.dashboard.failures.none_reported", family = family)
        }
    }

    /// Whether index-advisor candidate reason strings carry a leading current-database prefix that should be stripped.
    fn advisor_strips_database_prefix(&self) -> bool {
        false
    }

    /// Whether the engine refuses dropping an index that is the sole backing index of a foreign key (`MySQL`/`InnoDB`).
    fn foreign_key_requires_backing_index(&self) -> bool {
        false
    }

    /// Whether reconstructing an index from column names alone loses native distribution/sharding clauses (`DocDB`).
    fn requires_native_index_definition(&self) -> bool {
        false
    }

    /// Whether an un-windowed workload's `window_start` records an exact database counter reset (`pg_stat_statements`).
    fn workload_window_start_is_exact_reset(&self) -> bool {
        false
    }

    /// Online/non-blocking index DDL mechanism supported by this engine's SQL grammar.
    fn online_index_ddl(&self) -> OnlineIndexDdlKind {
        OnlineIndexDdlKind::None
    }

    /// Whether the engine uses PostgreSQL heap `VACUUM FULL`, `ADD CONSTRAINT ... NOT VALID`, and `SET NOT NULL` scans.
    fn supports_vacuum_and_not_valid_constraints(&self) -> bool {
        false
    }

    /// Whether widening `old_base(old_params)` to `new_base(new_params)` is metadata-only without rewriting the table.
    fn metadata_only_type_widening(
        &self,
        _old_base: &str,
        _old_params: Option<(u32, Option<u32>)>,
        _new_base: &str,
        _new_params: Option<(u32, Option<u32>)>,
    ) -> bool {
        false
    }

    /// Scope and human source description for the Waits report on this engine.
    #[cfg(feature = "telemetry")]
    fn wait_report_scope_and_source(
        &self,
        period: WaitReportPeriod<'_>,
        attributed: bool,
    ) -> (crate::WaitScope, String);

    /// How a person connects to it, as the new-connection form asks.
    fn connect(&self) -> Connect;

    /// What may be done to another session from Live, outside production.
    fn session_actions(&self) -> Vec<SessionAction> {
        Vec::new()
    }

    fn session_id_format(&self) -> SessionIdFormat;

    #[cfg(feature = "telemetry")]
    fn live_session_id(&self, id: &str, generation: &str) -> String {
        self.session_id_format().display(id, generation)
    }

    /// Validate a Live session's engine-specific identity before resolving credentials or issuing an operation.
    fn validate_session_id(&self, session: &str) -> crate::Result<()> {
        crate::session_number(session).map(|_| ())
    }

    /// The word the engine uses for a statement that is waiting ("suspended" on SQL Server).
    fn waiting_state(&self) -> &'static str {
        "active"
    }

    /// Why it can't do `ability`, said the same by the desktop, the CLI, the MCP server and the browser demo. An engine
    /// overrides the ones it can say better than this.
    fn refusal(&self, _ability: Ability) -> Refusal {
        Refusal::cant()
    }

    /// Whether the engine can compile a batch on the server (`SHOWPLAN`) to confirm statement count and read-only shape
    /// before executing a read or measured run.
    fn validates_statements_on_server(&self) -> bool {
        false
    }

    /// Whether a server-reported statement type from `Provider::statement_types` is an allowed pure read.
    fn is_server_read_statement(&self, statement_type: &str) -> bool {
        statement_type.trim().eq_ignore_ascii_case("SELECT")
    }

    /// Built-in check families that apply to this engine (`Engine::engines_where`).
    fn check_support(&self) -> CheckSupport;

    /// Native file extension for raw execution plans exported from the UI (`Some("sqlplan")` on SQL Server).
    fn native_plan_extension(&self) -> Option<&'static str> {
        None
    }

    /// Catalog key for the native plan download action label.
    fn native_plan_save_label(&self) -> &'static str {
        key!("ui.plans.share.save_native")
    }

    /// Catalog key for the native plan download action hint.
    fn native_plan_save_hint(&self) -> &'static str {
        key!("ui.plans.share.save_native_hint")
    }

    /// Whether compiled parameter lists bind `@`-prefixed tokens in SQL editor previews.
    fn at_prefixed_compiled_parameters(&self) -> bool {
        false
    }

    /// Optional UI tooltip key explaining primary-key storage sizing on this engine (`YugabyteDB`).
    fn primary_key_size_note(&self) -> Option<&'static str> {
        None
    }

    /// Whether archive query timelines track distributed worker executions across cluster nodes (`ClickHouse`).
    fn distributed_query_workers(&self) -> bool {
        false
    }

    /// Whether generated index DDL names preserve table-name casing (`SQL Server`) rather than lowercasing.
    fn preserves_generated_index_name_case(&self) -> bool {
        false
    }

    /// Whether presentation strips bracketed `[db].[` database prefixes from rendered finding prose (`SQL Server`).
    fn strips_bracketed_database_prefix(&self) -> bool {
        false
    }

    /// Whether windowed workload capture rounds requested windows up to whole hourly intervals (`Query Store`).
    fn rounds_windowed_workload_to_intervals(&self) -> bool {
        false
    }

    /// Whether truncating statement digests resets table and index I/O counters at the same time (`performance_schema`).
    fn statement_digests_reset_with_table_counters(&self) -> bool {
        false
    }

    /// Whether index-usage counters reset independently per cluster node and require `DOCDB_INDEX_USAGE`.
    fn per_node_index_usage_resets(&self) -> bool {
        false
    }

    /// How cumulative counter uptime relates to server start vs statistics resets.
    fn counter_reset_basis(&self) -> CounterResetBasis {
        CounterResetBasis::ServerRestart
    }

    /// Catalog key explaining an undated counter start when counter age is unavailable (`YugabyteDB`, `MariaDB userstat`).
    fn unknown_counter_start_key(&self, _server: &ServerInfo) -> Option<&'static str> {
        None
    }

    /// Whether complete index-catalog assessment also requires `TABLE_STORAGE` and DocDB sharding metadata.
    fn requires_docdb_sharding_for_index_catalog(&self) -> bool {
        false
    }

    /// Phrase describing how one statement updates or deletes many keys (`verb` is `"UPDATE"` or `"DELETE"`).
    fn many_keys_phrase(&self, verb: &str) -> String;

    /// Phrase describing how one statement inserts many rows.
    fn bulk_insert_phrase(&self) -> String;

    /// Advice for replacing per-row sequence/counter round trips in chatty workloads.
    fn sequence_allocation_advice(&self, server: &ServerInfo) -> SequenceAllocationAdvice;

    /// Whether the engine's native deadlock report retains only the single most recent deadlock (`InnoDB`).
    fn deadlocks_keep_latest_only(&self) -> bool {
        false
    }

    /// Whether `EXPLAIN` plans may reflect generic parameter planning (`PostgreSQL`).
    fn plans_may_be_generic(&self) -> bool {
        false
    }

    /// Whether catalog index stats count per-index write operations directly (`SQL Server`).
    fn counts_per_index_writes(&self) -> bool {
        false
    }

    /// Whether query plans omit filter and join predicate expressions (`SQLite EXPLAIN QUERY PLAN`).
    fn plan_omits_filter_predicates(&self) -> bool {
        false
    }

    /// Whether foreign-key enforcement is opt-in per connection (`SQLite PRAGMA foreign_keys`).
    fn foreign_keys_opt_in_per_connection(&self) -> bool {
        false
    }

    /// Whether integer column declarations enforce fixed 32-bit bounds (`false` on SQLite dynamic type affinity).
    fn enforces_integer_column_bounds(&self) -> bool {
        true
    }

    /// Optional engine-specific type-affinity canonicalization for foreign-key column type matching (`SQLite`).
    fn fk_type_affinity(&self, _lower_trimmed: &str) -> Option<&'static str> {
        None
    }

    /// Whether heap storage tracks HOT (heap-only tuple) updates (`PostgreSQL`).
    fn tracks_heap_hot_updates(&self) -> bool {
        false
    }

    /// Native SQL to force a prior plan ID for a regressed query when supported (`Query Store`).
    fn force_plan_sql(&self, _query_id: &str, _plan_id: &str) -> Option<String> {
        None
    }

    /// Whether `data_type` is an out-of-line / LOB / variable-max column type on this engine.
    fn is_large_value_column_type(&self, _data_type: &str) -> bool {
        false
    }

    /// Whether large values are automatically compressed out-of-line (`PostgreSQL TOAST`).
    fn compresses_large_values_out_of_line(&self) -> bool {
        false
    }

    /// Guidance keys and capabilities for diagnosing unstable query runtimes on this engine.
    fn unstable_query_guidance(&self) -> UnstableQueryGuidance;

    /// Thresholds and wording selectors for connection-churn detection on this server.
    fn connection_churn_spec(&self, _server: &ServerInfo) -> Option<ConnectionChurnSpec> {
        None
    }

    /// Whether unfinished statement counts come from windowed execution history without SQL error codes (`Query Store`).
    fn failing_query_windowed_aborts_without_codes(&self) -> bool {
        false
    }

    /// Native replication mechanism family for replica-lag wording.
    fn replica_lag_kind(&self) -> ReplicaLagKind {
        ReplicaLagKind::TransactionLogRedo
    }

    /// How physical storage latency files are grouped and named in findings.
    fn storage_file_grouping(&self) -> StorageFileGrouping {
        StorageFileGrouping::NamedFiles
    }

    /// Connection-slot architecture when `connections` signal tracks a hard slot ceiling (`Some(true)` = process-per-conn,
    /// `Some(false)` = thread-per-conn, `None` = handled by dedicated worker pool or serverless/embedded).
    fn connection_slot_uses_processes(&self) -> Option<bool> {
        None
    }

    /// Whether actual execution plans report per-trigger timing totals separately from operator timings (`PostgreSQL`).
    fn supports_plan_trigger_timings(&self) -> bool {
        false
    }

    /// Whether `Session::wait` records a lock/wait type rather than a general command/processlist state (`false` on MySQL).
    fn session_wait_reports_lock_type(&self) -> bool {
        true
    }

    /// Engine-specific advice for preventing idle-in-transaction sessions from holding locks.
    fn idle_in_transaction_prevention_advice(&self) -> String;

    /// Additional advice when reader lock waits block behind a running writer and RCSI can avoid shared locks (`SQL Server`).
    fn reader_lock_rcsi_advice(&self) -> Option<String> {
        None
    }

    /// Whether Query Store numbers execution plans in plan-switch headlines (`SQL Server`).
    fn numbers_query_store_plans(&self) -> bool {
        false
    }

    /// Allowed Azure database hostname suffixes that may receive a Microsoft Entra ID access token for this engine.
    fn entra_allowed_host_suffixes(&self) -> &'static [&'static str];

    /// Whether key-lookup deadlocks offer RCSI alongside covering-index advice (`SQL Server`).
    fn deadlock_key_lookup_uses_rcsi(&self) -> bool {
        false
    }

    /// Example `SELECT` statement demonstrating how to acquire an update/write lock when reading rows about to change.
    fn deadlock_write_lock_hint_sql(&self) -> &'static str {
        "SELECT … FROM … WHERE … FOR UPDATE;"
    }

    /// Whether weighed plans omit self-costs on sort, grouping, spool, and internal temporary-table steps (`MySQL`/`MariaDB`).
    fn has_uncosted_plan_sort_and_temp_steps(&self) -> bool {
        false
    }

    /// Whether actual plans carry native optimizer Memory Grant Feedback verdicts (`SQL Server`).
    fn supports_memory_grant_feedback(&self) -> bool {
        false
    }

    /// Display label when running on `Platform::AzureDatabase` (or Azure's managed service for this engine).
    fn azure_database_label(&self) -> &'static str;

    /// Full plain-language meaning of the `"log"` wait category on this engine.
    fn wait_log_category_meaning(&self) -> String;

    /// Short one-sentence tile gist of the `"log"` wait category on this engine.
    fn wait_log_category_gist(&self) -> String;

    /// Clauses rendered for a generated/identity column in synthesized `CREATE TABLE` DDL, or `None` when generated
    /// columns require the original captured table definition.
    #[cfg(feature = "telemetry")]
    fn table_ddl_generated_column_clauses(&self, _nullability: &str, _default: Option<&str>) -> Option<Vec<String>> {
        None
    }

    /// Clustering keyword (`"CLUSTERED "` / `"NONCLUSTERED "` on SQL Server, `""` elsewhere) for synthesized `CREATE INDEX`.
    #[cfg(feature = "telemetry")]
    fn table_ddl_index_clustering_keyword(&self, _is_clustered: bool) -> &'static str {
        ""
    }
}

/// Everything the app needs to know about an engine without a connection: written to `app/src/gen/engines.json`.
#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
pub struct EngineFacts {
    pub default_port: Option<u16>,
    pub page_size_kb: Option<u32>,
    pub evidence_presentation: EvidencePresentation,
    pub partition_tail: PartitionTail,
    pub label: String,
    pub products: Vec<ProductFacts>,
    pub abilities: EngineAbilities,
    pub session_actions: Vec<SessionAction>,
    pub session_id_format: SessionIdFormat,
    pub waiting_state: String,
    pub connect: Connect,
    /// Message keys: what a scan of it can't establish.
    pub limitations: Vec<String>,
    /// The reason for every ability it lacks, by ability.
    pub refusals: BTreeMap<String, Refusal>,
    pub sql_syntax: SqlSyntax,
    pub statement_metrics: StatementMetrics,
    pub constraint_validation: ConstraintValidation,
    pub cleanup_evidence: CleanupEvidence,
    pub integrity_history_note: Option<String>,
    pub wait_sampling: Option<WaitSampling>,
    pub connection_security: Option<crate::ConnectionSecuritySpec>,
    pub native_plan_extension: Option<String>,
    pub native_plan_save_label: String,
    pub native_plan_save_hint: String,
    pub at_prefixed_compiled_parameters: bool,
    pub primary_key_size_note: Option<String>,
    pub distributed_query_workers: bool,
}

impl SqlSyntax {
    fn setting_literal(self, value: &str) -> Option<String> {
        if self == Self::Postgres && value.contains('\0') {
            return None;
        }
        if is_unsigned_decimal(value) {
            return Some(value.to_owned());
        }
        if self == Self::Mysql && value.contains(['\\', '\0', '\u{1a}']) {
            // Hex text is independent of NO_BACKSLASH_ESCAPES and survives client NUL/EOF handling.
            let hex: String = value.bytes().map(|b| format!("{b:02x}")).collect();
            return Some(format!("_utf8mb4 X'{hex}'"));
        }
        let quoted = value.replace('\'', "''");
        Some(match self {
            // E strings have the same meaning with either standard_conforming_strings setting.
            Self::Postgres if value.contains('\\') => format!("E'{}'", quoted.replace('\\', "\\\\")),
            Self::Clickhouse => format!("'{}'", quoted.replace('\\', "\\\\")),
            Self::Mssql if !value.is_ascii() => format!("N'{quoted}'"),
            Self::Mssql | Self::Sqlite | Self::Postgres | Self::Mysql => format!("'{quoted}'"),
        })
    }
}

fn is_unsigned_decimal(value: &str) -> bool {
    let (whole, fraction) = value.split_once('.').unwrap_or((value, ""));
    !(whole.is_empty() && fraction.is_empty()) && whole.bytes().chain(fraction.bytes()).all(|c| c.is_ascii_digit())
}

impl Engine {
    /// Engines whose [`CheckSupport`] satisfies `predicate`, in canonical [`Engine::ALL`] order.
    pub fn engines_where(predicate: impl Fn(CheckSupport) -> bool) -> Vec<Engine> {
        Engine::ALL.into_iter().filter(|e| predicate(e.spec().check_support())).collect()
    }

    /// Resolve only the configured/default route. This never establishes a native database incarnation.
    pub fn network_port(self, explicit: Option<u16>) -> crate::Result<u16> {
        explicit
            .or_else(|| self.spec().default_port())
            .ok_or_else(|| Error::new(ErrorCode::Unsupported, t!("core.connection.network_port_unavailable")))
    }

    /// Everything Culprit knows about this engine.
    pub fn spec(self) -> &'static dyn EngineSpec {
        match self {
            Engine::Mssql => &mssql::Mssql,
            Engine::Postgres => &postgres::Postgres,
            Engine::Yugabyte => &yugabyte::Yugabyte,
            Engine::Mysql => &mysql::Mysql,
            Engine::Sqlite => &sqlite::Sqlite,
            Engine::Clickhouse => &clickhouse::ClickHouse,
        }
    }

    pub fn label(self) -> &'static str {
        self.spec().label()
    }

    pub fn sql_syntax(self) -> SqlSyntax {
        self.spec().sql_syntax()
    }

    /// What the engine can answer, defined in its own file: the CLI, the MCP server and the app offer only these, and
    /// the app reads this same table (`app/src/gen/abilities.json`, written by this crate's tests).
    pub fn abilities(self) -> EngineAbilities {
        self.spec().abilities()
    }

    /// How this engine spells the SQL Culprit suggests.
    pub fn dialect(self) -> &'static dyn Dialect {
        self.spec().dialect()
    }

    /// The error a surface returns when asked for something the engine can't do, in the current language.
    pub fn refused(self, ability: Ability) -> Error {
        let r = self.spec().refusal(ability);
        let id = wire_name(&ability);
        let args = [("engine", Arg::from(self.label())), ("ability", Arg::from(id.as_str()))];
        let error = Error::new(ErrorCode::Unsupported, i18n::t(i18n::borrow_catalog_key(&r.message), &args));
        match r.hint {
            Some(hint) => error.with_hint(i18n::t(i18n::borrow_catalog_key(&hint), &args)),
            None => error,
        }
    }

    /// What the app reads about this engine (see [`EngineFacts`]).
    pub fn facts(self) -> EngineFacts {
        let spec = self.spec();
        let abilities = spec.abilities();
        EngineFacts {
            default_port: spec.default_port(),
            page_size_kb: spec.page_size_kb(),
            evidence_presentation: spec.evidence_presentation(),
            connection_security: spec.connection_security(),
            partition_tail: spec.partition_tail(),
            products: spec.products().iter().map(|product| product.facts()).collect(),
            statement_metrics: spec.statement_metrics(),
            constraint_validation: spec.constraint_validation(),
            cleanup_evidence: spec.cleanup_evidence(),
            integrity_history_note: spec.integrity_history_note().map(str::to_owned),
            wait_sampling: spec.wait_sampling(),
            sql_syntax: spec.sql_syntax(),
            label: spec.label().into(),
            abilities,
            session_actions: spec.session_actions(),
            session_id_format: spec.session_id_format(),
            waiting_state: spec.waiting_state().into(),
            connect: spec.connect(),
            limitations: spec.limitation_keys().iter().map(|key| key.to_string()).collect(),
            refusals: Ability::ALL
                .into_iter()
                .filter(|a| !abilities.has(*a))
                .map(|a| (wire_name(&a), spec.refusal(a)))
                .collect(),
            native_plan_extension: spec.native_plan_extension().map(str::to_owned),
            native_plan_save_label: spec.native_plan_save_label().to_owned(),
            native_plan_save_hint: spec.native_plan_save_hint().to_owned(),
            at_prefixed_compiled_parameters: spec.at_prefixed_compiled_parameters(),
            primary_key_size_note: spec.primary_key_size_note().map(str::to_owned),
            distributed_query_workers: spec.distributed_query_workers(),
        }
    }
}

/// A sentence about a period of `hours`, worded whole per unit as [`crate::span_words`] rounds it.
#[cfg(feature = "telemetry")]
pub(crate) fn wait_per_unit(hours: f64, keys: [CatalogKey<'static>; 3], args: &[(&str, Arg)]) -> String {
    let (key, n) = match crate::span_length(hours) {
        crate::SpanLength::Days(n) => (keys[0], n),
        crate::SpanLength::Hours(n) => (keys[1], n),
        crate::SpanLength::Minutes(n) => (keys[2], n),
    };
    let mut all = vec![("n", Arg::Number(n)), ("count", Arg::Text(crate::format::digits(format!("{n}"))))];
    all.extend(args.iter().cloned());
    i18n::t(key, &all)
}

/// A server engine Culprit talks to: everything but what only one engine keeps (SQL Server's last actual plans and live
/// per-step counters), which that engine adds.
const SERVER: EngineAbilities = EngineAbilities {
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
};

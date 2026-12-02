//! Everything Culprit knows about each engine, one file per engine: its name, what it can answer, how it spells the SQL
//! Culprit suggests ([`Dialect`]), and how it says what every check needs to say about it (applying a setting,
//! refreshing statistics, what its statement statistics don't record). Checks ask the engine's [`EngineSpec`] instead of
//! matching the engine. A new engine is one more file here and one arm in [`Engine::spec`]; advice a single check gives
//! for one engine (how to fix a spill on PostgreSQL) stays with that check.
//!
//! Its words are messages in the language catalogs (`core.engines.*`): what Rust asks for is said in the current
//! language, and what the app reads (`app/src/gen/engines.json`, [`EngineFacts`]) are message keys, with ids its messages
//! `select` on where another language's words agree with the engine's (its log, its planning step).

mod clickhouse;
#[cfg(feature = "telemetry")]
mod existing_index;
#[cfg(feature = "telemetry")]
pub use existing_index::{ExistingIndexAdvice, ExistingIndexChange};
mod mssql;
mod mysql;
mod pg_identifiers;
mod postgres;
mod presentation;
mod products;
mod sqlite;
#[cfg(all(test, feature = "telemetry"))]
mod tests;
mod timescale;
mod yugabyte;

pub use mssql::QueryStoreReadMode;
#[cfg(feature = "telemetry")]
pub use mssql::integrity_check_age_days as mssql_integrity_check_age_days;
#[cfg(feature = "telemetry")]
pub use mysql::{
    activity_statement_identity as mysql_activity_statement_identity, wait_category as mysql_wait_category,
};
#[cfg(feature = "telemetry")]
pub use postgres::activity_statement_identity as postgres_activity_statement_identity;
pub use presentation::{EvidencePresentation, StatisticsFreshness};
pub use products::{DatabaseProduct, ProductFacts, ProductSpec};
pub use yugabyte::node_member as ysql_node_member;
pub use yugabyte::session_target as ysql_session_target;

use std::borrow::Cow;
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::dialect::Dialect;
use crate::error::{Error, ErrorCode};
use crate::finding::Fix;
use crate::i18n::{self, Arg, CatalogKey, StoredCatalogKey};
use crate::model::{Ability, Engine, EngineAbilities, ServerInfo, SessionAction, wire_name};
use crate::{catalog_key, key, t};

/// How to apply a server setting: the SQL that does it (`sp_configure`, `ALTER SYSTEM` and a reload, `SET PERSIST`,
/// `PRAGMA`) and a sentence on where and how. A managed service changes settings in its own control instead; the checks'
/// `setting_change` says so before asking the engine.
#[derive(Clone, Debug, PartialEq)]
pub struct SettingChange {
    /// One sentence: where and how to set it.
    pub how: String,
    /// The statements, on servers where they work.
    pub sql: Option<String>,
}

/// Whether a finite last boundary establishes a finite overall partition range.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
pub enum PartitionTail {
    FromCatalog,
    Unbounded,
    Unsupported,
    Unknown,
}

/// What a collected constraint issue means to the engine, independently of SQL grammar.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
pub enum ConstraintValidation {
    /// SQL Server's trusted constraints may inform optimization.
    OptimizerTrust,
    /// PostgreSQL CHECK constraints may inform constraint exclusion when its settings permit it.
    CheckExclusion,
    /// YSQL records deferred validation without establishing a planner consequence.
    Deferred,
    /// This provider does not collect constraint validation issues.
    Unsupported,
}

/// Which native evidence can establish cleanup retention, independently of SQL grammar or engine identity.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
pub enum CleanupEvidence {
    LoggedAndVersionedTransactions,
    TransactionHorizons,
    SharedUndoReadViews,
    FileLock,
    Unavailable,
}

/// How Live labels an already qualified native actor. This formats an identity; it does not discover one.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
pub enum SessionIdFormat {
    NativeId,
    NativeIdAndGeneration,
}

#[cfg(feature = "telemetry")]
impl SessionIdFormat {
    pub fn display(self, id: &str, generation: &str) -> String {
        match self {
            Self::NativeId => id.to_owned(),
            Self::NativeIdAndGeneration => format!("{id}/{generation}"),
        }
    }
}

/// Recorded clocks and server metadata used to describe the waits report's period.
#[cfg(feature = "telemetry")]
pub struct WaitReportPeriod<'a> {
    pub server: &'a ServerInfo,
    /// Normalized workload window, absent when there was no workload.
    pub workload_hours: Option<f64>,
    pub uptime_hours: Option<f64>,
}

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

/// What a reported table write counts when estimating secondary-index upkeep.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IndexWriteAccounting {
    Statements,
    NonHotRows,
    Changes,
}

/// How a source groups different texts in its native statement history.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum QueryFamilyGrouping {
    CachedStatements,
    NormalizedValueLists,
}

/// How an operator can capture the next lock holder after a transient wait.
pub struct LockHistory {
    pub capture: LockCapture,
    pub label: &'static str,
}

pub enum LockCapture {
    LogLockWaits,
    SlowQueryLog,
    Existing(&'static str),
}

#[derive(Clone, Copy)]
pub struct UuidStorage {
    pub data_type: &'static str,
    pub cost_context: &'static str,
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

/// One engine, as checks and every surface see it.
pub trait EngineSpec: Send + Sync {
    fn editor_catalog_queries(&self) -> Option<EditorCatalogQueries> {
        None
    }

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
    /// Source IDs the built-in collector reports in response to this request.
    /// An empty slice means the collector leaves accounting to the scan backstop.
    #[cfg(feature = "telemetry")]
    fn snapshot_opt_in_sources(&self, opt_in: crate::SnapshotOptIn) -> &'static [&'static str];

    /// Whether the engine's typed snapshot evidence accounts for this request without a top-level source outcome.
    #[cfg(feature = "telemetry")]
    fn snapshot_opt_in_has_evidence(&self, _opt_in: crate::SnapshotOptIn, _snapshot: &crate::Snapshot) -> bool {
        false
    }

    /// Whether this outcome accounts for the native failure diagnostics request.
    #[cfg(feature = "telemetry")]
    fn is_native_failure_or_job_source(&self, source_id: &str) -> bool {
        crate::SnapshotOptIn::NativeFailures.matches_source(self, source_id)
    }

    #[cfg(feature = "telemetry")]
    fn missing_wait_evidence(&self) -> MissingWaitEvidence;
    #[cfg(feature = "telemetry")]
    fn operational_dashboard(&self) -> OperationalDashboard;

    /// Database selected by discovery when the source supplies no application database.
    fn default_database(&self) -> &'static str;
    fn system_databases(&self) -> &'static [&'static str] {
        &[]
    }
    /// Source-free network endpoint default. None means this provider does not have a network port.
    fn default_port(&self) -> Option<u16>;

    /// Fixed native counter vocabulary is source-owned, not inferred by common consumers from an engine name.
    #[cfg(feature = "telemetry")]
    fn performance_counters(&self) -> Option<&'static crate::telemetry::PerformanceCounterProfile> {
        None
    }

    /// Only the native source owner defines connection-counter populations and optional same-read clocks.
    #[cfg(feature = "telemetry")]
    fn connection_outcome_profile(
        &self,
        _source: &str,
        _counters: &crate::telemetry::NativeCounterSet,
    ) -> Option<crate::ConnectionOutcomeProfile> {
        None
    }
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
    /// Source-owned native statement qualifiers may identify a compute member. A scope label, endpoint or query
    /// identifier alone cannot supply that identity; the enclosing read must independently qualify its epoch.
    fn statement_counter_member(
        &self,
        _identity: &crate::telemetry::NativeQueryIdentity,
    ) -> Option<crate::telemetry::SharedResourceIdentity> {
        None
    }
    /// Additional native retry counts from a qualified statement row. Engines without this evidence leave it absent.
    #[cfg(feature = "telemetry")]
    fn statement_retries(
        &self,
        _source: &str,
        _sample: &crate::telemetry::StatementCounterSample,
    ) -> Option<crate::statement_work_report::StatementRetryCounts> {
        None
    }
    /// Retry accounting for a recorded query population with a native identity.
    #[cfg(feature = "telemetry")]
    fn query_retries(
        &self,
        _query: &crate::QueryStat,
    ) -> Option<(crate::telemetry::SharedResourceIdentity, crate::statement_work_report::StatementRetryCounts)> {
        None
    }
    fn constraint_validation(&self) -> ConstraintValidation;
    fn cleanup_evidence(&self) -> CleanupEvidence;
    /// How a live wait sample is collected. Required so a new engine cannot inherit another engine's description.
    fn wait_sampling(&self) -> Option<WaitSampling>;
    /// Meaning of an individual source-native wait type, independently of translated category labels.
    #[cfg(feature = "telemetry")]
    fn native_wait_mechanism(&self, _native_type: &str) -> Option<crate::telemetry::WaitMechanism> {
        None
    }
    /// Broad wait class for an individual source-native wait type when its mechanism does not already imply one.
    #[cfg(feature = "telemetry")]
    fn native_wait_class(&self, _native_type: &str) -> Option<crate::telemetry::WaitClass> {
        None
    }
    /// Exact endpoint task-wait meaning, independent of a plan operator or a causal diagnosis.
    #[cfg(feature = "telemetry")]
    fn execution_task_wait(&self, _native_type: &str) -> Option<crate::telemetry::ExecutionTaskWaitKind> {
        None
    }
    /// Exact native commit-stage meaning, separate from historical wait-counter classification.
    #[cfg(feature = "telemetry")]
    fn commit_wait_stage(&self, native_type: &str) -> Option<crate::CommitPipelineStage> {
        match self.native_wait_mechanism(native_type) {
            Some(crate::telemetry::WaitMechanism::LogRateGovernance(component)) => {
                Some(crate::CommitPipelineStage::RateGovernance { component: Some(component) })
            }
            _ => None,
        }
    }
    /// Native log-counter meaning. Source/type/unit/reset/scope are preserved by the pure consumer.
    #[cfg(feature = "telemetry")]
    fn commit_counter_kind(
        &self,
        _source: &str,
        _set: &crate::telemetry::NativeCounterSet,
        _counter: &crate::telemetry::NativeCounterSample,
    ) -> Option<crate::CommitPipelineCounterKind> {
        None
    }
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
    /// Whether un-incarnated database captures require an explicit local member/owner witness before pairing catalogs.
    fn requires_local_catalog_owner_without_incarnation(&self) -> bool {
        false
    }
    /// Whether target-level schema catalogs (`Tables`, `Indexes`, `Columns`, etc., excluding node-local `Settings`)
    /// apply across node-partitioned captures within the same cluster incarnation.
    fn shares_cluster_catalog_across_nodes(&self) -> bool {
        false
    }

    /// Normalizes and validates a raw version string for a native telemetry Settings format owned by this engine.
    /// Fails closed (`None`) on unsupported or unrecognized major versions.
    #[cfg(feature = "telemetry")]
    fn normalize_native_settings_version(
        &self,
        _format: crate::telemetry::NativeSettingsFormat,
        _raw_version: &str,
    ) -> Option<String> {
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

    /// A safe edit of the recorded definition, or the reason a separate index is needed.
    #[cfg(feature = "telemetry")]
    fn modify_existing_index(&self, change: &ExistingIndexChange<'_>) -> ExistingIndexAdvice;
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

    /// Engine-specific explanatory notes for the Waits report.
    #[cfg(feature = "telemetry")]
    fn wait_report_notes(
        &self,
        _snapshot: &crate::Snapshot,
        _scope: crate::WaitScope,
        _io_timing_change: Option<&SettingChange>,
    ) -> Vec<String> {
        Vec::new()
    }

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

    /// Whether `ANSI_QUOTES` is enabled in the captured server settings (`MySQL`/`MariaDB` `sql_mode`).
    #[cfg(feature = "telemetry")]
    fn ansi_quotes_enabled(&self, _settings: &[crate::Setting]) -> bool {
        false
    }

    /// Whether plan redaction strips leading bracketed database qualifiers from plan expressions (`SQL Server`).
    fn plan_strips_database_qualifier(&self) -> bool {
        false
    }

    /// Whether native execution plans are Showplan XML documents (`SQL Server`).
    fn native_plan_is_showplan_xml(&self) -> bool {
        false
    }

    /// Whether telemetry partition subjects include shared elastic/resource pools (`SQL Server`).
    fn supports_resource_pool_subject(&self) -> bool {
        false
    }

    /// Whether wait-counter snapshots support shared resource-pool scope (`SQL Server`).
    fn supports_resource_pool_wait_counters(&self) -> bool {
        false
    }

    /// Whether `format` is a native telemetry settings format owned by this engine.
    #[cfg(feature = "telemetry")]
    fn accepts_native_settings_format(&self, _format: crate::telemetry::NativeSettingsFormat) -> bool {
        false
    }

    /// Assemble a validated native-failures `EngineFact` from retained sample observations for this engine.
    #[cfg(feature = "telemetry")]
    fn native_failures_from_observations(
        &self,
        _source: String,
        _observed_from: String,
        _observed_until: String,
        _resource: Option<crate::telemetry::SharedResourceIdentity>,
        _observations: &[crate::Observation],
    ) -> crate::Result<crate::facts::EngineFact> {
        Err(crate::telemetry::CollectionStop::InvalidPage.error())
    }

    /// Attach prior-scan baselines to engine-specific operational observations when comparing two snapshots.
    #[cfg(feature = "telemetry")]
    fn compare_engine_observations(&self, _previous: &crate::Snapshot, _current: &mut crate::Snapshot) {}

    /// Baseline reading recorded on an engine-specific operational observation, if any.
    #[cfg(feature = "telemetry")]
    fn snapshot_baseline_reference<'a>(
        &self,
        _snapshot: &'a crate::Snapshot,
    ) -> Option<&'a crate::operations::CounterReading> {
        None
    }

    /// When `Some(note)`, `table_ddl` emits only a captured original table definition or `note` (never synthesized DDL).
    #[cfg(feature = "telemetry")]
    fn table_ddl_captured_only(&self) -> Option<crate::i18n::Message> {
        None
    }

    /// Clauses rendered for a generated/identity column in synthesized `CREATE TABLE` DDL, or `None` when generated
    /// columns require the original captured table definition.
    #[cfg(feature = "telemetry")]
    fn table_ddl_generated_column_clauses(&self, _nullability: &str, _default: Option<&str>) -> Option<Vec<String>> {
        None
    }

    /// Primary-key column list rendered inside `CONSTRAINT ... PRIMARY KEY (...)` in synthesized `CREATE TABLE` DDL.
    #[cfg(feature = "telemetry")]
    fn table_ddl_primary_key_columns(&self, pk: &crate::IndexStat, quote: &dyn Fn(&str) -> String) -> String {
        pk.columns.iter().map(|c| quote(crate::dialect::strip_asc_desc(c).0)).collect::<Vec<_>>().join(", ")
    }

    /// Trailing storage/distribution clause appended before `;` on synthesized `CREATE TABLE` DDL (`YugabyteDB`).
    #[cfg(feature = "telemetry")]
    fn table_ddl_table_suffix(&self, _table: &crate::TableStat) -> String {
        String::new()
    }

    /// Optional explanatory comment emitted ahead of `CREATE TABLE` in `TableDdl` (`YugabyteDB`).
    #[cfg(feature = "telemetry")]
    fn table_ddl_leading_note(&self, _table: &crate::TableStat) -> Option<crate::i18n::Message> {
        None
    }

    /// Whether `table_ddl` skips secondary indexes that have no captured `CREATE INDEX` definition (`SQLite`).
    #[cfg(feature = "telemetry")]
    fn table_ddl_skips_undefined_secondary_indexes(&self) -> bool {
        false
    }

    /// Clustering keyword (`"CLUSTERED "` / `"NONCLUSTERED "` on SQL Server, `""` elsewhere) for synthesized `CREATE INDEX`.
    #[cfg(feature = "telemetry")]
    fn table_ddl_index_clustering_keyword(&self, _is_clustered: bool) -> &'static str {
        ""
    }
}

/// The SQL grammar a server speaks, independently of its storage engine and measurements.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
#[ts(export)]
pub enum SqlSyntax {
    Clickhouse,
    Mssql,
    Postgres,
    Mysql,
    Sqlite,
}
impl SqlSyntax {
    pub(crate) fn folds_bare_predicate_identifiers(self, qualified: bool) -> bool {
        match self {
            // PostgreSQL folds unquoted names. SQLite compares names case-insensitively.
            Self::Postgres | Self::Sqlite => true,
            // MySQL column names are case-insensitive, but database and table qualifiers depend on server settings.
            Self::Mysql => !qualified,
            // SQL Server follows the catalog collation. ClickHouse resolves identifiers by their spelling.
            Self::Mssql | Self::Clickhouse => false,
        }
    }

    pub(crate) fn dollar_quoted_strings(self) -> bool {
        matches!(self, Self::Postgres | Self::Clickhouse)
    }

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

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
pub enum WaitSampling {
    Sessions,
    Counters,
}

/// What the engine calls finding a statement's plan before running it: SQL Server compiles, the others plan. Messages
/// `select` on it (`{planning, select, compiling {..} other {..}}`), so another language's words can agree with it.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum PlanningStep {
    Planning,
    Compiling,
}

impl PlanningStep {
    /// The message key of its label: "Planning", "Compiling".
    pub fn label_key(self) -> &'static str {
        match self {
            PlanningStep::Planning => key!("core.engines.planning.planning"),
            PlanningStep::Compiling => key!("core.engines.planning.compiling"),
        }
    }
}

/// The log a statement's changes are written to before they reach the data files: PostgreSQL's WAL, the others'
/// transaction log. Messages `select` on it (`{log, select, wal {..} other {..}}`).
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum WriteLog {
    Unavailable,
    Wal,
    TransactionLog,
}

impl WriteLog {
    /// The message key of its name in a sentence: "WAL", "log".
    pub fn name_key(self) -> &'static str {
        match self {
            WriteLog::Unavailable => key!("core.engines.clickhouse.no_log"),
            WriteLog::Wal => key!("core.engines.log.wal"),
            WriteLog::TransactionLog => key!("core.engines.log.transaction_log"),
        }
    }

    /// The message key of the label of what a statement wrote to it: "WAL written", "Log written".
    pub fn written_key(self) -> &'static str {
        match self {
            WriteLog::Unavailable => key!("core.engines.clickhouse.no_log"),
            WriteLog::Wal => key!("core.engines.log_written.wal"),
            WriteLog::TransactionLog => key!("core.engines.log_written.transaction_log"),
        }
    }
}

/// What a statement's reads are counted in: pages on most engines, rows examined on MySQL and MariaDB (the rows the
/// storage engine handed to the server). Messages `select` on it.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum ReadUnit {
    RowsRead,
    Pages,
    RowsExamined,
}

impl ReadUnit {
    /// The message key of a run's reads as a metric's label: "Pages read per run", "Rows examined per run".
    pub fn per_run_key(self) -> &'static str {
        match self {
            ReadUnit::RowsRead => key!("core.engines.clickhouse.reads"),
            ReadUnit::Pages => key!("common.metric.pages_read_per_run"),
            ReadUnit::RowsExamined => key!("common.metric.rows_examined_per_run"),
        }
    }
}

/// What the row count of a statement that writes means: the rows it touched, the rows it changed, or (where the engine
/// counts nothing else) the rows it returned.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum WriteRows {
    Rows,
    Changed,
    Returned,
}

impl WriteRows {
    /// The message key of a run's rows as a metric's label: "Rows changed per run".
    pub fn per_run_key(self) -> CatalogKey<'static> {
        match self {
            WriteRows::Rows => catalog_key!("core.engines.write_rows.rows"),
            WriteRows::Changed => catalog_key!("core.engines.write_rows.changed"),
            WriteRows::Returned => catalog_key!("common.metric.rows_returned_per_run"),
        }
    }

    /// The message key of the rows of all its runs as a metric's label: "Rows changed".
    pub fn total_key(self) -> &'static str {
        match self {
            WriteRows::Rows => key!("common.metric.rows"),
            WriteRows::Changed => key!("core.engines.write_rows.changed_total"),
            WriteRows::Returned => key!("common.metric.rows_returned"),
        }
    }
}

/// Counter semantics shared with the app. Optional facts describe support; a particular scan may still lack data. Its
/// words are message keys, said with [`i18n::t`]; a note's `{engine}` is the server's display name, including product
/// variants such as MariaDB.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
pub struct StatementMetrics {
    pub planning: PlanningStep,
    /// Message key: what [`StatementMetrics::planning`] is called ("Compiling").
    pub planning_label: Cow<'static, str>,
    pub planning_setting: Option<Cow<'static, str>>,
    pub compilation_history: bool,
    pub reads: ReadUnit,
    /// Message key: a run's reads ("Pages read per run").
    pub reads_label: Cow<'static, str>,
    /// What a write's row count means; `None` where the engine counts no rows for a write (MySQL).
    pub write_rows: Option<WriteRows>,
    /// A run's rows of a write, said in the current language when the facts were asked for ("Rows changed per run"),
    /// for the checks that put it on a metric. The app has no use for it.
    #[serde(skip)]
    #[ts(skip)]
    pub write_rows_label: Option<Cow<'static, str>>,
    pub lock_time: bool,
    pub log: WriteLog,
    /// Message key: [`StatementMetrics::log`] in a sentence ("WAL").
    pub log_name: Cow<'static, str>,
    /// Message key: the label of what a statement wrote to it ("WAL written").
    pub log_label: Cow<'static, str>,
    pub missing_costs_note: Option<Cow<'static, str>>,
    pub errors_note: Option<Cow<'static, str>>,
    pub runtime_note: Cow<'static, str>,
    pub runtime_histogram_note: Option<Cow<'static, str>>,
    pub runtime_cache_note: Option<Cow<'static, str>>,
}

impl StatementMetrics {
    /// The words for an engine's planning step, reads, write rows and log, with the run-time note of an engine whose
    /// statistics are aggregates; its file says what else it keeps.
    fn new(planning: PlanningStep, reads: ReadUnit, write_rows: Option<WriteRows>, log: WriteLog) -> Self {
        Self {
            planning,
            planning_label: planning.label_key().into(),
            planning_setting: None,
            compilation_history: false,
            reads,
            reads_label: reads.per_run_key().into(),
            write_rows,
            write_rows_label: write_rows.map(|rows| i18n::t(rows.per_run_key(), &[]).into()),
            lock_time: false,
            log,
            log_name: log.name_key().into(),
            log_label: log.written_key().into(),
            missing_costs_note: None,
            errors_note: None,
            runtime_note: key!("core.engines.runtime_note").into(),
            runtime_histogram_note: None,
            runtime_cache_note: None,
        }
    }

    /// YSQL and PostgreSQL share these statement statistics, without sharing heap or WAL measurements.
    fn pg_stat_statements(log: WriteLog) -> Self {
        Self {
            planning_setting: Some("pg_stat_statements.track_planning".into()),
            missing_costs_note: Some(key!("core.engines.pg_stat_statements.missing_costs_note").into()),
            runtime_note: key!("core.engines.pg_stat_statements.runtime_note").into(),
            ..Self::new(PlanningStep::Planning, ReadUnit::Pages, Some(WriteRows::Changed), log)
        }
    }
}

/// Why an engine can't do something: the message and, when there's one, what to do instead, as message keys. Each is
/// said with the engine's label as `{engine}` and the ability's id as `{ability}` ([`Engine::refused`]).
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
pub struct Refusal {
    #[ts(as = "String")]
    pub message: StoredCatalogKey,
    #[ts(as = "Option<String>")]
    pub hint: Option<StoredCatalogKey>,
}

impl Refusal {
    fn new(message: CatalogKey<'static>, hint: Option<CatalogKey<'static>>) -> Refusal {
        Refusal { message: i18n::store_catalog_key(message), hint: hint.map(i18n::store_catalog_key) }
    }

    /// "PostgreSQL can't do this (last actual plan)": for an ability an engine has nothing better to say about.
    fn cant() -> Refusal {
        Refusal::new(catalog_key!("core.engines.refusal.cant"), None)
    }
}

/// How a person connects to an engine: the file they choose, or what they paste and how Culprit reads it.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
pub struct Connect {
    /// The engine where a person picks it, with what else it serves: "MySQL / MariaDB".
    pub choice: String,
    /// The database is a file on this computer (SQLite), chosen rather than pasted.
    pub file: bool,
    /// Whether Culprit can forward this connection over an SSH jump host.
    pub ssh: bool,
    /// What to paste, or the path to type, as an example.
    pub example: String,
    /// Message key: what Culprit reads, in a sentence.
    pub accepts: String,
}

impl Connect {
    fn server(choice: &str, example: &str, accepts: &'static str) -> Connect {
        Connect { choice: choice.into(), file: false, ssh: true, example: example.into(), accepts: accepts.into() }
    }

    fn without_ssh(mut self) -> Connect {
        self.ssh = false;
        self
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

/// Built-in multi-engine check families supported by an engine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CheckSupport {
    pub deadlocks: bool,
    pub over_indexed: bool,
    pub index_usage_or_filtered: bool,
    pub scan_heavy: bool,
    pub btree_duplicate_or_fk: bool,
    pub stale_stats: bool,
    pub config: bool,
    pub server_posture: bool,
    pub network_and_backup_posture: bool,
    pub operational_signals: bool,
    pub chatty_query: bool,
    pub query_plans_or_regression: bool,
    pub failing_query: bool,
    pub large_rows_or_log_or_planning: bool,
    pub untrusted_or_query_family: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CounterResetBasis {
    ServerRestart,
    CompareWithServerStart,
    AlwaysResetTimestamp,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SequenceAllocationAdvice {
    CounterSequence(String),
    BatchInserts(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReferencedKeyLockKind {
    KeyShare,
    Shared,
    InspectQuery,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StorageWaitComparison {
    None,
    Checkpoint,
    LogAndStorage,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnstableQueryGuidance {
    pub verify_log_key: &'static str,
    pub storage_wait_key: &'static str,
    pub referenced_lock: ReferencedKeyLockKind,
    pub query_store_waits_only: bool,
    pub can_log_slow_waits: bool,
    pub storage_comparison: StorageWaitComparison,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectionChurnDetail {
    None,
    Static(&'static str),
    PostgresSessionLength,
    MssqlPooledReuse,
    MysqlThreadCacheMisses,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectionChurnFix {
    Static(&'static str),
    MysqlThreadCache,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ConnectionChurnSpec {
    pub min_per_second: f64,
    pub check_long_session_length: bool,
    pub check_high_pooled_reuse: bool,
    pub check_thread_cache: bool,
    pub detail: ConnectionChurnDetail,
    pub fix: ConnectionChurnFix,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplicaLagKind {
    WalSlots,
    BinlogRelay,
    TransactionLogRedo,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StorageFileGrouping {
    MssqlDatabaseFiles,
    PostgresClusterFiles,
    NamedFiles,
}

/// Online/non-blocking index DDL mechanism supported by an engine's SQL grammar.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OnlineIndexDdlKind {
    None,
    PostgresConcurrently,
    MssqlOnlineOn,
    MysqlInplaceLockNone,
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

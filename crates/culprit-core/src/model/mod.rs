use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[cfg(feature = "telemetry")]
use crate::provider::SnapshotOptions;

mod capability;
mod index_state;
mod server;
mod session;
#[cfg(feature = "telemetry")]
mod session_action;
#[cfg(all(test, feature = "telemetry"))]
mod snapshot_admission_tests;
#[cfg(feature = "telemetry")]
mod span;
#[cfg(all(test, feature = "telemetry"))]
mod tests;
#[cfg(feature = "telemetry")]
mod workload;

pub use crate::dialect::grammar::strip_direction;
pub use capability::{Ability, Capability, CapabilityAction, EngineAbilities, MissingCapability};
pub use index_state::IndexState;
pub use server::{ServerInfo, version_at_least};
pub use session::{SessionAction, session_number};

#[cfg(feature = "telemetry")]
pub use session_action::{SessionActionOutcome, SessionActionRequest, SessionActionRoute, SessionActionTarget};

#[cfg(feature = "telemetry")]
pub use span::{
    SpanLength, last_span, last_span_message, log_span, log_span_message, since_reset_span, since_reset_span_message,
    span_length, span_words, span_words_message,
};

#[cfg(feature = "telemetry")]
pub use workload::{
    Cadence, CounterScope, CounterSet, PER_DAY_MIN_HOURS, PlanHistory, PlanHistoryKind, PlanVariant, QueryStat,
    QueryTrend, QueryVariantFamily, RATE_MIN_HOURS, ScanSpan, Spread, StatementActivity, StatementCost, Timeline,
    TimelineSource, Workload,
};

/// The format a snapshot is saved in. One saved in another (by an older Culprit) isn't read: its fields may be missing
/// or mean something else.
#[cfg(feature = "telemetry")]
pub const SNAPSHOT_FORMAT: u32 = 63;

/// [`SNAPSHOT_FORMAT`] as a snapshot writes it, and the refusal of any other as it is read.
#[cfg(feature = "telemetry")]
mod current_format {
    use super::SNAPSHOT_FORMAT;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(format: &u32, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u32(*format)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u32, D::Error> {
        let format = u32::deserialize(deserializer)?;
        if format == SNAPSHOT_FORMAT {
            Ok(format)
        } else {
            Err(serde::de::Error::custom(format!(
                "this snapshot was saved by another version of Culprit (format {format}); this version reads format {SNAPSHOT_FORMAT}"
            )))
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
#[ts(export)]
pub enum Engine {
    Clickhouse,
    Mssql,
    Postgres,
    Yugabyte,
    Mysql,
    /// A SQLite database file: no server, no statement statistics. Culprit reads its schema, settings and plans.
    Sqlite,
}

/// The saved and wire engine identifier. Its closed representation is retained during roster migration.
pub type EngineId = Engine;

impl crate::EngineOwners<EngineId> for Engine {
    fn visit_engine_owners(&self, visitor: &mut crate::OwnerVisitor<'_, EngineId>) -> crate::OwnerWalkResult {
        visitor.claim(self)
    }
}

/// A unit enum's name as it serializes (`query-store`, `engine-built`): serde's own, so a label table can't drift from it.
pub fn wire_name<T: Serialize>(value: &T) -> String {
    serde_json::to_value(value).ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default()
}

impl Engine {
    /// Every engine, for tables kept per engine (see [`Engine::abilities`]).
    pub const ALL: [Engine; 6] =
        [Self::Mssql, Self::Postgres, Self::Yugabyte, Self::Mysql, Self::Sqlite, Self::Clickhouse];

    /// A server Culprit talks to: sessions, waits, deadlocks and server counters exist. A file the application opens
    /// itself (SQLite) has none of these.
    pub fn has_server(self) -> bool {
        self.abilities().sessions
    }
}

impl fmt::Display for Engine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let roster = crate::builtin_roster();
        let owner = roster.require(self).expect("every built-in engine has a display label");
        fmt::Display::fmt(&owner, f)
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub enum Environment {
    Production,
    Staging,
    #[default]
    Development,
    Local,
}

impl Environment {
    pub fn is_production(self) -> bool {
        self == Environment::Production
    }
}

/// What a workload was read from. The rules that depend on it ask this, never the name in `Workload::source`: a slow
/// query log keeps only the runs it logged, performance_schema's histograms count from the server's start, the plan
/// cache forgets what it evicts. A provider sets it; [`Workload::kind`] reads it.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub enum WorkloadKind {
    /// Initial terminal events from the selected node and database in system.query_log.
    ClickHouseQueryLog,
    /// SQL Server's Query Store: runtime statistics by interval, so a scan picks its window.
    QueryStore,
    /// SQL Server's plan cache: totals since each plan was cached.
    PlanCache,
    /// PostgreSQL's pg_stat_statements: totals since its last reset.
    StatementStats,
    /// MySQL and MariaDB's performance_schema statement digests: totals since the server started or they were reset.
    PerformanceSchema,
    /// MySQL and MariaDB's slow query log table: the runs it logged, one by one.
    SlowLog,
    /// An application's own log of its statements (a Rails or Django log), for an engine that keeps none.
    QueryLog,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct StatisticsInfo {
    pub schema: String,
    pub table: String,
    pub name: String,
    pub last_updated: Option<String>,
    pub rows: Option<f64>,
    pub rows_sampled: Option<f64>,
    pub modifications: Option<f64>,
    pub auto_created: bool,
}

#[cfg(feature = "telemetry")]
pub(crate) use culprit_model::format::moments;
pub use culprit_model::format::span_when;

#[cfg(feature = "telemetry")]
mod telemetry_model {
    use super::*;

    #[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, Eq)]
    #[ts(export)]
    #[derive(crate::EngineOwners)]
    #[engine_owners(fixed = crate::engines::admission_ids::MSSQL)]
    pub struct MssqlTableExt {
        /// SQL Server's original table-scoped full-text catalog metadata; unavailable on other providers.
        pub full_text: Option<crate::telemetry::MssqlTableFullText>,
        /// Original SQL Server table configuration; it establishes neither memory pressure nor observed data loss.
        pub storage_configuration: Option<crate::telemetry::MssqlTableStorageConfiguration>,
        /// SQL Server's table enrollment at this catalog observation; NULL remains unknown.
        pub tracked_by_cdc: Option<bool>,
        /// Same-row SQL Server temporal/history configuration, not observed cleanup or history completeness.
        pub temporal_configuration: Option<crate::telemetry::MssqlTableTemporalConfiguration>,
        /// Original heap index-zero partition configuration; no whole-table compression is inferred.
        pub heap_configuration: Option<Box<crate::telemetry::MssqlIndexConfiguration>>,
    }

    impl MssqlTableExt {
        pub fn is_empty(&self) -> bool {
            self.full_text.is_none()
                && self.storage_configuration.is_none()
                && self.tracked_by_cdc.is_none()
                && self.temporal_configuration.is_none()
                && self.heap_configuration.is_none()
        }
    }

    #[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, Eq)]
    #[ts(export)]
    #[derive(crate::EngineOwners)]
    #[engine_owners(fixed = crate::engines::admission_ids::MSSQL)]
    pub struct MssqlIndexExt {
        /// Persisted SQL Server columnstore configuration from the same native index read; not rowgroup health.
        pub columnstore: Option<Box<crate::telemetry::MssqlColumnstoreConfiguration>>,
        /// Persisted native options and a bounded per-partition configuration, never physical state or advice.
        pub configuration: Option<Box<crate::telemetry::MssqlIndexConfiguration>>,
    }

    impl MssqlIndexExt {
        pub fn is_empty(&self) -> bool {
            self.columnstore.is_none() && self.configuration.is_none()
        }
    }

    #[derive(Serialize, Deserialize, TS, Clone, Debug)]
    #[ts(export)]
    #[derive(crate::EngineOwners)]
    pub struct TableStat {
        pub schema: String,
        pub name: String,
        pub rows: Option<f64>,
        pub total_bytes: Option<f64>,
        pub data_bytes: Option<f64>,
        pub index_bytes: Option<f64>,
        pub has_primary_key: bool,
        pub is_heap: Option<bool>,
        pub seq_scans: Option<f64>,
        pub seq_rows_read: Option<f64>,
        pub index_scans: Option<f64>,
        pub inserts: Option<f64>,
        pub updates: Option<f64>,
        pub deletes: Option<f64>,
        pub dead_rows: Option<f64>,
        pub modifications_since_analyze: Option<f64>,
        pub last_vacuum: Option<String>,
        pub last_analyze: Option<String>,
        pub forwarded_records: Option<f64>,
        pub xid_age: Option<f64>,
        /// Reads of a heap that followed a forwarding pointer to the row's new page, since the table's metadata was cached
        /// (SQL Server).
        pub forwarded_fetches: Option<f64>,
        /// How updates land on its pages and how much is empty space (PostgreSQL).
        pub storage: Option<crate::signals::TableStorage>,
        /// SQL Server table-scoped catalog metadata; absent on other engines or when none was collected.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pub mssql: Option<MssqlTableExt>,
        /// Bytes of the table's own rows (its heap or clustered index) kept in the rows' pages. With `lob_bytes` and
        /// `overflow_bytes`, how its data splits between the rows and the large values kept apart from them. `None` where
        /// the engine doesn't say.
        pub in_row_bytes: Option<f64>,
        /// Bytes of large values kept apart from the rows: SQL Server's LOB pages (`nvarchar(max)`, `varbinary(max)`,
        /// `xml`…), PostgreSQL's TOAST table.
        pub lob_bytes: Option<f64>,
        /// Bytes of variable-length values pushed off a row that outgrew its page (SQL Server row-overflow pages).
        pub overflow_bytes: Option<f64>,
        /// The partitioned table this one is a partition of (`schema.table`, PostgreSQL). Its rows, sizes and counters are
        /// the partition's own; judge the table as a whole at the parent. `None` for a table that isn't a partition.
        pub partition_of: Option<String>,
        /// The latest its usage counters (scans, reads, writes) may have started over (UTC), when a scan saw them shrink
        /// since the scan before without the server restarting: a statistics reset for the table, a database taken offline,
        /// restored or failed over. What they count covers the time since then at least. `None`: as old as the server's.
        pub counters_since: Option<String>,
        // The engine's table kind (SQLite: "table" or "virtual"). Absent where not collected.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub kind: Option<String>,
        // The table's original CREATE statement, where collected. Virtual tables must keep their module and options.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub definition: Option<String>,
    }

    impl TableStat {
        pub fn qualified(&self) -> String {
            format!("{}.{}", self.schema, self.name)
        }

        pub fn is_virtual(&self) -> bool {
            self.kind.as_deref().is_some_and(|kind| kind.eq_ignore_ascii_case("virtual"))
        }

        pub fn mssql_mut(&mut self) -> &mut MssqlTableExt {
            self.mssql.get_or_insert_with(MssqlTableExt::default)
        }
    }

    #[derive(Serialize, Deserialize, TS, Clone, Debug)]
    #[ts(export)]
    #[derive(crate::EngineOwners)]
    pub struct IndexStat {
        /// SQL Server index-scoped catalog metadata; absent on other engines or when none was collected.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pub mssql: Option<MssqlIndexExt>,
        pub schema: String,
        pub table: String,
        pub name: String,
        pub kind: String,
        pub columns: Vec<String>,
        pub include: Vec<String>,
        pub filter: Option<String>,
        pub is_unique: bool,
        pub is_primary_key: bool,
        pub is_clustered: bool,
        pub is_disabled: bool,
        /// Engine-specific availability. `is_disabled` remains the compatibility flag for optimizer unavailability.
        pub state: Option<IndexState>,
        /// Whether writes maintain it; unknown for an old invalid PostgreSQL index without indisready evidence.
        pub maintained: Option<bool>,
        /// Whether this index has a sqlite_stat1 entry; unknown on other engines or an unread catalog.
        pub has_statistics: Option<bool>,
        pub size_bytes: Option<f64>,
        pub reads: Option<f64>,
        pub writes: Option<f64>,
        pub seeks: Option<f64>,
        pub scans: Option<f64>,
        pub lookups: Option<f64>,
        pub last_read: Option<String>,
        pub definition: Option<String>,
        /// Lock and latch waits on this index (SQL Server).
        pub contention: Option<crate::signals::IndexContention>,
        /// The latest it may have been created (UTC), set by a scan only when something says it may be new: an earlier
        /// scan saw its table without it, or the database dated a change to its table that no earlier scan was there to
        /// see, or its usage counters started over (`counters_since`). Its usage counters cover the time since at least.
        /// `None`: as old as the counters, as far as anyone knows.
        pub created_at_latest: Option<String>,
        /// The partitioned index this one is a partition of (`schema.index`, PostgreSQL): every partition of a table gets its
        /// own copy of the parent's index. Judge it (unused, duplicate) at the parent. `None` for an index of its own.
        pub partition_of: Option<String>,
        /// Per key column, what the index compares it by when that isn't the column type's default: an operator class
        /// (`text_pattern_ops`, `jsonb_path_ops`) and/or a collation (`COLLATE "C"`), empty for a key that uses the
        /// defaults. Two indexes on the same columns with different ones serve different queries, so neither duplicates
        /// the other. `None` when every key uses the defaults, or the engine has no such thing.
        pub opclasses: Option<Vec<String>>,
        /// The latest its usage counters may have started over (UTC), when a scan saw them shrink or vanish since the scan
        /// before without the server restarting: a database taken offline, restored or failed over (SQL Server keeps index
        /// usage per database), an ALTER or OPTIMIZE of its table (MySQL), a statistics reset. No reads says nothing about
        /// the time before it; `created_at_latest` moves to it too, so a check that waits for a young index waits for these
        /// counters as well. `None`: as old as the server's counters, as far as anyone knows.
        pub counters_since: Option<String>,
        // Predicate relationships retained before shared-copy literal redaction; absent on ordinary collected indexes.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pub filter_facts: Option<IndexFilterFacts>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pub docdb: Option<crate::signals::DocdbIndex>,
    }

    impl IndexStat {
        pub fn mssql_mut(&mut self) -> &mut MssqlIndexExt {
            self.mssql.get_or_insert_with(MssqlIndexExt::default)
        }

        pub fn same_filter(&self, other: &Self) -> bool {
            match (&self.filter_facts, &other.filter_facts) {
                (Some(a), Some(b)) => a.fingerprint == b.fingerprint,
                (None, None) => self.filter == other.filter,
                _ => false,
            }
        }
        pub fn qualified_table(&self) -> String {
            format!("{}.{}", self.schema, self.table)
        }

        pub fn key_names(&self) -> Vec<&str> {
            self.columns.iter().map(|c| strip_direction(c)).collect()
        }

        /// Requested columns absent from both the key and included columns, in request order.
        pub fn missing_includes(&self, requested: &[String]) -> Vec<String> {
            let keys = self.key_names();
            let mut missing: Vec<String> = Vec::new();
            for column in requested {
                if !keys.iter().any(|key| key.eq_ignore_ascii_case(column))
                    && !self.include.iter().chain(&missing).any(|known| known.eq_ignore_ascii_case(column))
                {
                    missing.push(column.clone());
                }
            }
            missing
        }

        /// A DocDB lookup needs equality on every hash key before ordered keys can narrow a range. Missing native
        /// metadata cannot establish that an LSM index serves a lookup; PostgreSQL's B-tree prefix rule is insufficient.
        pub fn can_seek(&self, equality: &[String]) -> bool {
            match &self.docdb {
                Some(native) => {
                    native.hash_columns.iter().all(|hash| equality.iter().any(|c| c.eq_ignore_ascii_case(hash)))
                }
                None => !self.kind.eq_ignore_ascii_case("lsm"),
            }
        }

        /// Hash groups must agree in full, including when comparing only an ordered prefix. A longer composite hash
        /// cannot serve a shorter hash key's lookups. Unknown LSM metadata never proves redundancy.
        pub fn same_sharding(&self, other: &Self) -> bool {
            match (&self.docdb, &other.docdb) {
                (Some(a), Some(b)) => {
                    a.hash_columns.len() == b.hash_columns.len()
                        && a.hash_columns.iter().zip(&b.hash_columns).all(|(a, b)| a.eq_ignore_ascii_case(b))
                }
                (None, None) => !self.kind.eq_ignore_ascii_case("lsm") && !other.kind.eq_ignore_ascii_case("lsm"),
                _ => false,
            }
        }
    }

    #[derive(Serialize, Deserialize, TS, Clone, Debug)]
    #[ts(export)]
    #[derive(crate::EngineOwners)]
    pub struct IndexFilterFacts {
        pub fingerprint: String,
        pub matching_queries: Vec<String>,
        // Only column names and redacted values; positive coverage is retained separately by statement identity.
        pub equalities: Option<Vec<(String, String)>>,
    }

    #[derive(Serialize, Deserialize, TS, Clone, Debug)]
    #[ts(export)]
    #[derive(crate::EngineOwners)]
    pub struct ColumnInfo {
        pub schema: String,
        pub table: String,
        pub name: String,
        /// Engine type as the database spells it, with length/precision: `varchar(20)`, `numeric(12,2)`, `timestamptz`.
        pub data_type: String,
        pub nullable: bool,
        pub default: Option<String>,
        /// Identity / auto-increment / serial-backed column.
        pub generated: bool,
        pub ordinal: u32,
    }

    #[derive(Serialize, Deserialize, TS, Clone, Debug)]
    #[ts(export)]
    #[derive(crate::EngineOwners)]
    pub struct ForeignKey {
        pub name: String,
        pub schema: String,
        pub table: String,
        pub columns: Vec<String>,
        pub ref_schema: String,
        pub ref_table: String,
        pub ref_columns: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pub delete_rule: Option<String>,
    }

    #[derive(Serialize, Deserialize, TS, Clone, Debug)]
    #[ts(export)]
    #[derive(crate::EngineOwners)]
    pub struct MissingIndex {
        pub schema: String,
        pub table: String,
        pub equality: Vec<String>,
        pub inequality: Vec<String>,
        pub include: Vec<String>,
        pub seeks: f64,
        pub scans: f64,
        pub avg_query_cost: f64,
        pub avg_impact_pct: f64,
        pub last_used: Option<String>,
        pub query_hashes: Vec<String>,
    }

    #[derive(Serialize, Deserialize, TS, Clone, Debug)]
    #[ts(export)]
    #[derive(crate::EngineOwners)]
    pub struct WaitStat {
        pub mechanism: Option<crate::telemetry::WaitMechanism>,
        pub category: String,
        pub wait_type: Option<String>,
        pub wait_ms: f64,
        pub tasks: Option<f64>,
    }

    /// The setting a provider adds when the connection reached a replica (a readable secondary, a standby, a replicating
    /// MySQL): its value says which kind. A replica's usage counters count only the reads run on it, so they say nothing
    /// about what the primary's workload uses.
    pub const REPLICA_SETTING: &str = "replica";

    #[derive(Serialize, Deserialize, TS, Clone, Debug)]
    #[ts(export)]
    #[derive(crate::EngineOwners)]
    pub struct Setting {
        pub name: String,
        pub value: String,
        pub default_value: Option<String>,
        pub scope: String,
    }

    #[derive(Serialize, Deserialize, TS, Clone, Debug)]
    #[ts(export)]
    #[derive(crate::EngineOwners)]
    pub struct ResourceSample {
        /// Complete source-declared measurement from the same native row, including independently scoped metrics.
        /// None means this producer did not retain native detail; chart projections cannot reconstruct it.
        pub measurement: Option<Box<crate::telemetry::ResourceMeasurement>>,
        pub data_io_accounting: crate::telemetry::DataIoAccounting,
        pub at: String,
        pub cpu_pct: Option<f64>,
        pub data_io_pct: Option<f64>,
        pub log_write_pct: Option<f64>,
        pub memory_pct: Option<f64>,
        pub workers_pct: Option<f64>,
    }
    impl ResourceSample {
        /// Chart dimensions use the canonical metric contract, not native names or a provider identity. Other native
        /// scopes and dimensions remain in the original measurement and cannot replace database utilization.
        pub fn from_measurement(measurement: crate::telemetry::ResourceMeasurement) -> Self {
            let [cpu_pct, data_io_pct, log_write_pct, memory_pct, workers_pct] = Self::chart_values(&measurement);
            Self {
                at: measurement.at.clone(),
                data_io_accounting: measurement.data_io_accounting,
                measurement: Some(Box::new(measurement)),
                cpu_pct,
                data_io_pct,
                log_write_pct,
                memory_pct,
                workers_pct,
            }
        }

        /// A retained native detail must be valid and describe the same original chart point. A producer that did not
        /// retain detail remains explicit; this predicate never reconstructs missing native evidence from the chart.
        pub fn has_consistent_measurement(&self) -> bool {
            self.measurement.as_ref().is_none_or(|measurement| {
                measurement.is_valid()
                    && self.at == measurement.at
                    && self.data_io_accounting == measurement.data_io_accounting
                    && [self.cpu_pct, self.data_io_pct, self.log_write_pct, self.memory_pct, self.workers_pct]
                        == Self::chart_values(measurement)
            })
        }

        fn chart_values(measurement: &crate::telemetry::ResourceMeasurement) -> [Option<f64>; 5] {
            use crate::telemetry::{ResourceLimitBasis, ResourceStatistic, ResourceUnit};
            [
                ("cpu", ResourceStatistic::Mean),
                ("data-io", ResourceStatistic::Mean),
                ("log-write", ResourceStatistic::Mean),
                ("memory", ResourceStatistic::Mean),
                ("workers", ResourceStatistic::Maximum),
            ]
            .map(|(key, statistic)| {
                measurement
                    .metrics
                    .iter()
                    .find(|metric| {
                        metric.key == key
                            && metric.scope == crate::MeasurementScope::Database
                            && metric.unit == ResourceUnit::Percent
                            && metric.statistic == statistic
                            && metric.limit_basis == ResourceLimitBasis::DatabaseLimit
                    })
                    .and_then(|metric| metric.value)
            })
        }

        /// Only measured data-I/O values participate in the accounting population. Unknown is explicit; different
        /// known bases cannot be pooled into one utilization verdict.
        pub fn common_data_io_accounting(samples: &[Self]) -> Option<crate::telemetry::DataIoAccounting> {
            crate::telemetry::DataIoAccounting::common(
                samples
                    .iter()
                    .filter(|sample| {
                        sample.data_io_pct.is_some_and(|value| value.is_finite() && (0.0..=100.0).contains(&value))
                    })
                    .map(|sample| sample.data_io_accounting),
            )
        }
    }

    #[derive(Serialize, Deserialize, TS, Clone, Debug)]
    #[ts(export)]
    #[serde(deny_unknown_fields)]
    #[derive(crate::EngineOwners)]
    pub struct CollectorNote {
        pub collector: String,
        pub message: crate::LocalizedText,
        /// The table it is about (`schema.table`), where it is about one: what its view shows it under.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pub table: Option<String>,
    }

    impl CollectorNote {
        pub fn recorded(collector: &str, message: crate::i18n::Message) -> Self {
            Self { collector: collector.into(), message: message.into(), table: None }
        }

        pub fn refresh_language(&mut self) {
            self.message.render();
        }
    }

    #[derive(Serialize, Deserialize, TS, Clone, Debug)]
    #[ts(export)]
    #[derive(crate::EngineOwners)]
    #[engine_owners(owner = Self::admission_owner, validate = Self::validate_admission_identity)]
    pub struct Snapshot {
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        pub observations: Vec<crate::Observation>,
        #[serde(with = "current_format")]
        #[ts(as = "u32")]
        pub format: u32,
        pub id: String,
        pub connection: String,
        pub environment: Environment,
        pub taken_at: String,
        pub duration_ms: f64,
        pub server: ServerInfo,
        /// Alternatives discovered by the native workload source, even when no workload could be read.
        /// A catalog is neither a selected population nor proof of current physical-replica ownership.
        #[serde(skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pub runtime_populations: Option<crate::RuntimePopulationCatalog>,
        pub workload: Option<Workload>,
        pub tables: Vec<TableStat>,
        pub indexes: Vec<IndexStat>,
        pub columns: Vec<ColumnInfo>,
        pub foreign_keys: Vec<ForeignKey>,
        pub missing_indexes: Vec<MissingIndex>,
        pub statistics: Vec<StatisticsInfo>,
        pub waits: Vec<WaitStat>,
        pub resources: Vec<ResourceSample>,
        pub settings: Vec<Setting>,
        pub notes: Vec<CollectorNote>,
        /// Pressure signals from cheap counters (compiles, memory grants, cache hits, open transactions).
        pub pressure: Option<crate::waits::Pressure>,
        /// What the scan asked for; the workload's own window says what the source could actually cover.
        pub options: Option<SnapshotOptions>,
        /// Statements that differ only in literal values (Query Store query_hash, pg_stat_statements entries).
        pub query_families: Vec<crate::advice::QueryFamily>,
        /// Single-use plans in the plan cache (SQL Server).
        pub plan_cache: Option<crate::advice::PlanCacheUse>,
        /// Query Store's tuning recommendations, forced plans and hints (SQL Server).
        pub tuning: Option<crate::advice::TuningAdvice>,
        /// Deadlocks the engine recorded in the last day (graphs on SQL Server and MySQL, a counter on Postgres).
        pub deadlocks: Option<crate::deadlock::DeadlockReport>,
        /// Constraints the optimizer can't rely on: unchecked against existing rows or switched off.
        pub constraints: Vec<crate::signals::ConstraintIssue>,
        /// Column histograms (MySQL 8, MariaDB); `None` when the engine has none or they couldn't be read.
        pub histograms: Option<Vec<crate::signals::ColumnHistogram>>,
        /// The lock escalations an earlier scan counted (SQL Server), set from the scans Culprit keeps or a previous
        /// digest: what tells escalations since then from old ones. `None` without an earlier scan to compare with.
        pub escalations_before: Option<crate::signals::EscalationBaseline>,
        /// Exact compiler counters from one earlier native read, independent of selected runtime populations.
        #[serde(skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pub compilations_before: Option<crate::telemetry::CompilationBaseline>,
        /// Per-index lock counters read by an earlier scan of this database; absent without comparable history.
        pub contention_before: Option<crate::signals::ContentionBaseline>,
        /// pg_stat_statements' eviction rounds an earlier scan counted, set from the scans Culprit keeps: what tells rounds
        /// since then from old ones, since the count outlives restarts and a higher limit. `None` without an earlier scan
        /// that read them.
        pub evictions_before: Option<crate::signals::CountBaseline>,
        /// How big each table's data was at an earlier scan of the same database, set from the scans Culprit keeps: what
        /// tells how fast a table grows. `None` without an earlier scan.
        pub sizes_before: Option<crate::signals::SizeBaseline>,
        // What became of each source the scan read, separate from informational notes. A source not listed wasn't
        // recorded: nothing is concluded from it, neither a problem nor a clean result.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        pub sources: Vec<crate::coverage::SourceOutcome>,
        // Endpoint identity captured with the scan, never borrowed from today's connection.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub identity: Option<crate::measurement::DatabaseIdentity>,
    }

    impl Snapshot {
        fn admission_owner(&self) -> Option<crate::EngineId> {
            Some(self.server.engine)
        }

        fn validate_admission_identity(
            &self,
            visitor: &mut crate::OwnerVisitor<'_, crate::EngineId>,
        ) -> crate::OwnerWalkResult {
            visitor.check_integrity(self.identity_names_this_database())
        }

        pub fn render_recorded_messages(&mut self) {
            self.render_observation_messages();
            if let Some(workload) = &mut self.workload {
                workload.refresh_language();
                for query in &mut workload.queries {
                    if let Some(plan) = &mut query.plan {
                        plan.render_recorded_messages();
                    }
                    if let Some(history) = &mut query.plan_history {
                        history.source.render();
                        history.note.render();
                        if let Some(plan) = &mut history.captured_plan {
                            plan.render_recorded_messages();
                        }
                    }
                }
            }
            for missing in &mut self.server.missing {
                missing.render_messages();
            }
            for note in &mut self.notes {
                note.refresh_language();
            }
            for source in &mut self.sources {
                source.refresh_language();
            }
        }

        pub fn missing_workload(&self) -> Option<&MissingCapability> {
            if self.workload.is_some() {
                return None;
            }
            self.server.missing.iter().find(|m| m.capability.is_workload_source())
        }

        /// Why this scan has no query statistics ("Query Store is OFF on this database."), or `None` when it has them.
        pub fn no_workload_reason(&self) -> Option<String> {
            self.no_workload_message().map(|message| message.render())
        }

        pub fn no_workload_message(&self) -> Option<crate::i18n::Message> {
            if self.workload.is_some() {
                return None;
            }
            Some(
                self.missing_workload()
                    .map(|missing| missing.reason.message())
                    .unwrap_or_else(|| crate::message!("model.no_query_history")),
            )
        }

        pub fn table(&self, schema: &str, name: &str) -> Option<&TableStat> {
            self.tables.iter().find(|t| t.schema.eq_ignore_ascii_case(schema) && t.name.eq_ignore_ascii_case(name))
        }

        pub fn indexes_on<'a>(&'a self, schema: &'a str, table: &'a str) -> impl Iterator<Item = &'a IndexStat> + 'a {
            self.indexes
                .iter()
                .filter(move |i| i.schema.eq_ignore_ascii_case(schema) && i.table.eq_ignore_ascii_case(table))
        }

        pub fn setting(&self, name: &str) -> Option<&Setting> {
            self.settings.iter().find(|s| s.name.eq_ignore_ascii_case(name))
        }

        pub fn queries(&self) -> &[QueryStat] {
            self.workload.as_ref().map(|w| w.queries.as_slice()).unwrap_or_default()
        }
    }

    /// Measurements for this active request, as observed at the instant of the poll.
    #[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
    #[ts(export)]
    #[derive(crate::EngineOwners)]
    pub struct SessionResourceUsage {
        pub memory_bytes: u64,
        pub read_bytes: u64,
        pub written_bytes: u64,
    }

    #[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
    #[ts(export)]
    #[derive(crate::EngineOwners)]
    pub struct Session {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pub resource_usage: Option<SessionResourceUsage>,
        /// Presentation eligibility derived from this response's exact Activity row. None means that metadata was
        /// not acquired. This neither authorizes native work nor binds a later progress point to this session.
        #[serde(skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pub progress_eligible: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pub sql_context: Option<SessionStatementContext>,
        /// Exact native request/session generations, when the provider retained canonical Activity facts.
        #[serde(skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pub activity_key: Option<crate::telemetry::ActivityKey>,
        pub id: String,
        /// A source-issued observation for administrative signalling; a displayed ID alone grants no action.
        #[serde(skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pub action_target: Option<SessionActionTarget>,
        pub user: Option<String>,
        pub application: Option<String>,
        pub host: Option<String>,
        pub database: Option<String>,
        pub state: String,
        pub command: Option<String>,
        pub wait: Option<String>,
        pub wait_ms: Option<f64>,
        /// Native targets observed with this wait; absence does not establish a contention-free request.
        #[serde(skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pub wait_resources: Option<Vec<crate::ObservedWaitResource>>,
        pub blocked_by: Option<String>,
        pub elapsed_ms: Option<f64>,
        pub transaction_ms: Option<f64>,
        pub cpu_ms: Option<f64>,
        pub reads: Option<f64>,
        pub sql: Option<String>,
        // Established from the engine's native wait category, independently of the displayed wait description.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pub waiting_on_lock: Option<bool>,
    }

    #[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
    #[serde(rename_all = "kebab-case")]
    #[ts(export)]
    #[derive(crate::EngineOwners)]
    pub enum SessionStatementContext {
        CurrentRequest,
        PriorSessionBatch,
    }

    #[derive(Serialize, Deserialize, TS, Clone, Debug)]
    #[ts(export)]
    #[derive(crate::EngineOwners)]
    pub struct LiveState {
        #[serde(skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pub activity_census: Option<Box<crate::telemetry::ActivityCensusRead>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pub session_census: Option<Box<crate::SessionCensusReport>>,
        pub notes: Vec<String>,
        pub taken_at: String,
        pub sessions: Vec<Session>,
        pub waits: Vec<WaitStat>,
        /// What Live may do to other sessions on this connection; empty on production connections.
        pub session_actions: Vec<SessionAction>,
        /// Why `session_actions` is empty, in plain language.
        pub session_actions_note: Option<String>,
        /// The exact saved route that produced action candidates. Only the workspace can bind this route.
        #[serde(skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pub session_action_route: Option<SessionActionRoute>,
        /// Who blocks whom, as chains under each head blocker, when anyone waits on a lock.
        pub blocking: Option<crate::blocking::Blocking>,
    }

    impl LiveState {
        pub fn blocking_incomplete(&self) -> bool {
            !self.notes.is_empty()
                || self.sessions.iter().any(|s| s.blocked_by.is_none() && s.waiting_on_lock == Some(true))
        }
    }
}

#[cfg(feature = "telemetry")]
pub use telemetry_model::*;

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct ResultSet {
    pub columns: Vec<String>,
    #[engine_owners(ignore = "opaque query result cells supply no engine authority")]
    pub rows: Vec<Vec<serde_json::Value>>,
    pub truncated: bool,
    pub elapsed_ms: f64,
    pub messages: Vec<String>,
}

pub type Properties = BTreeMap<String, String>;

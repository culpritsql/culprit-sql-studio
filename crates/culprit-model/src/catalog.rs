//! Normalized catalog values and comparisons shared by snapshot readers.
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[cfg(test)]
mod evidence_tests;
mod native;
pub use native::{CatalogEvidence, NativeCatalogCounters, NativeCatalogDefinition};
pub mod options;
pub use options::{StorageParameter, TableOptions};
mod expression;
pub use expression::{CatalogExpression, MAX_CATALOG_EXPRESSION_BYTES};

use crate::{IndexState, UnfinishedIndexOperation, dialect::grammar::strip_direction, i18n::Message};
#[cfg(not(culprit_browser_catalog))]
use crate::{i18n::MessageValue, message};

#[derive(Serialize, Deserialize, TS, Clone, Debug, crate::EngineOwners)]
#[engine_owners(api = crate)]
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
    pub storage: Option<TableStorage>,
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
    /// The earliest that its usage counters can have started, as the server proves it. They may be younger, so a daily
    /// number over this time is never too high. `None`: nobody knows since when.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub counted_from: Option<crate::CountedFrom>,
    // The engine's table kind (SQLite: "table" or "virtual"). Absent where not collected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    // The table's original CREATE statement, where collected. Virtual tables must keep their module and options.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub definition: Option<String>,
    /// `None`: there is none, or the engine doesn't list them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub unfinished_index_operation: Option<UnfinishedIndexOperation>,
}

/// Ambiguity proves presence, but cannot select one row or authorize a specific action.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TableMatch {
    Unique(usize),
    Ambiguous,
}

impl TableMatch {
    /// Resolve separate catalog components without parsing their display name.
    /// Case-insensitive lookups must not select the first of several matches.
    pub fn find<'a>(
        names: impl Iterator<Item = (&'a str, &'a str)>,
        schema: Option<&str>,
        table: &str,
    ) -> Option<Self> {
        let mut matches = names.enumerate().filter(|(_, (owner, name))| {
            name.eq_ignore_ascii_case(table) && schema.is_none_or(|schema| owner.eq_ignore_ascii_case(schema))
        });
        let (position, _) = matches.next()?;
        Some(if matches.next().is_none() { Self::Unique(position) } else { Self::Ambiguous })
    }

    pub fn position(self) -> Option<usize> {
        match self {
            Self::Unique(position) => Some(position),
            Self::Ambiguous => None,
        }
    }
}

/// Resolve a user-supplied table selector against `tables`: exact display-name match (`schema.name` or `name`)
/// first, then grammar-aware SQL identifier parts.
#[cfg(not(culprit_browser_catalog))]
pub fn select_tables_by<'a, T>(
    tables: &'a [T],
    wanted: &str,
    grammar: &crate::GrammarProfile,
    identity: impl Fn(&T) -> (&str, &str),
) -> Vec<&'a T> {
    use crate::events::qualified_subject;
    let exact: Vec<_> = tables
        .iter()
        .filter(|table| {
            let (schema, name) = identity(table);
            qualified_subject(schema, name) == wanted || qualified_subject("", name) == wanted
        })
        .collect();
    if !exact.is_empty() {
        return exact;
    }
    let Some(parts) = crate::dialect::catalog_identifier_parts_for_grammar(grammar, wanted) else {
        return Vec::new();
    };
    tables
        .iter()
        .filter(|table| {
            let (schema, name) = identity(table);
            match parts.as_slice() {
                [only] => only.could_name(name),
                [wanted_schema, wanted_name] => wanted_schema.could_name(schema) && wanted_name.could_name(name),
                _ => false,
            }
        })
        .collect()
}

/// Resolve a user-supplied table selector against [`TableStat`] measurements.
#[cfg(not(culprit_browser_catalog))]
pub fn selected_tables<'a>(
    tables: &'a [TableStat],
    wanted: &str,
    grammar: &crate::GrammarProfile,
) -> Vec<&'a TableStat> {
    select_tables_by(tables, wanted, grammar, |table| (&table.schema, &table.name))
}

impl TableStat {
    pub fn qualified(&self) -> String {
        format!("{}.{}", self.schema, self.name)
    }

    pub fn is_virtual(&self) -> bool {
        self.kind.as_deref().is_some_and(|kind| kind.eq_ignore_ascii_case("virtual"))
    }

    /// Bytes of this table's rows, including large values kept apart when the source reports that split.
    pub fn rows_bytes(&self) -> Option<f64> {
        table_row_bytes(self.data_bytes, self.in_row_bytes, self.lob_bytes, self.overflow_bytes)
    }
}

/// Growth compares the whole row footprint. Use split measurements only when
/// both inline and large values were measured, so a change of source cannot
/// turn a table's existing large values into apparent growth.
pub fn table_row_bytes(
    data_bytes: Option<f64>,
    in_row_bytes: Option<f64>,
    lob_bytes: Option<f64>,
    overflow_bytes: Option<f64>,
) -> Option<f64> {
    match (in_row_bytes, lob_bytes) {
        (Some(in_row), Some(lob)) => Some(in_row + lob + overflow_bytes.unwrap_or(0.0)),
        _ => data_bytes,
    }
}

/// Native index-usage population, independent of the connected member's current role or uptime.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum IndexUsageScope {
    /// Every member serving reads throughout the recorded counter period contributed qualified usage counters.
    AllReadMembers,
    /// Qualified counters from the members in the current native inventory. Historical membership is unknown.
    ObservedMembers,
    /// Usage is local to the connected native member. Other readers remain unobserved.
    ConnectedMember,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct IndexStat {
    pub schema: String,
    pub table: String,
    pub name: String,
    pub kind: String,
    pub columns: Vec<String>,
    pub include: Vec<String>,
    pub filter: Option<String>,
    pub is_unique: bool,
    pub is_primary_key: bool,
    /// Whether it enforces an exclusion constraint (PostgreSQL), which needs it whether or not anything reads it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    #[ts(as = "Option<bool>", optional)]
    pub is_exclusion: bool,
    pub is_clustered: bool,
    /// The provider observed that the optimizer cannot use this index.
    pub is_disabled: bool,
    /// Preparation interprets the observation using the database engine and server version.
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
    /// The latest it may have been created (UTC), set by a scan only when something says it may be new: an earlier
    /// scan saw its table without it, or the database dated a change to its table that no earlier scan was there to
    /// see, or its usage counters started since (`counters_since`), or the scans since then couldn't list the indexes.
    /// Its usage counters cover the time since at least.
    /// `None`: as old as the counters, as far as anyone knows.
    pub created_at_latest: Option<String>,
    /// For how many days its reads were counted and there were none, added up over the restarts of the counters by
    /// somebody who saw them again and again. The time that nobody counted isn't in it. `None` for a scan, whose counters
    /// answer alone, and for an index that is read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub unread_days: Option<f64>,
    /// The partitioned index this one is a partition of (`schema.index`, PostgreSQL): every partition of a table gets its
    /// own copy of the parent's index. Judge it (unused, duplicate) at the parent. `None` for an index of its own.
    pub partition_of: Option<String>,
    /// Which partitions have no part of it yet (PostgreSQL). `None` for a finished index and for one of a plain table.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub missing_parts: Option<crate::MissingIndexParts>,
    /// Per key column, what the index compares and orders it by when that isn't the default: an operator class
    /// (`text_pattern_ops`, `jsonb_path_ops`), a collation (`COLLATE "C"`) and the place of NULLs (`NULLS LAST`), empty
    /// for a key that uses the defaults. Two indexes on the same columns with different ones serve different queries,
    /// so neither duplicates the other. `None` when every key uses the defaults, or the engine has no such thing.
    pub opclasses: Option<Vec<String>>,
    /// The latest its usage counters may have started (UTC): what the read of the counters proves (PostgreSQL, SQL
    /// Server), or when a scan saw them shrink or vanish since the scan before without the server restarting: a
    /// database taken offline, restored or failed over (SQL Server keeps index usage per database), an ALTER or
    /// OPTIMIZE of its table (MySQL), a statistics reset. No reads says nothing about the time before it;
    /// `created_at_latest` moves to it too, so a check that waits for a young index waits for these counters as well.
    /// `None`: as old as the server's counters, as far as anyone knows.
    pub counters_since: Option<String>,
    // Predicate relationships retained before shared-copy literal redaction; absent on ordinary collected indexes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub filter_facts: Option<IndexFilterFacts>,
}

impl IndexStat {
    /// See [`IndexState::is_unfinished`].
    pub fn is_unfinished(&self) -> bool {
        self.state.is_some_and(IndexState::is_unfinished)
    }

    pub fn same_filter(&self, other: &Self) -> bool {
        match (&self.filter_facts, &other.filter_facts) {
            (Some(a), Some(b)) => {
                !a.fingerprint.trim().is_empty()
                    && a.fingerprint != crate::REDACTED_PLACEHOLDER
                    && !a.fingerprint.is_withheld()
                    && a.fingerprint == b.fingerprint
            }
            (None, None) => {
                self.filter == other.filter
                    && self
                        .filter
                        .as_deref()
                        .is_none_or(|value| !value.trim().is_empty() && value != crate::REDACTED_PLACEHOLDER)
            }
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
        missing_index_includes(&self.key_names(), &self.include, requested)
    }
}

/// Requested index columns absent from the respective key and INCLUDE lists, in request order.
pub fn missing_index_includes(keys: &[&str], existing: &[String], requested: &[String]) -> Vec<String> {
    let mut missing: Vec<String> = Vec::new();
    for column in requested {
        if !keys.iter().any(|key| key.eq_ignore_ascii_case(column))
            && !existing.iter().chain(&missing).any(|known| known.eq_ignore_ascii_case(column))
        {
            missing.push(column.clone());
        }
    }
    missing
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct IndexFilterFacts {
    pub fingerprint: crate::OriginalDigest,
    pub matching_queries: Vec<String>,
    // Only column names and redacted values; positive coverage is retained separately by statement identity.
    pub equalities: Option<Vec<(String, String)>>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, crate::EngineOwners)]
#[engine_owners(api = crate)]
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

#[derive(Serialize, Deserialize, TS, Clone, Debug, crate::EngineOwners)]
#[engine_owners(api = crate)]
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

#[derive(Serialize, Deserialize, TS, Clone, Debug, crate::EngineOwners)]
#[engine_owners(api = crate)]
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

/// Maximum retained size of a source-native setting value or its provenance field.
pub const MAX_NATIVE_SETTING_VALUE_BYTES: usize = 16 * 1024;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct Setting {
    pub name: String,
    pub value: String,
    pub default_value: Option<String>,
    pub scope: String,
}

impl Setting {
    /// An explicit disabled value. A missing or unfamiliar value is inconclusive.
    pub fn is_off(&self) -> bool {
        matches!(self.value.trim().to_ascii_lowercase().as_str(), "off" | "0" | "false" | "no")
    }

    /// A server-wide measurement requires one unambiguous server setting.
    pub fn unique_server<'a>(settings: &'a [Self], name: &str) -> Option<&'a Self> {
        let mut candidates = settings.iter().filter(|s| s.name.eq_ignore_ascii_case(name));
        let setting = candidates.next()?;
        (candidates.next().is_none() && setting.scope.eq_ignore_ascii_case("server")).then_some(setting)
    }

    /// Find a recorded setting by its case-insensitive name.
    pub fn named<'a>(settings: &'a [Self], name: &str) -> Option<&'a Self> {
        settings.iter().find(|setting| setting.name.eq_ignore_ascii_case(name))
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, crate::EngineOwners)]
#[engine_owners(api = crate)]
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

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum ConstraintKind {
    ForeignKey,
    Check,
}

/// A constraint the engine doesn't rely on: never checked against existing rows (SQL Server WITH NOCHECK, PostgreSQL
/// NOT VALID) or switched off.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct ConstraintIssue {
    pub schema: String,
    pub table: String,
    pub name: String,
    pub kind: ConstraintKind,
    /// Switched off entirely (SQL Server NOCHECK CONSTRAINT): new rows aren't checked either.
    pub disabled: bool,
    /// The table inherits from another (PostgreSQL legacy inheritance, not a declarative partition): the planner reads
    /// CHECK constraints there to skip it (constraint exclusion), and only validated ones.
    pub inheritance_child: bool,
}

/// A column histogram the optimizer can use (MySQL 8 COLUMN_STATISTICS, MariaDB mysql.column_stats).
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct ColumnHistogram {
    pub schema: String,
    pub table: String,
    pub column: String,
    /// singleton, equi-height, JSON_HB, DOUBLE_PREC_HB…
    pub kind: Option<String>,
    pub buckets: Option<f64>,
}

/// Pre-computed expiring partition-range facts retained before shared-copy literal redaction.
/// Absent on ordinary collected tables and whenever no range partition expires within the check window.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct PartitionExpiryFacts {
    pub parent: String,
    pub parts: u32,
    pub last_part: String,
    /// Validated ISO-8601 date (`YYYY-MM-DD`) parsed from the expiring upper range bound before redaction.
    pub ends_on: String,
    pub days_remaining: f64,
}

const MAX_PARTITION_EXPIRY_NAME_BYTES: usize = 256;
const MAX_PARTITION_EXPIRY_PARTS: u32 = 100_000;

impl PartitionExpiryFacts {
    pub fn is_valid(&self) -> bool {
        !self.parent.is_empty()
            && self.parent.len() <= MAX_PARTITION_EXPIRY_NAME_BYTES
            && !self.parent.chars().any(char::is_control)
            && (1..=MAX_PARTITION_EXPIRY_PARTS).contains(&self.parts)
            && !self.last_part.is_empty()
            && self.last_part.len() <= MAX_PARTITION_EXPIRY_NAME_BYTES
            && !self.last_part.chars().any(char::is_control)
            && is_iso_date(&self.ends_on)
            && self.days_remaining.is_finite()
            && (-7.0..=7.0).contains(&self.days_remaining)
    }
}

fn is_iso_date(value: &str) -> bool {
    let b = value.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return false;
    }
    if !b[0..4].iter().chain(&b[5..7]).chain(&b[8..10]).all(u8::is_ascii_digit) {
        return false;
    }
    chrono::NaiveDate::parse_from_str(value, "%Y-%m-%d").is_ok()
}

/// Normalized table storage and update statistics.
#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct TableStorage {
    /// Updates that stayed on the same page and wrote no index entries (n_tup_hot_upd).
    pub hot_updates: Option<f64>,
    /// Updates whose new row version had to move to another page (n_tup_newpage_upd, PostgreSQL 16+).
    pub new_page_updates: Option<f64>,
    /// Percent of each page filled by inserts; 100 unless set.
    pub fillfactor: Option<f64>,
    /// Bytes beyond what the live rows need, estimated from column statistics (no pgstattuple needed).
    pub bloat_bytes: Option<f64>,
    /// The planner's row count (pg_class.reltuples), which a statistics reset, crash or failover doesn't zero the way
    /// it does the live-row counter.
    pub planner_rows: Option<f64>,
    /// The table's own storage parameters as set (`autovacuum_vacuum_scale_factor=0.01`, `fillfactor=70`): what
    /// overrides the server's autovacuum settings for it. Empty when it has none, or the scan predates them.
    pub options: Vec<String>,
    /// Pre-computed expiring partition-range facts retained before shared-copy literal redaction.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub partition_expiry: Option<PartitionExpiryFacts>,
}

impl TableStorage {
    pub fn parsed_options(&self) -> TableOptions<'_> {
        TableOptions::new(&self.options)
    }
}

/// The setting a source records when the connection reached a replica. Its counters describe that replica only.
pub const REPLICA_SETTING: &str = "replica";

/// The setting a source records when the database itself is set to read-only, or is a snapshot of another one.
pub const READ_ONLY_SETTING: &str = "database read-only";

/// Native key order is authoritative when a plain column list would change the distribution.
#[cfg(not(culprit_browser_catalog))]
pub enum PrimaryKeyDdl {
    Columns,
    Native(crate::AdviceSql),
    Unavailable(Message),
}

/// The engine supplies measured catalog decisions. The shared renderer owns syntax and statement order.
#[cfg(not(culprit_browser_catalog))]
pub struct CatalogDdl {
    pub missing_generated: crate::TextSpec,
    pub primary_key: PrimaryKeyDdl,
    pub suffix: Option<crate::AdviceSql>,
    pub leading_note: Option<Message>,
    pub captured_indexes_only: bool,
}

/// The selected engine determines which definition the table catalog can support.
#[cfg(not(culprit_browser_catalog))]
pub enum TableDdlSource {
    /// Prefer the original and allow reconstruction from the captured schema.
    Catalog(CatalogDdl),
    /// Use the original alone, or explain why no definition is available.
    CapturedOnly(Message),
    /// The catalog entry cannot describe the complete table, even with its native text.
    Unavailable(Message),
}

#[cfg(not(culprit_browser_catalog))]
impl TableDdlSource {
    pub const fn catalog() -> Self {
        Self::Catalog(CatalogDdl::standard())
    }
}

#[cfg(not(culprit_browser_catalog))]
impl CatalogDdl {
    pub const fn standard() -> Self {
        Self {
            missing_generated: crate::TextSpec {
                key: crate::catalog_key!("ui.schema_model.generated_column_missing"),
                args: &[],
            },
            primary_key: PrimaryKeyDdl::Columns,
            suffix: None,
            leading_note: None,
            captured_indexes_only: false,
        }
    }
}

/// One SQL block or localized comment note in a rebuilt table DDL script.
#[derive(Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = crate)]
pub struct TableDdlItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(as = "Option<String>", optional)]
    pub sql: Option<crate::SuggestedSql>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub note: Option<Message>,
}

impl Serialize for TableDdlItem {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Wire<'a> {
            #[serde(skip_serializing_if = "Option::is_none")]
            sql: Option<&'a crate::SuggestedSql>,
            #[serde(skip_serializing_if = "Option::is_none")]
            note: Option<&'a Message>,
        }
        match crate::advice_sql::active_presentation_state() {
            Some(crate::advice_sql::ActivePresentation::Target(target)) => Wire {
                sql: self.sql.as_ref(),
                note: target.disclosure.allows_original().then_some(self.note.as_ref()).flatten(),
            }
            .serialize(serializer),
            Some(crate::advice_sql::ActivePresentation::Unscoped) => {
                Err(serde::ser::Error::custom("unscoped table ddl item in front-door presentation"))
            }
            None => Wire { sql: self.sql.as_ref(), note: self.note.as_ref() }.serialize(serializer),
        }
    }
}

impl TableDdlItem {
    pub fn sql(sql: crate::SuggestedSql) -> Self {
        Self { sql: Some(sql), note: None }
    }

    pub fn note(note: Message) -> Self {
        Self { sql: None, note: Some(note) }
    }

    pub fn render(
        &self,
        disclosure: impl Into<crate::AdviceDisclosure>,
        dialect: &dyn crate::Dialect,
        grammar: &crate::GrammarProfile,
    ) -> crate::Result<String> {
        let disclosure = disclosure.into();
        if let Some(sql) = &self.sql {
            crate::present_suggested(sql, disclosure, dialect, grammar)
        } else if let Some(note) = &self.note {
            if disclosure.allows_original() { Ok(sql_note(&note.render())) } else { Ok(String::new()) }
        } else {
            Ok(String::new())
        }
    }
}

/// Rebuilt or captured DDL for one catalog table ([`crate::finding::Summary::table_ddls`]).
#[derive(Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = crate)]
pub struct TableDdl {
    pub schema: String,
    pub table: String,
    pub original: bool,
    pub items: Vec<TableDdlItem>,
}

impl Serialize for TableDdl {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Wire<'a> {
            schema: &'a str,
            table: &'a str,
            original: bool,
            items: &'a [TableDdlItem],
        }
        if matches!(
            crate::advice_sql::active_presentation_state(),
            Some(crate::advice_sql::ActivePresentation::Unscoped)
        ) {
            return Err(serde::ser::Error::custom("unscoped table ddl in front-door presentation"));
        }
        Wire { schema: &self.schema, table: &self.table, original: self.original, items: &self.items }
            .serialize(serializer)
    }
}

impl TableDdl {
    pub fn from_items(schema: &str, table: &str, original: bool, items: Vec<TableDdlItem>) -> Self {
        Self { schema: schema.into(), table: table.into(), original, items }
    }

    pub fn render_text(
        &self,
        disclosure: impl Into<crate::AdviceDisclosure>,
        dialect: &dyn crate::Dialect,
        grammar: &crate::GrammarProfile,
    ) -> crate::Result<String> {
        let disclosure = disclosure.into();
        let mut rendered = Vec::with_capacity(self.items.len());
        for item in &self.items {
            let block = item.render(disclosure, dialect, grammar)?;
            if !block.is_empty() {
                rendered.push(block);
            }
        }
        Ok(rendered.join("\n\n"))
    }

    pub fn render_recorded_messages(&mut self) {
        // Rendered DDL text is produced at presentation boundaries from typed `items`.
    }
}

fn sql_note(note: &str) -> String {
    note.lines().map(|line| format!("-- {line}")).collect::<Vec<_>>().join("\n")
}

/// Engine-neutral classification of a database-dated catalog change before host timeline binding.
#[cfg(not(culprit_browser_catalog))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CatalogEventKind {
    Index,
    Table,
    Code,
    Setting,
    /// A list that the database dates, and that couldn't be read.
    NotCompared,
}

#[cfg(not(culprit_browser_catalog))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CatalogEventAction {
    Created,
    Changed,
}

/// Engine-neutral description of a dated catalog change produced by an engine's knowledge crate.
#[cfg(not(culprit_browser_catalog))]
#[derive(Clone, Debug, PartialEq)]
pub struct CatalogChangeEvent {
    pub kind: CatalogEventKind,
    pub action: Option<CatalogEventAction>,
    pub subject: String,
    pub at: String,
    pub title: Message,
    pub detail: Option<Message>,
    pub table: Option<crate::events::EventTable>,
    pub object: Option<String>,
}

#[cfg(not(culprit_browser_catalog))]
impl CatalogChangeEvent {
    /// `list` couldn't be read, so what changed in it since `since` is unknown.
    pub fn unread(list: &str, since: String, title: Message, reason: Message) -> Self {
        Self {
            kind: CatalogEventKind::NotCompared,
            action: None,
            subject: list.into(),
            at: since,
            title,
            detail: Some(reason),
            table: None,
            object: Some(list.into()),
        }
    }

    /// Only the newest `kept` rows of `list` were read, and `names` says what they are. What changed before `oldest`,
    /// the date of the last of them, is unknown.
    pub fn older_unread(list: &str, names: &'static str, oldest: &str, kept: usize) -> Self {
        Self::unread(
            list,
            oldest.into(),
            message!("core.model.changes.older_unread"),
            message!("core.model.changes.newest_only", names = MessageValue::keyword(names), count = kept),
        )
    }
}

//! Statements that differ only in literals, plan-cache footprint, and the index advisor's consolidated view of a report.

mod mssql;
pub use mssql::*;

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::model::EngineId;

/// Statements that differ only in literal values: each is compiled and cached on its own.
#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct QueryFamily {
    /// What groups them: SQL Server's query_hash, or the normalized text with value lists collapsed.
    pub key: String,
    /// One member's text, as the database recorded it.
    pub sample: String,
    /// Distinct statements (Query Store queries, pg_stat_statements entries) in the family.
    pub variants: f64,
    pub executions: f64,
    pub total_time_ms: f64,
    /// Bytes in this family's exclusively attributable single-lookup Adhoc cache objects (SQL Server).
    /// Prepared/reused objects are excluded. A shared batch or unresolved ownership makes the value unknown;
    /// cache lookups are not execution counts, and a batch object's bytes are never repeated per statement.
    pub cached_bytes: Option<f64>,
    /// A few member ids, to open them in Queries.
    pub query_ids: Vec<String>,
}

/// Database plan-cache footprint. The single-use subset contains only Adhoc entries with usecounts=1.
/// This is a cache lookup count, not an execution count; parameterized Prepared entries are excluded.
#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct PlanCacheUse {
    pub single_use_plans: f64,
    pub single_use_bytes: f64,
    pub total_plans: f64,
    pub total_bytes: f64,
}

/// The index advisor's plan for a database, built from one report: indexes to add, indexes to clean up, and tables
/// whose shape costs reads or writes. Every item points at the finding that explains it, when there is one.
#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct IndexAdvice {
    pub connection: String,
    pub engine: Option<EngineId>,
    pub taken_at: String,
    /// "in the 6 days since the server last restarted": what the usage counters cover. Empty where unavailable.
    pub counters: String,
    pub candidates: Vec<IndexCandidate>,
    pub cleanups: Vec<IndexCleanup>,
    pub tables: Vec<TableAdvice>,
    /// What this engine or login can't tell the advisor, in plain language.
    pub notes: Vec<String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub enum CandidateSource {
    /// SQL Server's optimizer recorded a missing-index request.
    Optimizer,
    /// A captured plan reads the table in full and filters on columns no index leads with.
    PlanScan,
    /// A foreign key whose child columns no index leads with.
    ForeignKey,
    /// The engine builds this index for itself on every run of a statement because none fits, and drops it after
    /// (SQLite's automatic index): its own verdict on what's missing.
    EngineBuilt,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct IndexCandidate {
    pub schema: String,
    pub table: String,
    pub keys: Vec<String>,
    pub include: Vec<String>,
    pub source: CandidateSource,
    /// One plain sentence: why this index.
    pub reason: String,
    /// Copy-only DDL; Culprit never runs it.
    pub sql: Option<String>,
    /// Filter predicate when this candidate creates or widens a filtered/partial index.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub filter: Option<String>,
    /// An existing index that already leads with these keys and should be widened instead.
    pub widens: Option<String>,
    pub queries: Vec<AdviceQuery>,
    /// The optimizer requests merged into this candidate (SQL Server).
    pub requests: Vec<MergedRequest>,
    /// Share of database time of the queries that asked for it.
    pub db_time_share: Option<f64>,
    pub lookups: Option<f64>,
    pub estimated_improvement: Option<f64>,
    pub table_rows: Option<f64>,
    pub writes_per_day: Option<f64>,
    pub write_cost: Option<String>,
    pub verify: Vec<String>,
    pub finding_id: Option<String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct AdviceQuery {
    pub id: String,
    pub text: String,
    pub share: Option<f64>,
    pub runs_per_day: Option<f64>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct MergedRequest {
    pub equality: Vec<String>,
    pub inequality: Vec<String>,
    pub include: Vec<String>,
    pub lookups: f64,
    pub improvement: f64,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub enum CleanupKind {
    /// Same keys as another index.
    Duplicate,
    /// Its keys are the leading part of a wider index.
    Prefix,
    /// Shares its leading key with another index; one wider index could serve both.
    Overlap,
    /// Maintained on every write, never read.
    Unused,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct IndexCleanup {
    pub kind: CleanupKind,
    pub schema: String,
    pub table: String,
    pub index: String,
    pub keys: Vec<String>,
    /// The index that makes this one unnecessary (duplicate, prefix, overlap).
    pub other: Option<String>,
    pub other_keys: Vec<String>,
    pub size_bytes: Option<f64>,
    pub reads: Option<f64>,
    pub writes: Option<f64>,
    pub reason: String,
    pub sql: Option<String>,
    pub caveats: Vec<String>,
    pub finding_id: Option<String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub enum TableAdviceKind {
    /// Read in full over and over, with no index on what the queries filter by.
    ScanHeavy,
    /// A heap whose reads follow forwarding pointers.
    ForwardedFetches,
    /// Many indexes on a table that is written a lot.
    OverIndexed,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct TableAdvice {
    pub kind: TableAdviceKind,
    pub schema: String,
    pub table: String,
    pub reason: String,
    pub rows: Option<f64>,
    pub indexes: Option<f64>,
    pub writes_per_day: Option<f64>,
    pub full_scans_per_day: Option<f64>,
    pub rows_scanned_per_day: Option<f64>,
    pub forwarded_per_day: Option<f64>,
    pub sql: Option<String>,
    pub queries: Vec<AdviceQuery>,
    pub finding_id: Option<String>,
}

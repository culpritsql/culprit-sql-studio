//! The index advisor's consolidated recommendations for one database.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::EngineId;

/// The index advisor's plan for a database, built from one report: indexes to add, indexes to clean up, and tables
/// whose shape costs reads or writes. Every item points at the finding that explains it, when there is one.
#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct IndexAdvice {
    pub connection: String,
    pub engine: Option<EngineId>,
    pub taken_at: String,
    /// "in the 6 days since the server last restarted": what the usage counters cover. Empty where unavailable.
    pub counters: String,
    pub candidates: Vec<IndexCandidate>,
    pub cleanups: Vec<IndexCleanup>,
    pub tables: Vec<TableAdvice>,
    /// Statements to try rewriting before indexing for them: their plans filter an OR across tables after a scan.
    /// Structural observations, not indexes to create.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[ts(as = "Option<Vec<AdviceQuery>>", optional)]
    pub rewrites: Vec<AdviceQuery>,
    /// What this engine or login can't tell the advisor, in plain language.
    pub notes: Vec<String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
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

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct IndexCandidate {
    pub schema: String,
    pub table: String,
    pub keys: Vec<String>,
    pub include: Vec<String>,
    pub source: CandidateSource,
    /// One plain sentence: why this index.
    pub reason: String,
    /// Copy-only DDL; Culprit never runs it.
    #[ts(as = "Option<String>")]
    pub sql: Option<crate::SuggestedSql>,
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

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct AdviceQuery {
    pub id: String,
    pub text: String,
    pub share: Option<f64>,
    pub runs_per_day: Option<f64>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct MergedRequest {
    pub equality: Vec<String>,
    pub inequality: Vec<String>,
    pub include: Vec<String>,
    pub lookups: f64,
    pub improvement: f64,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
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

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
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
    #[ts(as = "Option<String>")]
    pub sql: Option<crate::SuggestedSql>,
    pub caveats: Vec<String>,
    pub finding_id: Option<String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum TableAdviceKind {
    /// Read in full over and over, with no index on what the queries filter by.
    ScanHeavy,
    /// A heap whose reads follow forwarding pointers.
    ForwardedFetches,
    /// Many indexes on a table that is written a lot.
    OverIndexed,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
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
    #[ts(as = "Option<String>")]
    pub sql: Option<crate::SuggestedSql>,
    pub queries: Vec<AdviceQuery>,
    pub finding_id: Option<String>,
}

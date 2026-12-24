//! Statement and family evidence with no provider or snapshot authority.
use super::StatementTemporaryWork;
use crate::Counter;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Statements that differ only in literal values: each is compiled and cached on its own.
#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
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

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct RequestEvidence {
    /// Counts describe the bounded set of request identifiers actually present in the log.
    pub requests: u32,
    pub repeated_requests: u32,
    pub most_calls: u32,
    pub sample_truncated: bool,
}

impl RequestEvidence {
    /// A saved `repeated_requests` count includes requests reaching this many calls of the same shape.
    pub const REPEATED_CALLS: u32 = 10;

    pub fn is_repeated(calls: u32) -> bool {
        calls >= Self::REPEATED_CALLS
    }
}

/// Previous adjacent interval for the same native statement generation, with two measured endpoints.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = crate)]
pub struct StatementWorkBaseline {
    pub from: String,
    pub until: String,
    pub executions: f64,
    pub mean_time_ms: f64,
    pub temporary_work: Option<StatementTemporaryWork>,
    pub parallel_workers: Option<ParallelWorkerCounts>,
}

/// What a statement's runs cost besides elapsed time, as far as the engine keeps it. Totals cover all its runs in the
/// workload's window (or since its statistics began, for sources that keep running totals).
#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = crate)]
pub struct QueryCosts {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub preceding_work: Option<Box<StatementWorkBaseline>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub parallel_workers: Option<ParallelWorkerCounts>,
    /// Runs that ended in an error (SQL Server Query Store "exception"; MySQL/MariaDB statements that raised errors).
    pub failed: Option<f64>,
    /// Runs the client cancelled, almost always a command timeout (SQL Server Query Store "aborted").
    pub aborted: Option<f64>,
    /// Average duration of the cancelled runs: close to 30 s is a client's default timeout.
    pub aborted_mean_ms: Option<f64>,
    /// Warnings raised (MySQL/MariaDB): truncations, conversions, deprecated syntax.
    pub warnings: Option<f64>,
    /// The error its recent failed runs raised most, as a code and a fixed name ("1205 lock wait timeout"); never the
    /// server's message, which can carry row values.
    pub top_error: Option<String>,
    /// Time spent planning (PostgreSQL with pg_stat_statements.track_planning) or compiling (SQL Server), all runs.
    pub plan_ms: Option<f64>,
    /// How many times it was planned or compiled.
    pub plans: Option<f64>,
    /// Time spent JIT-compiling expressions (PostgreSQL 15+), all runs. Part of execution time.
    pub jit_ms: Option<f64>,
    /// Functions JIT-compiled, all runs.
    pub jit_functions: Option<f64>,
    /// Write-ahead (PostgreSQL 13+) or transaction log (SQL Server 2017+) bytes it wrote, all runs.
    pub log_bytes: Option<f64>,
    /// Its part of all log bytes written by statements in this database.
    pub log_share: Option<f64>,
    /// Full-page images among its WAL records (PostgreSQL): high after every checkpoint.
    pub log_full_pages: Option<f64>,
    /// Estimated bytes per returned row, from the plan's output width (SQL Server AvgRowSize, PostgreSQL width).
    pub row_bytes: Option<f64>,
}

impl AsRef<QueryCosts> for QueryCosts {
    fn as_ref(&self) -> &Self {
        self
    }
}

impl QueryCosts {
    pub fn is_empty(&self) -> bool {
        *self == QueryCosts::default()
    }

    /// Runs that didn't finish: errors plus cancellations, when the engine counts either.
    pub fn unfinished(&self) -> Option<f64> {
        match (self.failed, self.aborted) {
            (None, None) => None,
            (a, b) => Some(a.unwrap_or(0.0) + b.unwrap_or(0.0)),
        }
    }
}

/// Exact worker counts from the same statement population.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = crate)]
pub struct ParallelWorkerCounts {
    pub requested: Counter,
    pub launched: Counter,
}

impl ParallelWorkerCounts {
    pub fn counts(&self) -> Option<(u64, u64)> {
        let (requested, launched) = (self.requested.get(), self.launched.get());
        (launched <= requested).then_some((requested, launched))
    }
}

impl From<ParallelWorkerCounts> for QueryCosts {
    fn from(workers: ParallelWorkerCounts) -> Self {
        Self { parallel_workers: Some(workers), ..Default::default() }
    }
}

#[cfg(test)]
mod tests;

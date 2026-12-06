//! Statement and family evidence with no provider or snapshot authority.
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

/// Previous adjacent interval for the same native statement generation, with two measured endpoints.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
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

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum StatementTemporaryWork {
    /// Statement resource totals can include planning and execution. Reported zero timings do not establish
    /// complete historical timing coverage, and parallel I/O time is not an exclusive elapsed-time component.
    BlockIo {
        source: String,
        bytes_per_block: Option<u32>,
        read_blocks: Option<Counter>,
        written_blocks: Option<Counter>,
        read_time_ms: Option<f64>,
        write_time_ms: Option<f64>,
    },
    /// Native internal-table/pass counts are neither byte amounts nor durations. A disk table can be created
    /// directly; zero disk tables does not establish that all temporary work stayed in memory.
    TableCreation {
        source: String,
        created_tables: Option<Counter>,
        disk_tables: Option<Counter>,
        sort_merge_passes: Option<Counter>,
    },
    /// Weighted sum of native per-execution space-use observations, such as Query Store averages. This is not
    /// write traffic, simultaneous allocation, retained footprint or a measured peak for the selected interval.
    SpaceUsage { source: String, bytes_per_page: u32, usage_pages_total: f64 },
}

impl StatementTemporaryWork {
    /// Native zeros are measurements; source names and unit metadata alone are not.
    pub fn has_measurements(&self) -> bool {
        if !self.is_valid() {
            return false;
        }
        match self {
            Self::BlockIo { read_blocks, written_blocks, read_time_ms, write_time_ms, .. } => {
                read_blocks.is_some() || written_blocks.is_some() || read_time_ms.is_some() || write_time_ms.is_some()
            }
            Self::TableCreation { created_tables, disk_tables, sort_merge_passes, .. } => {
                created_tables.is_some() || disk_tables.is_some() || sort_merge_passes.is_some()
            }
            Self::SpaceUsage { .. } => true,
        }
    }

    pub fn is_valid(&self) -> bool {
        match self {
            Self::BlockIo { source, bytes_per_block, read_time_ms, write_time_ms, .. } => {
                valid_source(source)
                    && bytes_per_block.is_none_or(valid_page_size)
                    && [read_time_ms, write_time_ms].into_iter().all(|value| value.is_none_or(nonnegative))
            }
            Self::TableCreation { source, .. } => valid_source(source),
            Self::SpaceUsage { source, bytes_per_page, usage_pages_total } => {
                valid_source(source) && valid_page_size(*bytes_per_page) && nonnegative(*usage_pages_total)
            }
        }
    }

    /// A positive source value establishes observed work. Absent values and native zeros establish no converse.
    pub fn has_observed_work(&self) -> bool {
        if !self.has_measurements() {
            return false;
        }
        match self {
            Self::BlockIo { read_blocks, written_blocks, read_time_ms, write_time_ms, .. } => {
                positive_counts([read_blocks, written_blocks])
                    || [read_time_ms, write_time_ms].into_iter().any(|value| value.is_some_and(|value| value > 0.0))
            }
            Self::TableCreation { created_tables, disk_tables, sort_merge_passes, .. } => {
                positive_counts([created_tables, disk_tables, sort_merge_passes])
            }
            Self::SpaceUsage { usage_pages_total, .. } => *usage_pages_total > 0.0,
        }
    }
}

fn valid_source(source: &str) -> bool {
    !source.trim().is_empty() && source.len() <= 512
}

fn valid_page_size(bytes: u32) -> bool {
    bytes.is_power_of_two() && (512..=1_048_576).contains(&bytes)
}

fn positive_counts<'a>(values: impl IntoIterator<Item = &'a Option<Counter>>) -> bool {
    values.into_iter().flatten().any(|value| value.get() > 0)
}

fn nonnegative(value: f64) -> bool {
    value.is_finite() && value >= 0.0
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

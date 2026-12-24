//! Aggregate native executions independently of transport and of the later finding pipeline.
mod cache;
pub mod history;
mod projection;
mod requesters;
mod selection;
pub use cache::from_plan_cache;
pub use history::{finish_query_store, read_query_store, verify_runtime_window};
pub use projection::split_parameters;
use projection::to_query_stat;
pub(super) use requesters::Requesters;
pub(super) use selection::population_trend_queries;
use selection::{aggregate_runtime, select_queries, select_top};

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::scan_workload::{PlanVariant, QueryStat, Workload};
use culprit_model::snapshot_options::SnapshotOptions;
use culprit_model::waits::WaitStat;
use culprit_model::workload::StatementTemporaryWork;
use culprit_model::{Coverage, UtcInstant};

use crate::plan_capture as mssql;
use crate::query_store::reads::waits;
use crate::session::SqlServerSession;
use culprit_model::{NativePlanIdentity, NativeQueryIdentity};
use culprit_protocol::wait_semantics::WaitCaptureState;

/// The heaviest queries get a trend line; the rest would only grow the report.
const TREND_QUERIES: usize = 40;

#[derive(Clone, Debug, Default)]
struct PlanAgg {
    plan_id: String,
    identity: Option<NativePlanIdentity>,
    executions: f64,
    total_ms: f64,
    max_ms: f64,
    /// The fastest run, when the source keeps it.
    min_ms: Option<f64>,
    cpu_ms: f64,
    reads: f64,
    physical_reads: f64,
    rows: f64,
    tempdb_pages: Option<f64>,
    /// Σ executions × (stdev² + mean²) in µs², so the pooled variance across intervals and plans can be recovered.
    sum_sq_us: f64,
    first_seen: Option<UtcInstant>,
    last_seen: Option<UtcInstant>,
    forced: Option<bool>,
    runtime_costs: Option<crate::query_store::reads::runtime::ExecutionCosts>,
    page_server_reads: Option<Box<culprit_mssql_portable::reports::page_reads::PageServerReadSummary>>,
}

impl PlanAgg {
    fn from_cache_summary(
        summary: &crate::plan_cache::reads::cached_runtime::Summary,
        counts: &crate::plan_cache::reads::cached_runtime::SummaryCounts,
    ) -> Self {
        Self {
            plan_id: summary.query_hash.clone(),
            executions: counts.executions as f64,
            total_ms: counts.duration_us as f64 / 1000.0,
            max_ms: counts.maximum_us as f64 / 1000.0,
            min_ms: Some(counts.minimum_us as f64 / 1000.0),
            cpu_ms: counts.worker_us as f64 / 1000.0,
            reads: counts.logical_reads as f64,
            physical_reads: counts.physical_reads as f64,
            rows: counts.rows as f64,
            first_seen: UtcInstant::parse(&summary.first_seen_utc_estimate).ok(),
            last_seen: UtcInstant::parse(&summary.last_seen_utc_estimate).ok(),
            ..Self::default()
        }
    }

    fn from_query_store(value: crate::query_store::reads::runtime::PlanSummary) -> Self {
        use crate::query_store::reads::runtime::milliseconds;
        let stats = value.moments;
        Self {
            plan_id: value.plan_id,
            identity: Some(value.plan_identity),
            executions: stats.executions as f64,
            total_ms: milliseconds(stats.duration_us),
            max_ms: milliseconds(stats.max_us),
            min_ms: Some(milliseconds(stats.min_us)),
            cpu_ms: milliseconds(stats.cpu_us),
            reads: stats.logical_reads,
            physical_reads: stats.physical_reads,
            rows: stats.rows,
            tempdb_pages: stats.tempdb_pages,
            sum_sq_us: stats.sum_sq_us,
            first_seen: value.first_seen,
            last_seen: value.last_seen,
            forced: value.forced,
            runtime_costs: Some(value.costs),
            page_server_reads: Some(Box::new(value.page_server_reads)),
        }
    }

    /// This plan's own spread, pooled across intervals like `QueryAgg::stddev_ms`.
    fn stddev_ms(&self) -> Option<f64> {
        if self.executions < 2.0 || self.sum_sq_us <= 0.0 {
            return None;
        }
        let mean_us = self.total_ms * 1_000.0 / self.executions;
        let variance = self.sum_sq_us / self.executions - mean_us * mean_us;
        Some(variance.max(0.0).sqrt() / 1_000.0)
    }
}

#[derive(Clone, Debug, Default)]
struct QueryAgg {
    query_id: String,
    /// Query Store identity captured with the original runtime totals. Plan-cache summaries use their own guards.
    identity: Option<NativeQueryIdentity>,
    plans: Vec<PlanAgg>,
}

impl QueryAgg {
    fn runtime_costs(&self) -> Option<crate::query_store::reads::runtime::ExecutionCosts> {
        if self.plans.iter().any(|plan| plan.runtime_costs.is_none()) {
            return None;
        }
        crate::query_store::reads::runtime::ExecutionCosts::aggregate(
            self.plans.iter().filter_map(|plan| plan.runtime_costs.as_ref()),
        )
    }

    fn temporary_space_usage(&self) -> Option<StatementTemporaryWork> {
        if self.plans.is_empty() {
            return None;
        }
        let usage_pages_total = self.plans.iter().map(|plan| plan.tempdb_pages).sum::<Option<f64>>()?;
        Some(StatementTemporaryWork::SpaceUsage {
            source: "sys.query_store_runtime_stats.avg_tempdb_space_used".into(),
            bytes_per_page: culprit_mssql_portable::reports::page_reads::PageServerReadStatistics::BYTES_PER_PAGE,
            usage_pages_total,
        })
    }

    fn sum(&self, f: impl Fn(&PlanAgg) -> f64) -> f64 {
        self.plans.iter().map(f).sum()
    }

    fn executions(&self) -> f64 {
        self.sum(|p| p.executions)
    }

    fn total_ms(&self) -> f64 {
        self.sum(|p| p.total_ms)
    }

    fn dominant_plan(&self) -> Option<&PlanAgg> {
        self.plans.iter().max_by(|a, b| a.total_ms.total_cmp(&b.total_ms))
    }

    /// The plan the statement runs with now: the heaviest of the plans no other replaced. A plan is replaced when another
    /// first ran after it last ran (an index or a statistics update made SQL Server compile a new one), so a fix's old
    /// plan stops speaking for the statement. Plans that take turns (parameter sensitivity) are all current; the
    /// heaviest of them leads, as before. Without run times, the heaviest.
    fn current_plan(&self) -> Option<&PlanAgg> {
        let replaced = |p: &PlanAgg| {
            let Some(last) = &p.last_seen else {
                return false;
            };
            self.plans.iter().any(|q| q.plan_id != p.plan_id && q.first_seen.as_ref().is_some_and(|first| first > last))
        };
        self.plans
            .iter()
            .filter(|p| !replaced(p))
            .max_by(|a, b| a.total_ms.total_cmp(&b.total_ms))
            .or_else(|| self.dominant_plan())
    }

    fn stddev_ms(&self) -> Option<f64> {
        let n = self.executions();
        if n < 2.0 {
            return None;
        }
        let mean_us = self.total_ms() * 1_000.0 / n;
        let variance = self.sum(|p| p.sum_sq_us) / n - mean_us * mean_us;
        Some(variance.max(0.0).sqrt() / 1_000.0)
    }

    fn min_ms(&self) -> Option<f64> {
        self.plans.iter().filter_map(|p| p.min_ms).reduce(f64::min)
    }

    fn first_seen(&self) -> Option<String> {
        self.plans.iter().filter_map(|p| p.first_seen.as_ref()).min().map(UtcInstant::canonical)
    }

    fn last_seen(&self) -> Option<String> {
        self.plans.iter().filter_map(|p| p.last_seen.as_ref()).max().map(UtcInstant::canonical)
    }
}

pub fn parse_query_ids(ids: &[String]) -> culprit_model::Result<Vec<i64>> {
    if ids.len() > crate::query_store::timeline::MAX_PER_QUERY_IDS {
        return Err(crate::row::invalid_data());
    }
    ids.iter()
        .map(|id| {
            id.parse::<i64>()
                .ok()
                .filter(|value| *value > 0 && value.to_string() == *id)
                .ok_or_else(crate::row::invalid_data)
        })
        .collect()
}

/// The denominator includes every measured statement, before ranking or payload filtering.
struct RuntimeTotals {
    time_ms: f64,
    cpu_ms: f64,
    executions: f64,
    query_count: f64,
}

impl RuntimeTotals {
    fn measure(all: &[QueryAgg]) -> Self {
        Self {
            time_ms: all.iter().map(QueryAgg::total_ms).sum(),
            cpu_ms: all.iter().map(|query| query.sum(|plan| plan.cpu_ms)).sum(),
            executions: all.iter().map(QueryAgg::executions).sum(),
            query_count: all.len() as f64,
        }
    }
}

pub struct WorkloadResult {
    pub database: Option<crate::database_identity::DatabaseAuthority>,
    pub workload: Workload,
    /// Earliest runtime identities remain private to this scan's later native attribution reads.
    pub query_identities: HashMap<String, NativeQueryIdentity>,
    pub compilation_statements: HashMap<String, crate::query_store::reads::statement::CompilationStatement>,
    pub waits: Vec<WaitStat>,
    pub plans_parsed: usize,
    pub plan_errors: usize,
    pub coverage: Coverage,
}

/// What a login that can't read Query Store's statement waits needs.
pub fn waits_grant() -> String {
    culprit_model::t!("provider.mssql.query_waits.grant")
}

/// Query Store's statement waits read, without knowing they are captured: a missing category isn't a zero.
pub fn waits_not_captured() -> String {
    culprit_model::t!("provider.mssql.query_waits.not_captured")
}

#[cfg(test)]
mod tests;

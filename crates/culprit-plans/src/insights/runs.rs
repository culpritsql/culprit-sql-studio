//! A statement's observations admitted for comparison with the displayed plan.

use culprit_core::engines::ReadUnit;
#[cfg(feature = "telemetry")]
use culprit_core::{Plan, QueryStat};

/// Optional metrics from one qualifying statement. Missing metrics are different from no statement context.
pub struct PlanRunContext {
    pub reads_per_execution: Option<f64>,
    pub rows_handled_per_execution: Option<f64>,
    pub times: Option<PlanRunTimes>,
    pub writes_rows: bool,
    pub read_unit: ReadUnit,
}

pub struct PlanRunTimes {
    pub mean_time_ms: f64,
    pub executions: f64,
    pub total_time_ms: f64,
    pub max_time_ms: Option<f64>,
}

#[cfg(feature = "telemetry")]
impl PlanRunContext {
    pub fn from_query(plan: &Plan, query: &QueryStat) -> Self {
        Self::from_query_with_read_unit(query, plan.engine.spec().statement_metrics().reads)
    }

    /// Project the qualifying query's counters using the admitted plan's read unit.
    ///
    /// ```compile_fail,E0308
    /// # fn example(plan: &culprit_core::Plan, query: &culprit_core::QueryStat) {
    /// use culprit_plans::insights::{PlanInput, PlanRunContext};
    /// PlanRunContext::for_input(PlanInput::Saved(plan), query);
    /// # }
    /// ```
    pub fn for_input(view: culprit_core::engines::PlanView<'_>, query: &QueryStat) -> Self {
        Self::from_query_with_read_unit(query, view.policy().read_unit())
    }

    pub(crate) fn for_plan_input(input: super::PlanInput<'_>, query: &QueryStat) -> Self {
        match input {
            super::PlanInput::Saved(plan) => Self::from_query(plan, query),
            super::PlanInput::Resolved(view) => Self::for_input(view, query),
        }
    }

    fn from_query_with_read_unit(query: &QueryStat, read_unit: ReadUnit) -> Self {
        let variant = query.captured_plan_variant();
        let multiple = query.workload_plans().len() > 1;
        let ambiguous = variant.is_none() && multiple;
        let reads_per_execution = match variant {
            Some(plan) => plan.logical_reads.filter(|_| plan.executions > 0.0).map(|reads| reads / plan.executions),
            None if ambiguous => None,
            None => query.reads_per_execution(),
        };
        // Query Store keeps no handled rows per variant here.
        let rows_handled_per_execution = (!multiple).then(|| query.rows_handled_per_execution()).flatten();
        let times = match variant {
            Some(plan) => Some(PlanRunTimes {
                mean_time_ms: plan.mean_time_ms,
                executions: plan.executions,
                total_time_ms: plan.total_time_ms,
                max_time_ms: plan.max_time_ms,
            }),
            None if ambiguous => None,
            None => Some(PlanRunTimes {
                mean_time_ms: query.mean_time_ms,
                executions: query.executions,
                total_time_ms: query.total_time_ms,
                max_time_ms: query.max_time_ms,
            }),
        };
        Self { reads_per_execution, rows_handled_per_execution, times, writes_rows: query.writes_rows(), read_unit }
    }
}

impl PlanRunContext {
    /// Message selectors follow the unit of the original engine's workload counter.
    pub(crate) fn read_unit_for_message(&self) -> &'static str {
        match self.read_unit {
            ReadUnit::Pages => "pages",
            ReadUnit::RowsExamined => "rows_examined",
            ReadUnit::RowsRead => "rows_read",
        }
    }
}

//! A statement's observations admitted for comparison with the displayed plan.

use culprit_core::engines::{PlanView, ReadUnit};
#[cfg(feature = "telemetry")]
use culprit_core::{Plan, QueryStat, ResolvedSnapshot};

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

/// A run projection from the exact row and attached plan in a checked snapshot.
pub struct WorkloadPlan<'a> {
    plan: PlanView<'a>,
    context: PlanRunContext,
    #[cfg(feature = "telemetry")]
    row: &'a QueryStat,
}

impl<'a> WorkloadPlan<'a> {
    #[cfg(feature = "telemetry")]
    pub fn open(view: PlanView<'a>, snapshot: ResolvedSnapshot<'a>, row: &'a QueryStat) -> Option<Self> {
        if !snapshot.wire().queries().iter().any(|candidate| std::ptr::eq(candidate, row))
            || !std::ptr::eq(row.plan.as_ref()?, view.wire())
        {
            return None;
        }
        let plan = PlanView::resolve(view.wire(), snapshot.roster()).ok()?;
        let context = PlanRunContext::from_query_with_read_unit(row, snapshot.engine().plan_policy().read_unit());
        Some(Self { plan, context, row })
    }

    pub(crate) fn view(&self) -> PlanView<'a> {
        self.plan
    }

    pub(crate) fn context(&self) -> &PlanRunContext {
        &self.context
    }

    #[cfg(feature = "telemetry")]
    pub(crate) fn row(&self) -> &QueryStat {
        self.row
    }

    pub(crate) fn matches(&self, view: PlanView<'_>) -> bool {
        std::ptr::eq(self.plan.wire(), view.wire())
    }
}

#[cfg(feature = "telemetry")]
impl PlanRunContext {
    pub fn from_query(plan: &Plan, query: &QueryStat) -> Self {
        Self::from_query_with_read_unit(query, plan.engine.spec().statement_metrics().reads)
    }

    pub(crate) fn for_plan_input(input: super::PlanInput<'_>, query: &QueryStat, read_unit: ReadUnit) -> Self {
        match input {
            super::PlanInput::Saved(plan) => Self::from_query(plan, query),
            super::PlanInput::Resolved(_) => Self::from_query_with_read_unit(query, read_unit),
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

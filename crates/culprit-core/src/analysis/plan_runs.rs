//! A statement's observations admitted for comparison with the displayed plan.

use crate::engines::{PlanView, ReadUnit};
use crate::{QueryStat, ResolvedSnapshot};

pub use culprit_model::plan::{PlanRunContext, PlanRunTimes};

/// A run projection from the exact row and attached plan in a checked snapshot.
pub struct WorkloadPlan<'a> {
    plan: PlanView<'a>,
    context: PlanRunContext,
    row: &'a QueryStat,
}

impl<'a> WorkloadPlan<'a> {
    pub fn open(view: PlanView<'a>, snapshot: ResolvedSnapshot<'a>, row: &'a QueryStat) -> Option<Self> {
        if !snapshot.wire().queries().iter().any(|candidate| std::ptr::eq(candidate, row))
            || !std::ptr::eq(row.plan.as_ref()?, view.wire())
        {
            return None;
        }
        let plan = PlanView::resolve(view.wire(), snapshot.roster()).ok()?;
        let context = query_run_context(row, snapshot.engine().plan_policy().read_unit());
        Some(Self { plan, context, row })
    }

    pub fn view(&self) -> PlanView<'a> {
        self.plan
    }

    pub fn context(&self) -> &PlanRunContext {
        &self.context
    }

    pub fn row(&self) -> &QueryStat {
        self.row
    }

    pub fn matches(&self, view: PlanView<'_>) -> bool {
        std::ptr::eq(self.plan.wire(), view.wire())
    }
}

pub fn query_run_context(query: &QueryStat, read_unit: ReadUnit) -> PlanRunContext {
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
    PlanRunContext {
        reads_per_execution,
        rows_handled_per_execution,
        times,
        writes_rows: query.writes_rows(),
        read_unit,
    }
}

pub fn runs_cheaply_in(
    input: crate::analysis::plan_presentation::PlanInput<'_>,
    query: &QueryStat,
    unit: ReadUnit,
) -> bool {
    let context = query_run_context(query, unit);
    culprit_plans::insights::cheap_plan_runs_in(input.portable(), Some(&context))
        == culprit_plans::insights::CheapPlanRuns::Cheap
        && !input.wire().nodes().iter().any(|node| node.reads_table_whole())
}

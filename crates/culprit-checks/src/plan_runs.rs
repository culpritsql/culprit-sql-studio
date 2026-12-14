//! A statement's observations admitted for comparison with the displayed plan.

use culprit_model::ReadUnit;
use culprit_model::engine_access::PlanView;
use culprit_model::plan::{NativePlanFacts, PlanWire};
use culprit_model::plan::{PlanRunContext, PlanRunTimes};
use culprit_model::workload::{PlanVariant, QueryStat};
use culprit_model::{ResolvedEngine, Roster};

/// A run projection from the exact row and attached plan in a checked snapshot.
pub struct WorkloadPlan<'a, F: NativePlanFacts, C, V, W> {
    plan: PlanView<'a, F>,
    context: PlanRunContext,
    row: &'a QueryStat<PlanWire<F>, C, V, W>,
}

impl<'a, F: NativePlanFacts, C, R, W> WorkloadPlan<'a, F, C, PlanVariant<R>, W> {
    pub fn open(
        view: PlanView<'a, F>,
        queries: &'a [QueryStat<PlanWire<F>, C, PlanVariant<R>, W>],
        engine: ResolvedEngine,
        roster: &Roster,
        row: &'a QueryStat<PlanWire<F>, C, PlanVariant<R>, W>,
    ) -> Option<Self> {
        if !queries.iter().any(|candidate| std::ptr::eq(candidate, row))
            || !std::ptr::eq(row.plan.as_ref()?, view.wire())
        {
            return None;
        }
        let plan = PlanView::resolve(view.wire(), roster).ok()?;
        let context = query_run_context(row, engine.plan_policy().read_unit());
        Some(Self { plan, context, row })
    }
}

impl<'a, F: NativePlanFacts, C, V, W> WorkloadPlan<'a, F, C, V, W> {
    pub fn view(&self) -> PlanView<'a, F> {
        self.plan
    }

    pub fn context(&self) -> &PlanRunContext {
        &self.context
    }

    pub fn row(&self) -> &'a QueryStat<PlanWire<F>, C, V, W> {
        self.row
    }

    pub fn matches(&self, view: PlanView<'_, F>) -> bool {
        std::ptr::eq(self.plan.wire(), view.wire())
    }
}

/// The remote-page payload varies by engine. Timing and local reads always
/// come from the same captured plan variant.
pub fn query_run_context<P, C, R, W>(
    query: &QueryStat<P, C, PlanVariant<R>, W>,
    read_unit: ReadUnit,
) -> PlanRunContext {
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

pub fn runs_cheaply_in<F: NativePlanFacts, P, C, R, W>(
    input: crate::plan_presentation::PlanInput<'_, F>,
    query: &QueryStat<P, C, PlanVariant<R>, W>,
    unit: ReadUnit,
) -> bool {
    runs_cheaply_with_context(input, &query_run_context(query, unit))
}

fn runs_cheaply_with_context<F: NativePlanFacts>(
    input: crate::plan_presentation::PlanInput<'_, F>,
    context: &PlanRunContext,
) -> bool {
    culprit_plans::insights::cheap_plan_runs_in(input.portable(), Some(context))
        == culprit_plans::insights::CheapPlanRuns::Cheap
        && !input.wire().nodes().iter().any(|node| node.reads_table_whole())
}

//! A statement's observations admitted for comparison with the displayed plan.

use culprit_model::ReadUnit;
use culprit_model::engine_access::PlanView;
use culprit_model::plan::{NativePlanFacts, PlanWire};
pub use culprit_model::plan::{PlanRunContext, PlanRunTimes};
use culprit_model::workload::{PlanVariant, QueryStat, VariantIdentity};
use culprit_model::{ResolvedEngine, Roster};

/// Measured runs of one plan variant, extracted independently of the host's native plan-variant container.
#[derive(Clone, Copy, Debug)]
pub struct PlanVariantRunStats {
    pub executions: f64,
    pub total_time_ms: f64,
    pub mean_time_ms: f64,
    pub max_time_ms: Option<f64>,
    pub logical_reads: Option<f64>,
}

/// A run projection from the exact row and attached plan in a checked snapshot.
pub struct WorkloadPlan<'a, F: NativePlanFacts, C, V, W, T> {
    plan: PlanView<'a, F>,
    context: PlanRunContext,
    row: &'a QueryStat<PlanWire<F>, C, V, W, T>,
}

impl<'a, F: NativePlanFacts, C, V, W, T> WorkloadPlan<'a, F, C, V, W, T> {
    pub fn open_with(
        view: PlanView<'a, F>,
        queries: &'a [QueryStat<PlanWire<F>, C, V, W, T>],
        engine: ResolvedEngine,
        roster: &Roster,
        row: &'a QueryStat<PlanWire<F>, C, V, W, T>,
        variant_stats: impl FnOnce(&V) -> PlanVariantRunStats,
    ) -> Option<Self>
    where
        V: VariantIdentity,
    {
        if !queries.iter().any(|candidate| std::ptr::eq(candidate, row))
            || !std::ptr::eq(row.plan.as_ref()?, view.wire())
        {
            return None;
        }
        let plan = PlanView::resolve(view.wire(), roster).ok()?;
        let context = query_run_context_for(row, engine.plan_policy().read_unit(), variant_stats);
        Some(Self { plan, context, row })
    }

    pub fn view(&self) -> PlanView<'a, F> {
        self.plan
    }

    pub fn context(&self) -> &PlanRunContext {
        &self.context
    }

    pub fn row(&self) -> &'a QueryStat<PlanWire<F>, C, V, W, T> {
        self.row
    }

    pub fn matches(&self, view: PlanView<'_, F>) -> bool {
        std::ptr::eq(self.plan.wire(), view.wire())
    }
}

pub fn query_run_context_for<P, C, V: VariantIdentity, W, T>(
    query: &QueryStat<P, C, V, W, T>,
    read_unit: ReadUnit,
    variant_stats: impl FnOnce(&V) -> PlanVariantRunStats,
) -> PlanRunContext {
    let variant = query.captured_plan_variant().map(variant_stats);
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

pub fn portable_query_run_context(query: &QueryStat, read_unit: ReadUnit) -> PlanRunContext {
    query_run_context_for(query, read_unit, |plan: &PlanVariant| PlanVariantRunStats {
        executions: plan.executions,
        total_time_ms: plan.total_time_ms,
        mean_time_ms: plan.mean_time_ms,
        max_time_ms: plan.max_time_ms,
        logical_reads: plan.logical_reads,
    })
}

pub fn runs_cheaply_with_context<F: NativePlanFacts>(
    input: crate::plan_presentation::PlanInput<'_, F>,
    context: &PlanRunContext,
) -> bool {
    culprit_plans::insights::cheap_plan_runs_in(input.portable(), Some(context))
        == culprit_plans::insights::CheapPlanRuns::Cheap
        && !input.wire().nodes().iter().any(|node| node.reads_table_whole())
}

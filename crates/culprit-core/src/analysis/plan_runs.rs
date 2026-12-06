//! A statement's observations admitted for comparison with the displayed plan.

use crate::engines::{PlanView, ReadUnit};
use crate::{PlanVariant, QueryStat, ResolvedSnapshot};
use culprit_checks::plan_runs::PlanVariantRunStats;

// bridge(core-cut): removed by the Core re-export sweep
pub use culprit_checks::plan_runs::{PlanRunContext, PlanRunTimes};

type NativeWorkloadPlan<'a> = culprit_checks::plan_runs::WorkloadPlan<
    'a,
    crate::AnyNativePlan,
    crate::signals::QueryCosts,
    crate::PlanVariant,
    crate::WaitStat,
    crate::StatementTemporaryWork,
>;

fn variant_stats(plan: &PlanVariant) -> PlanVariantRunStats {
    PlanVariantRunStats {
        executions: plan.executions,
        total_time_ms: plan.total_time_ms,
        mean_time_ms: plan.mean_time_ms,
        max_time_ms: plan.max_time_ms,
        logical_reads: plan.logical_reads,
    }
}

/// A run projection from the exact row and attached plan in a checked snapshot.
pub struct WorkloadPlan<'a>(NativeWorkloadPlan<'a>);

impl<'a> WorkloadPlan<'a> {
    pub fn open(view: PlanView<'a>, snapshot: ResolvedSnapshot<'a>, row: &'a QueryStat) -> Option<Self> {
        NativeWorkloadPlan::open_with(
            view,
            snapshot.wire().queries(),
            snapshot.engine(),
            snapshot.roster(),
            row,
            variant_stats,
        )
        .map(Self)
    }

    pub(crate) fn inner(&self) -> &NativeWorkloadPlan<'a> {
        &self.0
    }

    pub fn view(&self) -> PlanView<'a> {
        self.0.view()
    }

    pub fn context(&self) -> &PlanRunContext {
        self.0.context()
    }

    pub fn row(&self) -> &'a QueryStat {
        self.0.row()
    }

    pub fn matches(&self, view: PlanView<'_>) -> bool {
        self.0.matches(view)
    }
}

pub fn query_run_context(query: &QueryStat, read_unit: ReadUnit) -> PlanRunContext {
    culprit_checks::plan_runs::query_run_context_for(query, read_unit, variant_stats)
}

pub fn runs_cheaply_in(
    input: crate::analysis::plan_presentation::PlanInput<'_>,
    query: &QueryStat,
    unit: ReadUnit,
) -> bool {
    let context = query_run_context(query, unit);
    culprit_checks::plan_runs::runs_cheaply_with_context(input, &context)
}

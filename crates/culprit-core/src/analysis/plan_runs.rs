//! A statement's observations admitted for comparison with the displayed plan.

use crate::engines::PlanView;
use crate::{QueryStat, ResolvedSnapshot};
use culprit_model::plan::PlanRunContext;

type NativeWorkloadPlan<'a> = culprit_checks::plan_runs::WorkloadPlan<
    'a,
    culprit_portable_roster::AnyNativePlan,
    crate::signals::QueryCosts,
    crate::PlanVariant,
    crate::WaitStat,
>;

/// A run projection from the exact row and attached plan in a checked snapshot.
pub struct WorkloadPlan<'a>(NativeWorkloadPlan<'a>);

impl<'a> WorkloadPlan<'a> {
    pub fn open(view: PlanView<'a>, snapshot: ResolvedSnapshot<'a>, row: &'a QueryStat) -> Option<Self> {
        NativeWorkloadPlan::open(view, snapshot.wire().queries(), snapshot.engine(), snapshot.roster(), row).map(Self)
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

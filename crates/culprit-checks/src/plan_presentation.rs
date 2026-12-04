//! Capture and presentation adapters for the built-in plan roster.

use culprit_core::engines::PlanView;
use culprit_core::{Plan, PlanNode};
use culprit_model::{PlanPolicy, Result, Roster};
use culprit_plans::view::PlanViewContext;
use culprit_portable_roster::{AnyNativePlan, ExtendedEventsBatch, PLAN_REGISTRATIONS};

pub type PlanScope<'a> = culprit_plans::PlanScope<'a, AnyNativePlan, ExtendedEventsBatch>;

pub fn scope(roster: &Roster) -> PlanScope<'_> {
    PlanScope { registrations: PLAN_REGISTRATIONS, admission: Some(roster) }
}

struct ViewAdmission<'a>(PlanView<'a>);

impl culprit_model::plan::PlanAdmission for ViewAdmission<'_> {
    fn admit(&self, id: &culprit_core::EngineId) -> culprit_core::ResolveResult<()> {
        self.0
            .admitted_policy(id.clone())
            .map(|_| ())
            .ok_or_else(|| culprit_core::EngineRefusal::UnknownEngine { tag: id.as_str().into() })
    }
}

fn scoped_view<'a>(admission: &'a ViewAdmission<'_>) -> PlanScope<'a> {
    PlanScope { registrations: PLAN_REGISTRATIONS, admission: Some(admission) }
}

/// Retain the checked wire pair at the capture boundary. Pure plan helpers receive only its portable view.
#[derive(Clone, Copy)]
pub struct PlanInput<'a>(PlanView<'a>);

impl<'a> PlanInput<'a> {
    pub fn from_view(view: PlanView<'a>) -> Self {
        Self(view)
    }

    pub fn admitted_view(self) -> PlanView<'a> {
        self.0
    }

    pub fn wire(self) -> &'a Plan {
        self.0.wire()
    }

    pub fn policy(self) -> PlanPolicy {
        self.0.policy()
    }

    pub fn portable(self) -> culprit_plans::insights::PlanInput<'a> {
        culprit_plans::insights::PlanInput::for_policy(self.wire().portable(), self.policy())
    }

    pub fn uncosted_steps(self) -> Vec<&'a PlanNode> {
        self.portable().uncosted_steps()
    }

    pub fn is_system_object(self, object: &str) -> bool {
        self.portable().is_system_object(object)
    }

    pub fn step_share(self, node: &PlanNode) -> Option<f64> {
        self.portable().step_share(node)
    }
}

pub fn insights_in(input: PlanInput<'_>) -> Result<culprit_plans::insights::PlanInsights> {
    culprit_plans::insights::assess_in(
        input.wire(),
        &PlanViewContext { measurement: None, runs: None, insights: None },
        scoped_view(&ViewAdmission(input.admitted_view())),
    )
    .map(culprit_plans::insights::PlanAssessment::into_insights)
}

pub fn project_in(
    input: PlanInput<'_>,
    measured: Option<(&culprit_core::QueryStat, culprit_core::engines::ReadUnit)>,
    insights: Option<&culprit_plans::insights::PlanInsights>,
) -> Result<culprit_core::plan_view::PlanView> {
    let measurement = measured.map(|(query, _)| culprit_core::plan_view::PlanMeasurementRef {
        query_id: query.id.clone(),
        plan_id: query.plan_id.clone(),
    });
    let runs = measured.map(|(query, unit)| crate::plan_runs::query_run_context(query, unit));
    culprit_plans::view::project_in(
        input.wire(),
        PlanViewContext { measurement, runs: runs.as_ref(), insights },
        scoped_view(&ViewAdmission(input.admitted_view())),
    )
    .map(culprit_plans::insights::PlanAssessment::into_insights)
}

pub fn plan_view_resolved(view: PlanView<'_>) -> Result<culprit_core::plan_view::PlanView> {
    project_in(PlanInput::from_view(view), None, None)
}

pub fn insight_set_in(view: PlanView<'_>) -> Result<culprit_plans::insights::AdmittedInsights<'_>> {
    let input = PlanInput::from_view(view);
    Ok(culprit_plans::insights::associated_insights(input.portable(), insights_in(input)?))
}

pub fn redact_plan_in(view: PlanView<'_>) -> Result<Plan> {
    culprit_plans::redact_plan_in(view.wire(), scoped_view(&ViewAdmission(view)))
}

pub fn with_insights_in(
    view: PlanView<'_>,
    workload: &crate::plan_runs::WorkloadPlan<'_>,
) -> Result<Option<culprit_core::plan_view::PlanView>> {
    if !workload.matches(view) {
        return Ok(None);
    }
    let row = workload.row();
    let context = PlanViewContext {
        measurement: Some(culprit_core::plan_view::PlanMeasurementRef {
            query_id: row.id.clone(),
            plan_id: row.plan_id.clone(),
        }),
        runs: Some(workload.context()),
        insights: None,
    };
    culprit_plans::view::project_in(view.wire(), context, scoped_view(&ViewAdmission(view))).map(Some)
}

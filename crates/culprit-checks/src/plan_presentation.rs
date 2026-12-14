//! Generic capture and presentation adapters over admitted plans and caller-supplied plan registrations.

pub mod cached;
use culprit_model::engine_access::PlanView;
use culprit_model::plan::view::{PlanMeasurementRef, PlanRunContext, PlanView as PresentedPlanView, PlanViewContext};
use culprit_model::plan::{NativePlanFacts, NoNativePlanFacts, PlanAdmission, PlanNode, PlanRegistration, PlanWire};
use culprit_model::workload::{PlanVariant, QueryStat};
use culprit_model::{EngineId, EngineOwners, EngineRefusal, PlanPolicy, ReadUnit, ResolveResult, Result, Roster};
use culprit_plans::PlanScope;
use culprit_plans::insights::{AdmittedInsights, PlanInsights};

pub fn scope<'a, F: NativePlanFacts, E: EngineOwners<EngineId> + 'static>(
    registrations: &'a [PlanRegistration<F, E>],
    roster: &'a Roster,
) -> PlanScope<'a, F, E> {
    PlanScope { registrations, admission: Some(roster) }
}

struct ViewAdmission<'a, F: NativePlanFacts>(PlanView<'a, F>);

impl<F: NativePlanFacts> PlanAdmission for ViewAdmission<'_, F> {
    fn admit(&self, id: &EngineId) -> ResolveResult<()> {
        self.0
            .admitted_policy(id.clone())
            .map(|_| ())
            .ok_or_else(|| EngineRefusal::UnknownEngine { tag: id.as_str().into() })
    }
}

fn scoped_view<'a, F: NativePlanFacts, E: EngineOwners<EngineId> + 'static>(
    registrations: &'a [PlanRegistration<F, E>],
    admission: &'a ViewAdmission<'_, F>,
) -> PlanScope<'a, F, E> {
    PlanScope { registrations, admission: Some(admission) }
}

/// Retain the checked wire pair at the capture boundary. Pure plan helpers receive only its portable view.
pub struct PlanInput<'a, F: NativePlanFacts = NoNativePlanFacts>(PlanView<'a, F>);

impl<F: NativePlanFacts> Clone for PlanInput<'_, F> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<F: NativePlanFacts> Copy for PlanInput<'_, F> {}

impl<'a, F: NativePlanFacts> PlanInput<'a, F> {
    pub fn from_view(view: PlanView<'a, F>) -> Self {
        Self(view)
    }

    pub fn admitted_view(self) -> PlanView<'a, F> {
        self.0
    }

    pub fn wire(self) -> &'a PlanWire<F> {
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

pub fn insights_in<F: NativePlanFacts, E: EngineOwners<EngineId> + 'static>(
    input: PlanInput<'_, F>,
    registrations: &[PlanRegistration<F, E>],
) -> Result<PlanInsights> {
    let admission = ViewAdmission(input.admitted_view());
    culprit_plans::insights::assess_in(
        input.wire(),
        &PlanViewContext { measurement: None, runs: None, insights: None },
        scoped_view(registrations, &admission),
    )
    .map(culprit_plans::insights::PlanAssessment::into_insights)
}

/// One observed query and the unit of its measured reads.
pub type MeasuredPlanQuery<'a, F, C, R, W> = (&'a QueryStat<PlanWire<F>, C, PlanVariant<R>, W>, ReadUnit);

/// Project the query identifier, selected variant timing and read count
/// together from the same observation.
pub fn project_query<F: NativePlanFacts, E: EngineOwners<EngineId> + 'static, C, R, W>(
    input: PlanInput<'_, F>,
    measured: Option<MeasuredPlanQuery<'_, F, C, R, W>>,
    insights: Option<&PlanInsights>,
    registrations: &[PlanRegistration<F, E>],
) -> Result<PresentedPlanView> {
    let measurement =
        measured.map(|(query, _)| PlanMeasurementRef { query_id: query.id.clone(), plan_id: query.plan_id.clone() });
    let runs = measured.map(|(query, unit)| crate::plan_runs::query_run_context(query, unit));
    project_in(input, measurement, runs.as_ref(), insights, registrations)
}

pub fn project_in<F: NativePlanFacts, E: EngineOwners<EngineId> + 'static>(
    input: PlanInput<'_, F>,
    measurement: Option<PlanMeasurementRef>,
    runs: Option<&PlanRunContext>,
    insights: Option<&PlanInsights>,
    registrations: &[PlanRegistration<F, E>],
) -> Result<PresentedPlanView> {
    let admission = ViewAdmission(input.admitted_view());
    culprit_plans::view::project_in(
        input.wire(),
        PlanViewContext { measurement, runs, insights },
        scoped_view(registrations, &admission),
    )
}

pub fn plan_view_resolved<F: NativePlanFacts, E: EngineOwners<EngineId> + 'static>(
    view: PlanView<'_, F>,
    registrations: &[PlanRegistration<F, E>],
) -> Result<PresentedPlanView> {
    project_in(PlanInput::from_view(view), None, None, None, registrations)
}

pub fn insight_set_in<'a, F: NativePlanFacts, E: EngineOwners<EngineId> + 'static>(
    view: PlanView<'a, F>,
    registrations: &[PlanRegistration<F, E>],
) -> Result<AdmittedInsights<'a>> {
    let input = PlanInput::from_view(view);
    Ok(culprit_plans::insights::associated_insights(input.portable(), insights_in(input, registrations)?))
}

pub fn redact_plan_in<F: NativePlanFacts, E: EngineOwners<EngineId> + 'static>(
    view: PlanView<'_, F>,
    registrations: &[PlanRegistration<F, E>],
) -> Result<PlanWire<F>> {
    let admission = ViewAdmission(view);
    culprit_plans::redact_plan_in(view.wire(), scoped_view(registrations, &admission))
}

pub fn with_insights_in<F: NativePlanFacts, E: EngineOwners<EngineId> + 'static, C, V, W>(
    view: PlanView<'_, F>,
    workload: &crate::plan_runs::WorkloadPlan<'_, F, C, V, W>,
    registrations: &[PlanRegistration<F, E>],
) -> Result<Option<PresentedPlanView>> {
    if !workload.matches(view) {
        return Ok(None);
    }
    let row = workload.row();
    let admission = ViewAdmission(view);
    let context = PlanViewContext {
        measurement: Some(PlanMeasurementRef { query_id: row.id.clone(), plan_id: row.plan_id.clone() }),
        runs: Some(workload.context()),
        insights: None,
    };
    culprit_plans::view::project_in(view.wire(), context, scoped_view(registrations, &admission)).map(Some)
}

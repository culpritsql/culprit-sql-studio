//! Capture and presentation adapters for the built-in plan roster.

use crate::engines::PlanView;
use culprit_model::{Result, Roster};
use culprit_portable_roster::BuiltinPlan as Plan;
use culprit_portable_roster::{AnyNativePlan, ExtendedEventsBatch, PLAN_REGISTRATIONS};

pub type PlanScope<'a> = culprit_plans::PlanScope<'a, AnyNativePlan, ExtendedEventsBatch>;
pub type PlanInput<'a> = culprit_checks::plan_presentation::PlanInput<'a, AnyNativePlan>;

pub fn scope(roster: &Roster) -> PlanScope<'_> {
    culprit_checks::plan_presentation::scope(PLAN_REGISTRATIONS, roster)
}

pub fn insights_in(input: PlanInput<'_>) -> Result<culprit_plans::insights::PlanInsights> {
    culprit_checks::plan_presentation::insights_in(input, PLAN_REGISTRATIONS)
}

pub fn project_in(
    input: PlanInput<'_>,
    measured: Option<(&crate::QueryStat, culprit_model::ReadUnit)>,
    insights: Option<&culprit_plans::insights::PlanInsights>,
) -> Result<culprit_model::plan::view::PlanView> {
    let measurement = measured.map(|(query, _)| culprit_model::plan::view::PlanMeasurementRef {
        query_id: query.id.clone(),
        plan_id: query.plan_id.clone(),
    });
    let runs = measured.map(|(query, unit)| crate::analysis::plan_runs::query_run_context(query, unit));
    culprit_checks::plan_presentation::project_in(input, measurement, runs.as_ref(), insights, PLAN_REGISTRATIONS)
}

pub fn plan_view_resolved(view: PlanView<'_>) -> Result<culprit_model::plan::view::PlanView> {
    culprit_checks::plan_presentation::plan_view_resolved(view, PLAN_REGISTRATIONS)
}

pub fn insight_set_in(view: PlanView<'_>) -> Result<culprit_plans::insights::AdmittedInsights<'_>> {
    culprit_checks::plan_presentation::insight_set_in(view, PLAN_REGISTRATIONS)
}

pub fn redact_plan_in(view: PlanView<'_>) -> Result<Plan> {
    culprit_checks::plan_presentation::redact_plan_in(view, PLAN_REGISTRATIONS)
}

pub fn with_insights_in(
    view: PlanView<'_>,
    workload: &crate::analysis::plan_runs::WorkloadPlan<'_>,
) -> Result<Option<culprit_model::plan::view::PlanView>> {
    culprit_checks::plan_presentation::with_insights_in(view, workload.inner(), PLAN_REGISTRATIONS)
}

use culprit_core::{Plan, Result};
use culprit_model::plan::PortablePlan;
use culprit_portable_roster::{AnyNativePlan, ExtendedEventsBatch, PLAN_REGISTRATIONS};

struct NativeOwner;
impl culprit_model::plan::PlanAdmission for NativeOwner {
    fn admit(&self, id: &culprit_core::EngineId) -> culprit_core::ResolveResult<()> {
        if id == &culprit_postgres_portable::ID { Ok(()) } else { Err(culprit_core::EngineRefusal::InvalidSource) }
    }
}

fn scope() -> Result<culprit_plans::PlanScope<'static, AnyNativePlan, ExtendedEventsBatch>> {
    let registration = PLAN_REGISTRATIONS
        .iter()
        .find(|registration| registration.id == &culprit_postgres_portable::ID)
        .ok_or_else(|| culprit_core::Error::from(culprit_core::EngineRefusal::InvalidSource))?;
    Ok(culprit_plans::PlanScope { registrations: std::slice::from_ref(registration), admission: Some(&NativeOwner) })
}

fn finish(plan: Plan) -> Result<Plan> {
    culprit_plans::finish_in(plan, scope()?)
}

use culprit_core::{Error, PlanKind, t};
pub(crate) use culprit_postgres_family_portable::plan::{guessed_selectivity, parameter_guess};
use culprit_postgres_portable::plan;
pub(crate) use culprit_postgres_portable::plan::deadlocks;

pub(crate) fn parse(raw: &str, kind: PlanKind, statement: Option<&str>) -> Result<Plan> {
    if raw.len() > culprit_plans::MAX_PLAN_BYTES {
        return Err(Error::invalid(t!("engine.plans.too_large", size = (raw.len() / (1024 * 1024)).to_string())));
    }
    let json = serde_json::from_str(raw).map_err(|error| {
        Error::internal(culprit_core::message!(
            "provider.postgres.plan.unreadable",
            error = culprit_plans::json_parse_message(&error, Some(raw.as_bytes()))
        ))
    })?;
    let parsed = plan::from_value(&json, kind, statement, Some(raw))?;
    finish(Plan::new(parsed.plan)?)
}

pub(crate) fn mark_generic(plan: &mut PortablePlan) {
    culprit_postgres_family_portable::plan::mark_generic(plan);
}

pub(crate) fn mark_planned_text(plan: &mut PortablePlan, statement_id: &str) {
    plan::mark_planned_text(plan, statement_id);
}

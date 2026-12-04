use culprit_clickhouse_portable::plan::{self, ClickHousePlanFacts};
use culprit_core::{Plan, Result};
use culprit_model::plan::{ParsedPlan, PlanWire};
use culprit_portable_roster::{AnyNativePlan, ExtendedEventsBatch, PLAN_REGISTRATIONS};

struct NativeOwner;
impl culprit_model::plan::PlanAdmission for NativeOwner {
    fn admit(&self, id: &culprit_core::EngineId) -> culprit_core::ResolveResult<()> {
        if id == &culprit_clickhouse_portable::ID { Ok(()) } else { Err(culprit_core::EngineRefusal::InvalidSource) }
    }
}

fn lift(portable: culprit_model::plan::PortablePlan, native: Option<ClickHousePlanFacts>) -> Result<Plan> {
    let scope: culprit_plans::PlanScope<'static, AnyNativePlan, ExtendedEventsBatch> =
        culprit_plans::PlanScope { registrations: PLAN_REGISTRATIONS, admission: Some(&NativeOwner) };
    culprit_plans::finish_in(
        Plan::from_parts(portable, native.map(|facts| AnyNativePlan::ClickHouse(Box::new(facts))))?,
        scope,
    )
}

pub(crate) fn parse(raw: &str) -> Result<Plan> {
    let ParsedPlan { plan, native } = plan::parse(raw)?;
    lift(plan, native)
}

pub(crate) fn lift_recorded(plan: PlanWire<ClickHousePlanFacts>) -> Result<Plan> {
    lift(plan.portable().clone(), plan.native().cloned())
}

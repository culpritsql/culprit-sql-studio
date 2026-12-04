use culprit_core::{Plan, Result};
use culprit_portable_roster::{AnyNativePlan, ExtendedEventsBatch, PLAN_REGISTRATIONS};

struct NativeOwner;
impl culprit_model::plan::PlanAdmission for NativeOwner {
    fn admit(&self, id: &culprit_core::EngineId) -> culprit_core::ResolveResult<()> {
        if id == &culprit_clickhouse_portable::ID { Ok(()) } else { Err(culprit_core::EngineRefusal::InvalidSource) }
    }
}

fn scope() -> culprit_plans::PlanScope<'static, AnyNativePlan, ExtendedEventsBatch> {
    culprit_plans::PlanScope { registrations: PLAN_REGISTRATIONS, admission: Some(&NativeOwner) }
}

fn finish(plan: Plan) -> Result<Plan> {
    culprit_plans::finish_in(plan, scope())
}

use culprit_clickhouse_portable::plan::{self, ClickHouseOperatorShape, ClickHousePlanFacts};
use culprit_core::BuiltinPlanExt;
use culprit_model::plan::ParsedPlan;

fn lift(parsed: ParsedPlan<ClickHousePlanFacts>) -> Result<Plan> {
    finish(Plan::from_parts(parsed.plan, parsed.native.map(|facts| AnyNativePlan::ClickHouse(Box::new(facts))))?)
}

pub(crate) fn parse(raw: &str) -> Result<Plan> {
    lift(plan::parse(raw)?)
}

pub(crate) fn parse_recorded(raw: &str) -> Result<Option<Plan>> {
    plan::parse_recorded(raw)?.map(lift).transpose()
}

pub(crate) fn recorded_operator_shape(plan: &Plan) -> Option<ClickHouseOperatorShape> {
    plan.clickhouse_facts()?.operator_shape.clone()
}

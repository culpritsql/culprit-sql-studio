use culprit_core::{Plan, Result};
use culprit_model::plan::PortablePlan;
use culprit_portable_roster::{AnyNativePlan, ExtendedEventsBatch, PLAN_REGISTRATIONS};

struct NativeOwner;
impl culprit_model::plan::PlanAdmission for NativeOwner {
    fn admit(&self, id: &culprit_core::EngineId) -> culprit_core::ResolveResult<()> {
        if id == &culprit_yugabyte_portable::ID { Ok(()) } else { Err(culprit_core::EngineRefusal::InvalidSource) }
    }
}

fn scope() -> culprit_plans::PlanScope<'static, AnyNativePlan, ExtendedEventsBatch> {
    culprit_plans::PlanScope { registrations: PLAN_REGISTRATIONS, admission: Some(&NativeOwner) }
}

fn finish(plan: Plan) -> Result<Plan> {
    culprit_plans::finish_in(plan, scope())
}

use culprit_core::{Error, PlanKind, t};
use culprit_yugabyte_portable::plan;

pub(crate) fn parse(raw: &str, kind: PlanKind, statement: Option<&str>) -> Result<Plan> {
    if raw.len() > culprit_core::limits::MAX_RESULT_BYTES {
        return Err(Error::invalid(t!("provider.yugabyte.error.plan_too_big")));
    }
    let value = serde_json::from_str(raw).map_err(|error| {
        Error::invalid(culprit_core::message!("provider.yugabyte.error.malformed_plan"))
            .with_hint(culprit_plans::json_parse_message(&error, Some(raw.as_bytes())))
    })?;
    let parsed = plan::from_value(&value, kind, statement, Some(raw))?;
    finish(Plan::from_parts(parsed.plan, parsed.native.map(|facts| AnyNativePlan::Yugabyte(Box::new(facts))))?)
}

pub(crate) fn native(plan: Plan) -> Result<Plan> {
    let raw = plan.raw.as_deref().ok_or_else(|| Error::invalid(t!("provider.yugabyte.error.no_plan_text")))?;
    let mut native = parse(raw, plan.kind, plan.statement.as_deref())?;
    native.edit_portable(|native| {
        native.facts.execution_protection = plan.facts().execution_protection;
        native.facts.virtual_indexes = plan.facts().virtual_indexes.clone();
        if let Some(indexes) = plan.props.get("VirtualIndexes") {
            native.props.insert("VirtualIndexes".into(), indexes.clone());
        }
        Ok(())
    })?;
    Ok(native)
}

pub(crate) fn redacted_constants(plan: &mut PortablePlan) {
    plan::redacted_constants(plan);
}

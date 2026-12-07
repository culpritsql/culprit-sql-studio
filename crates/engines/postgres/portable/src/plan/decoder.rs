use culprit_model::{
    Error, PlanPolicy, Result,
    plan::{
        ParsedPlan, PlanCodec, PlanKind, PortablePlan, Probe, redact_json_plan_for_policy, redact_text_plan_for_policy,
    },
    t,
};
use serde_json::Value;

use super::{OwnerFacts, family, text};

pub(super) struct JsonCodec;
pub(super) struct TextCodec;

impl PlanCodec for JsonCodec {
    type Facts = OwnerFacts;

    fn parse(&self, probe: &Probe<'_>, policy: &'static PlanPolicy) -> Result<ParsedPlan<Self::Facts>> {
        require_owner(policy)?;
        let value = probe.json().ok_or_else(|| Error::invalid(t!("plans.parse.data")))?.as_value();
        from_value(value, family::kind(value), family::statement(value), Some(probe.block))
    }

    fn redact_raw(&self, text: &str, policy: &'static PlanPolicy) -> Result<Option<String>> {
        require_owner(policy)?;
        Ok(redact_json_plan_for_policy(text, policy))
    }
}

impl PlanCodec for TextCodec {
    type Facts = OwnerFacts;

    fn parse(&self, probe: &Probe<'_>, policy: &'static PlanPolicy) -> Result<ParsedPlan<Self::Facts>> {
        require_owner(policy)?;
        let value = text::to_json(probe.block)?;
        from_value(&value, family::kind(&value), None, Some(probe.block))
    }

    fn redact_raw(&self, text: &str, policy: &'static PlanPolicy) -> Result<Option<String>> {
        require_owner(policy)?;
        Ok(Some(redact_text_plan_for_policy(text, policy)))
    }
}

fn require_owner(policy: &PlanPolicy) -> Result<()> {
    if policy.id() != crate::ID {
        return Err(Error::invalid(t!("engine.plans.source_engine_mismatch")));
    }
    Ok(())
}

pub fn from_value(
    value: &Value,
    kind: PlanKind,
    statement: Option<&str>,
    raw: Option<&str>,
) -> Result<ParsedPlan<OwnerFacts>> {
    if family::has_ysql_markers(value) {
        return Err(Error::invalid(t!("engine.plans.source_engine_mismatch")));
    }
    let plan = family::from_value(value, crate::ID, kind, statement, raw)?;
    Ok(ParsedPlan { plan, native: None })
}

/// Explain the difference between the selected query identity and the generic plan's identity.
pub fn mark_planned_text(plan: &mut PortablePlan, statement_id: &str) {
    let Some(planned) = plan.facts.query_identifier.as_ref().filter(|id| id.trim() != statement_id.trim()) else {
        return;
    };
    let reason = t!("provider.postgres.plan.planned_text", planned = planned, statement = statement_id);
    plan.facts.query_identifier = None;
    plan.props.remove("Query Identifier");
    plan.props.insert("Planned Text".into(), reason);
}

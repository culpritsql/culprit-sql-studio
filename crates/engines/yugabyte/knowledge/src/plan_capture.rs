//! Complete acquired plans with the file format and interpretation registered by this engine.
use culprit_model::{
    EngineId, Error, Result,
    plan::{PlanKind, PlanRegistration, PlanWire},
    t,
};
use culprit_yugabyte_portable::plan;
pub use plan::redacted_constants;

pub type YugabytePlan = PlanWire<plan::OwnerFacts>;

fn scope() -> culprit_plans::PlanScope<'static, plan::OwnerFacts, EngineId> {
    static OWNER: &[PlanRegistration<plan::OwnerFacts, EngineId>] = &[PlanRegistration {
        id: &culprit_yugabyte_portable::ID,
        policy: &culprit_yugabyte_portable::PLAN_POLICY,
        codecs: &[plan::CODEC_YUGABYTE_JSON],
        deadlocks: &[],
        events: &[],
        hooks: plan::PLAN_HOOKS,
    }];
    culprit_plans::PlanScope { registrations: OWNER, admission: None }
}

pub fn parse(raw: &str, kind: PlanKind, statement: Option<&str>) -> Result<YugabytePlan> {
    if raw.len() > culprit_model::limits::MAX_RESULT_BYTES {
        return Err(Error::invalid(t!("provider.yugabyte.error.plan_too_big")));
    }
    let value = serde_json::from_str(raw).map_err(|error| {
        Error::invalid(culprit_model::message!("provider.yugabyte.error.malformed_plan"))
            .with_hint(culprit_plans::json_parse_message(&error, Some(raw.as_bytes())))
    })?;
    let parsed = plan::from_value(&value, kind, statement, Some(raw))?;
    culprit_plans::finish_in(YugabytePlan::from_parts(parsed.plan, parsed.native)?, scope())
}

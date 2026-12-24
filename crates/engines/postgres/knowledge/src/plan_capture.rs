//! Complete acquired plans with the file format and interpretation registered by this engine.
use culprit_model::{
    EngineId, Error, Result, format,
    plan::{PlanKind, PlanRegistration, PlanWire},
    t,
};
use culprit_postgres_portable::plan;

pub type PostgresPlan = PlanWire<plan::OwnerFacts>;

pub fn scope() -> culprit_plans::PlanScope<'static, plan::OwnerFacts, EngineId> {
    static OWNER: &[PlanRegistration<plan::OwnerFacts, EngineId>] = &[PlanRegistration {
        id: &culprit_postgres_portable::ID,
        policy: &culprit_postgres_portable::PLAN_POLICY,
        codecs: &[plan::CODEC_POSTGRES_JSON, plan::CODEC_POSTGRES_TEXT],
        deadlocks: &[plan::DEADLOCK_POSTGRES_LOG],
        events: &[],
        hooks: plan::PLAN_HOOKS,
    }];
    culprit_plans::PlanScope { registrations: OWNER, admission: None }
}
pub use plan::{guessed_selectivity, mark_generic, mark_planned_text, parameter_guess};

pub fn parse(raw: &str, kind: PlanKind, statement: Option<&str>) -> Result<PostgresPlan> {
    if raw.len() > culprit_plans::MAX_PLAN_BYTES {
        return Err(Error::invalid(t!(
            "engine.plans.too_large",
            size = format::digits((raw.len() / (1024 * 1024)).to_string())
        )));
    }
    let json = serde_json::from_str(raw).map_err(|error| {
        Error::internal(culprit_model::message!(
            "provider.postgres.plan.unreadable",
            error = culprit_plans::json_parse_message(&error, Some(raw.as_bytes()))
        ))
    })?;
    let parsed = plan::from_value(&json, kind, statement, Some(raw))?;
    culprit_plans::finish_in(PostgresPlan::from_parts(parsed.plan, parsed.native)?, scope())
}

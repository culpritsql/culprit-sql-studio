//! Complete acquired Showplan statements with the SQL Server codec, rules and presentation hooks.
pub mod cache;
mod input;
mod statement;
use culprit_model::{
    Result,
    plan::{ParsedPlan, PlanRegistration, PlanWire},
};
use culprit_mssql_portable::plan::{self, ExtendedEventsBatch, MssqlPlanFacts};
pub use input::{
    CachedInputContext, OriginalStatementEvidence, PlanInputOrigin, original_statement_evidence, parse_cached_statement,
};
pub use plan::{MssqlPlan, is_empty, statement_types};
pub use statement::{native_statement_from_prefix, statement_from_prefix};

#[derive(Clone)]
pub struct DefinitionRead<D> {
    pub definition: D,
    pub evidence: Option<OriginalStatementEvidence>,
}

pub struct RetainedActualPlan {
    pub plan: MssqlPlan,
    pub provenance: crate::plan_cache::retained::RetainedPlanProvenance,
}

pub fn scope() -> culprit_plans::PlanScope<'static, MssqlPlanFacts, ExtendedEventsBatch> {
    static REGISTRATION: &[PlanRegistration<MssqlPlanFacts, ExtendedEventsBatch>] = &[PlanRegistration {
        id: &crate::ID,
        policy: &culprit_mssql_portable::PLAN_POLICY,
        codecs: &[plan::CODEC_SHOWPLAN_XML],
        deadlocks: &[plan::DEADLOCK_DEADLOCK_XML],
        events: &[plan::EVENT_XEL, plan::EVENT_XML],
        hooks: plan::PLAN_HOOKS,
    }];
    culprit_plans::PlanScope { registrations: REGISTRATION, admission: None }
}

pub fn finish(parsed: ParsedPlan<MssqlPlanFacts>) -> Result<MssqlPlan> {
    culprit_plans::finish_in(MssqlPlan::from_parts(parsed.plan, parsed.native)?, scope())
}

pub fn set_current_type_schema(plan: &mut MssqlPlan, schema: Option<Box<plan::MssqlCurrentTypeSchema>>) -> Result<()> {
    if plan.engine_id() != &crate::ID {
        return Err(culprit_model::EngineRefusal::InvalidSource.into());
    }
    let facts = MssqlPlanFacts::with_current_type_schema(plan.native(), schema);
    plan.set_native(facts)
}

pub fn parse(xml: &str) -> Result<MssqlPlan> {
    finish(plan::parse(xml)?)
}

pub fn parse_native_statement(xml: &str, query_hash: Option<&str>) -> Result<MssqlPlan> {
    finish(plan::parse_native_statement(xml, query_hash)?)
}

pub fn parse_statement_observed(
    xml: &str,
    query_hash: Option<&str>,
    positioned: bool,
    observe: impl FnOnce(plan::XmlFailure) + Send,
) -> Result<MssqlPlan> {
    finish(plan::parse_statement_observed(xml, query_hash, positioned, observe)?)
}

pub fn clear_unrecorded_times<F: culprit_model::plan::NativePlanFacts>(wire: &mut PlanWire<F>) -> Result<()> {
    wire.edit_portable(|plan| {
        plan::clear_unrecorded_times(plan);
        Ok(())
    })
}

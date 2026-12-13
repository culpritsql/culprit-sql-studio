//! Complete acquired Showplan statements with the SQL Server codec, rules and presentation hooks.
use crate::plan_cache::definitions::scope::{self as definitions, OriginalDefinitions};
use culprit_model::{
    Result,
    plan::{ParsedPlan, PlanRegistration, PlanWire},
};
use culprit_mssql_portable::plan::{self, ExtendedEventsBatch, MssqlPlanFacts};
pub use plan::{MssqlPlan, is_empty, statement_types};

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

pub fn parse_cached_definition_plan(
    definition: &crate::plan_cache::definitions::MssqlCachedDefinition,
    source: &impl OriginalDefinitions,
) -> Result<MssqlPlan> {
    if !definitions::cached_plan_proofs_match(definition, source) {
        return Err(culprit_model::error_detail::DeliveryProblem::Integrity.error());
    }
    definitions::require_source(source, definitions::CACHED)?;
    if !definition.is_valid() {
        return Err(culprit_model::Error::invalid(culprit_model::t!("collection.invalid_source")));
    }
    let mut plan = parse_bound_definition_plan(
        &definition.context,
        definition.module_parameters.as_ref(),
        &definition.statement,
        &definition.estimated_plan,
        definition.relational_input_proof.as_ref(),
    )?;
    set_current_type_schema(&mut plan, definition.current_type_schema.clone().map(Box::new))?;
    Ok(plan)
}

pub fn parse_retained_definition_plan(
    definition: &crate::plan_cache::definitions::MssqlRetainedPlanDefinition,
    source: &impl OriginalDefinitions,
) -> Result<MssqlPlan> {
    if !definitions::retained_plan_proofs_match(definition, source) {
        return Err(culprit_model::error_detail::DeliveryProblem::Integrity.error());
    }
    definitions::require_source(source, definitions::RETAINED)?;
    if !definition.is_valid() {
        return Err(culprit_model::Error::invalid(culprit_model::t!("collection.invalid_source")));
    }
    let mut plan = parse_bound_definition_plan(
        &definition.context,
        definition.module_parameters.as_ref(),
        &definition.statement,
        &definition.batch_plan,
        definition.relational_input_proof.as_ref(),
    )?;
    if let Some(proof) = &definition.parameter_context_proof {
        plan.edit_portable(|plan| culprit_mssql_portable::plan::restore_parameter_context(plan, &proof.context))?;
    }
    set_current_type_schema(&mut plan, definition.current_type_schema.clone().map(Box::new))?;
    clear_unrecorded_times(&mut plan)?;
    Ok(plan)
}

fn parse_bound_definition_plan(
    statement: &crate::plan_cache::runtime::CachedStatementContext,
    module_parameters: Option<&crate::plan_cache::definitions::MssqlModuleParameters>,
    statement_payload: &crate::plan_cache::definitions::MssqlCachedPayload,
    plan_payload: &crate::plan_cache::definitions::MssqlCachedPayload,
    proof: Option<&crate::plan_cache::definitions::MssqlRelationalInputProof>,
) -> Result<MssqlPlan> {
    let culprit_model::plan::DefinitionPayload::Available { text: xml, .. } = &plan_payload.payload else {
        return Err(culprit_model::Error::invalid(culprit_model::t!("collection.invalid_source")));
    };
    let text = match &statement_payload.payload {
        culprit_model::plan::DefinitionPayload::Available { text, .. } => Some(text.as_str()),
        culprit_model::plan::DefinitionPayload::Unavailable { .. } => None,
    };
    super::parse_cached_statement(
        xml,
        super::CachedInputContext {
            statement,
            module_parameters,
            text,
            origin: super::PlanInputOrigin::StoredRedacted { proof },
        },
    )
}

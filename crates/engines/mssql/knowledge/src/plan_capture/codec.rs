//! Complete acquired Showplan statements with the SQL Server codec, rules and presentation hooks.
use super::stored::{Definition, StoredStatement};
use crate::plan_cache::definitions::scope::OriginalDefinitions;
use culprit_model::{
    Result,
    error::ErrorDetail,
    error_detail::DeliveryProblem,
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
    Definition::Cached(definition).bind(source)?.parse()
}

pub fn parse_retained_definition_plan(
    definition: &crate::plan_cache::definitions::MssqlRetainedPlanDefinition,
    source: &impl OriginalDefinitions,
) -> Result<MssqlPlan> {
    Definition::Retained(definition).bind(source)?.parse()
}

/// Rebind raw runtime inputs through the owner's parser before comparison.
pub fn runtime_input_pair<'a>(
    a: (&'a culprit_model::plan::PortablePlan, Option<&'a MssqlPlanFacts>),
    b: (&'a culprit_model::plan::PortablePlan, Option<&'a MssqlPlanFacts>),
) -> culprit_plans::plan_compare::NativeRuntimeInputPair<'a> {
    use culprit_plans::plan_compare::{NativeRuntimeInputPair, NativeRuntimeInputRelation};
    let relation = match plan::runtime_input_relation(a, b) {
        plan::NativeRuntimeInputRelation::Same => NativeRuntimeInputRelation::Same,
        plan::NativeRuntimeInputRelation::Different => NativeRuntimeInputRelation::Different,
        plan::NativeRuntimeInputRelation::Unavailable => NativeRuntimeInputRelation::Unavailable,
    };
    NativeRuntimeInputPair::from_native(a.0, b.0, relation)
}

impl StoredStatement<'_> {
    /// Preserve a malformed or ambiguous native plan as an unavailable view.
    /// Contradictory original proofs invalidate the read, even if XML parsing succeeded.
    pub fn parse_for_report(&self) -> Result<Option<MssqlPlan>> {
        match self.parse() {
            Ok(plan) => Ok(Some(plan)),
            Err(error) if error.detail == Some(ErrorDetail::Delivery(DeliveryProblem::Integrity)) => Err(error),
            Err(_) => Ok(None),
        }
    }

    pub fn parse(&self) -> Result<MssqlPlan> {
        let (context, statement) = self.statement();
        let (_, payload) = self.plan();
        let definition = self.definition();
        let (parameters, inputs, schema) = match definition {
            Definition::Cached(row) => {
                (row.module_parameters.as_ref(), row.relational_input_proof.as_ref(), &row.current_type_schema)
            }
            Definition::Retained(row) => {
                (row.module_parameters.as_ref(), row.relational_input_proof.as_ref(), &row.current_type_schema)
            }
        };
        let mut plan = parse_bound_definition_plan(context, parameters, statement, payload, inputs)?;
        if let Definition::Retained(row) = definition
            && let Some(proof) = &row.parameter_context_proof
        {
            plan.edit_portable(|plan| culprit_mssql_portable::plan::restore_parameter_context(plan, &proof.context))?;
        }
        set_current_type_schema(&mut plan, schema.clone().map(Box::new))?;
        if matches!(definition, Definition::Retained(_)) {
            clear_unrecorded_times(&mut plan)?;
        }
        Ok(plan)
    }
}

fn parse_bound_definition_plan(
    statement: &crate::plan_cache::runtime::CachedStatementContext,
    module_parameters: Option<&crate::plan_cache::definitions::MssqlModuleParameters>,
    statement_payload: &crate::plan_cache::definitions::MssqlCachedPayload,
    plan_payload: &culprit_model::plan::DefinitionPayload,
    proof: Option<&crate::plan_cache::definitions::MssqlRelationalInputProof>,
) -> Result<MssqlPlan> {
    let culprit_model::plan::DefinitionPayload::Available { text: xml, .. } = plan_payload else {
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

//! The native definition owner admits its own cache and retained statement
//! sources. Proofs require an identified member. A plan without proof can
//! still be decoded when the source has no original member authority.
use super::{
    MssqlCachedDefinition, MssqlParameterContextProof, MssqlRelationalInputBinding, MssqlRelationalInputProof,
    MssqlRetainedPlanDefinition, invalid, parameter_context::MSSQL_PARAMETER_CONTEXT_SCOPE_DOMAIN as PARAMETER_SCOPE,
    relational_input::MSSQL_RELATIONAL_INPUT_SCOPE_DOMAIN as INPUT_SCOPE,
};
use crate::facts::MssqlFact;
use culprit_model::{ObservationBounds, Result, locate_error, plan::facts::PlanParameterContext};
use culprit_mssql_portable::{
    capture::{MssqlDataset, MssqlQuestion},
    plan::MssqlCurrentTypeSchema,
};
use culprit_protocol::{
    CollectionTarget, DatasetFields, LocalResourceReadScope, NativeReadContext, SourcePartition,
    query_definitions::DefinitionSource,
};

type Dataset = DatasetFields<MssqlDataset>;
pub(crate) const CACHED: Dataset = crate::plan_capture::cache::CacheRead::Definitions.dataset();
pub(crate) const RETAINED: Dataset = crate::plan_capture::cache::CacheRead::RetainedPlans.dataset();

/// An open page has no end clock yet. The same proof is checked again after EOF.
pub struct DefinitionCapture<'a> {
    pub dataset: DatasetFields<MssqlDataset>,
    pub target: &'a CollectionTarget,
    pub partition: &'a SourcePartition,
    pub observed_from: &'a str,
    pub observed_until: Option<&'a str>,
    pub focus: Option<(MssqlQuestion, &'a NativeReadContext)>,
}

pub trait OriginalDefinitions: DefinitionSource {
    fn definition_capture(&self) -> Option<DefinitionCapture<'_>>;
}

impl DefinitionCapture<'_> {
    fn admits(&self, expected: Dataset) -> bool {
        self.dataset == expected
            && matches!(expected, CACHED | RETAINED)
            && self.target.engine() == crate::ID
            && self.target.database().is_some()
            && self.partition.is_valid_for(self.target)
            && match self.focus {
                None => true,
                Some((question, execution)) => {
                    expected
                        == match question {
                            MssqlQuestion::RelationalInputContext => RETAINED,
                            MssqlQuestion::StatementDefinitions => CACHED,
                            _ => return false,
                        }
                        && self.partition == &SourcePartition::Target
                        && execution.target == *self.target
                        && LocalResourceReadScope::from_context(execution).is_ok()
                }
            }
    }

    fn has_original_member(&self) -> bool {
        let partition = self.focus.map_or(self.partition, |(_, execution)| &execution.partition);
        matches!(partition, SourcePartition::InstanceLocal { .. }) && partition.is_qualified_for(self.target)
    }

    fn proof_scope(
        &self,
        source: &impl OriginalDefinitions,
        expected: Dataset,
        domain: &'static str,
    ) -> Result<String> {
        if !self.admits(expected) || !self.has_original_member() {
            return Err(locate_error!(invalid()));
        }
        source.scoped_definition(domain, &())
    }

    fn covers_schema(&self, schema: &MssqlCurrentTypeSchema) -> bool {
        schema.is_valid()
            && match self.observed_until {
                Some(until) => ObservationBounds::new(self.observed_from, until)
                    .is_some_and(|bounds| bounds.contains(&schema.observed_at)),
                None => ObservationBounds::new(self.observed_from, &schema.observed_at).is_some(),
            }
    }
}

pub(crate) fn require_source(source: &impl OriginalDefinitions, dataset: Dataset) -> Result<()> {
    source
        .definition_capture()
        .filter(|capture| capture.admits(dataset))
        .map(|_| ())
        .ok_or_else(|| culprit_model::Error::invalid(culprit_model::t!("collection.invalid_source")))
}

fn proof_scope(source: &impl OriginalDefinitions, expected: Dataset, domain: &'static str) -> Result<String> {
    source.definition_capture().ok_or_else(|| locate_error!(invalid()))?.proof_scope(source, expected, domain)
}

pub fn source_supports_relational_inputs(source: &impl OriginalDefinitions) -> bool {
    source.definition_capture().is_some_and(|capture| capture.proof_scope(source, capture.dataset, INPUT_SCOPE).is_ok())
}

pub fn source_supports_parameter_context(source: &impl OriginalDefinitions) -> bool {
    proof_scope(source, RETAINED, PARAMETER_SCOPE).is_ok()
}

pub fn bind_cached_relational_inputs(
    source: &impl OriginalDefinitions,
    definition: &MssqlCachedDefinition,
    bindings: Vec<MssqlRelationalInputBinding>,
) -> Result<MssqlRelationalInputProof> {
    MssqlRelationalInputProof::for_cached_scope(proof_scope(source, CACHED, INPUT_SCOPE)?, definition, bindings)
}

pub fn bind_retained_relational_inputs(
    source: &impl OriginalDefinitions,
    definition: &MssqlRetainedPlanDefinition,
    bindings: Vec<MssqlRelationalInputBinding>,
) -> Result<MssqlRelationalInputProof> {
    MssqlRelationalInputProof::for_retained_scope(proof_scope(source, RETAINED, INPUT_SCOPE)?, definition, bindings)
}

pub fn bind_retained_parameter_context(
    source: &impl OriginalDefinitions,
    definition: &MssqlRetainedPlanDefinition,
    context: PlanParameterContext,
) -> Result<MssqlParameterContextProof> {
    MssqlParameterContextProof::for_scope(proof_scope(source, RETAINED, PARAMETER_SCOPE)?, definition, context)
}

/// A native reader may not have had member authority. Preserve the plan
/// without scalar evidence in that case, and propagate any invalid content.
pub(crate) fn original_parameter_context(
    source: &impl OriginalDefinitions,
    definition: &MssqlRetainedPlanDefinition,
    context: PlanParameterContext,
) -> Result<Option<MssqlParameterContextProof>> {
    let Ok(scope) = proof_scope(source, RETAINED, PARAMETER_SCOPE) else { return Ok(None) };
    MssqlParameterContextProof::for_scope(scope, definition, context).map(Some)
}

pub fn cached_relational_inputs_match(
    proof: &MssqlRelationalInputProof,
    source: &impl OriginalDefinitions,
    definition: &MssqlCachedDefinition,
) -> bool {
    proof_scope(source, CACHED, INPUT_SCOPE).is_ok_and(|scope| scope == proof.source_scope)
        && proof.matches_cached_contents(definition)
}

pub fn retained_relational_inputs_match(
    proof: &MssqlRelationalInputProof,
    source: &impl OriginalDefinitions,
    definition: &MssqlRetainedPlanDefinition,
) -> bool {
    proof_scope(source, RETAINED, INPUT_SCOPE).is_ok_and(|scope| scope == proof.source_scope)
        && proof.matches_retained_contents(definition)
}

pub fn parameter_context_matches_source(
    proof: &MssqlParameterContextProof,
    source: &impl OriginalDefinitions,
    definition: &MssqlRetainedPlanDefinition,
) -> bool {
    proof_scope(source, RETAINED, PARAMETER_SCOPE).is_ok_and(|scope| scope == proof.source_scope)
        && proof.matches_contents(definition)
}

/// The row of a question about cached statements, if its proofs belong to the read that brought it.
pub fn cached_definition<'a, Request, Source, Row>(
    fact: &'a MssqlFact<Request, Source, Row>,
    source: &impl OriginalDefinitions,
) -> Option<&'a MssqlCachedDefinition> {
    let MssqlFact::MssqlCachedDefinition(definition) = fact else { return None };
    cached_plan_proofs_match(definition, source).then_some(definition)
}

/// The same for the kept plan of a request.
pub fn retained_plan<'a, Request, Source, Row>(
    fact: &'a MssqlFact<Request, Source, Row>,
    source: &impl OriginalDefinitions,
) -> Option<&'a MssqlRetainedPlanDefinition> {
    let MssqlFact::MssqlRetainedPlan(definition) = fact else { return None };
    retained_plan_proofs_match(definition, source).then_some(definition)
}

pub fn cached_plan_proofs_match(value: &MssqlCachedDefinition, source: &impl OriginalDefinitions) -> bool {
    value.relational_input_proof.as_ref().is_none_or(|proof| cached_relational_inputs_match(proof, source, value))
        && current_schema_matches_source(source, value.current_type_schema.as_ref(), CACHED)
}

pub fn retained_plan_proofs_match(value: &MssqlRetainedPlanDefinition, source: &impl OriginalDefinitions) -> bool {
    value.relational_input_proof.as_ref().is_none_or(|proof| retained_relational_inputs_match(proof, source, value))
        && value
            .parameter_context_proof
            .as_ref()
            .is_none_or(|proof| parameter_context_matches_source(proof, source, value))
        && current_schema_matches_source(source, value.current_type_schema.as_ref(), RETAINED)
}

fn current_schema_matches_source(
    source: &impl OriginalDefinitions,
    schema: Option<&MssqlCurrentTypeSchema>,
    expected: Dataset,
) -> bool {
    schema.is_none_or(|schema| {
        source.definition_capture().is_some_and(|capture| {
            capture.covers_schema(schema) && capture.proof_scope(source, expected, INPUT_SCOPE).is_ok()
        })
    })
}

//! Authenticate original cache plan evidence against the selected local capture.
use crate::{Result, telemetry::*};
use culprit_model::plan::facts::RelationalInputKind;
use culprit_mssql::{
    plan_cache::definitions::{MssqlCachedDefinition, MssqlRelationalInputBinding, MssqlRetainedPlanDefinition},
    plan_capture::{DefinitionRead, PlanInputOrigin},
};

pub fn cache_input_origin(source: &CollectionDescription) -> Option<PlanInputOrigin<'_>> {
    source_supports_relational_inputs(source)
        .then(|| PlanInputOrigin::OriginalCapture { target: &source.target, partition: &source.partition })
}
fn statement_identifies_inputs(sql: &DefinitionPayload, bindings: &[MssqlRelationalInputBinding]) -> bool {
    sql.is_available() || bindings.iter().all(|binding| binding.input.kind != RelationalInputKind::TableValuedParameter)
}

pub fn bind_cached_definition(
    original: DefinitionRead<MssqlCachedDefinition>,
    source: Option<&CollectionDescription>,
) -> Result<MssqlCachedDefinition> {
    let mut definition = original.definition;
    if let Some((source, bindings)) = source.zip(original.evidence.and_then(|e| e.relational_inputs))
        && definition.estimated_plan.payload.is_available()
        && statement_identifies_inputs(&definition.statement.payload, &bindings)
    {
        definition.relational_input_proof = Some(bind_cached_relational_inputs(source, &definition, bindings)?);
    }
    if !definition.is_valid() {
        return Err(culprit_mssql::row::invalid_data());
    }
    Ok(definition)
}

pub fn bind_retained_definition(
    original: DefinitionRead<MssqlRetainedPlanDefinition>,
    source: Option<&CollectionDescription>,
) -> Result<MssqlRetainedPlanDefinition> {
    let mut definition = original.definition;
    if let Some((source, evidence)) = source.zip(original.evidence)
        && definition.batch_plan.payload.is_available()
    {
        if let Some(bindings) = evidence.relational_inputs
            && statement_identifies_inputs(&definition.statement.payload, &bindings)
        {
            definition.relational_input_proof = Some(bind_retained_relational_inputs(source, &definition, bindings)?);
        }
        if let Some(context) = evidence.parameter_context
            && source_supports_parameter_context(source)
        {
            definition.parameter_context_proof = Some(bind_retained_parameter_context(source, &definition, context)?);
        }
    }
    if !definition.is_valid() {
        return Err(culprit_mssql::row::invalid_data());
    }
    Ok(definition)
}

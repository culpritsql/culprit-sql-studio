//! Authenticate the native parameter context against its original capture.
use super::binding::{definition_dataset, definition_scope};
use super::{
    CollectionDescription, CollectionStop, MssqlParameterContextProof, MssqlRetainedPlanDefinition, Result,
    SnapshotDataset,
};
use crate::plan_facts::PlanParameterContext;
use culprit_mssql::plan_cache::definitions::MSSQL_PARAMETER_CONTEXT_SCOPE_DOMAIN as SCOPE_DOMAIN;

pub fn source_supports_parameter_context(source: &CollectionDescription) -> bool {
    definition_dataset(source) == Some(SnapshotDataset::RetainedPlans) && definition_scope(source, SCOPE_DOMAIN).is_ok()
}

pub fn bind_retained_parameter_context(
    source: &CollectionDescription,
    definition: &MssqlRetainedPlanDefinition,
    context: PlanParameterContext,
) -> Result<MssqlParameterContextProof> {
    if definition_dataset(source) != Some(SnapshotDataset::RetainedPlans) {
        return Err(crate::locate_error!(CollectionStop::InvalidPage.error()));
    }
    MssqlParameterContextProof::for_scope(definition_scope(source, SCOPE_DOMAIN)?, definition, context)
}

pub fn parameter_context_matches_source(
    proof: &MssqlParameterContextProof,
    source: &CollectionDescription,
    definition: &MssqlRetainedPlanDefinition,
) -> bool {
    definition_dataset(source) == Some(SnapshotDataset::RetainedPlans)
        && definition_scope(source, SCOPE_DOMAIN).is_ok_and(|scope| scope == proof.source_scope)
        && proof.matches_contents(definition)
}

#[cfg(test)]
mod tests;

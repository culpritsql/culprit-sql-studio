//! Match native content bindings against the authenticated host collection.
use super::cached_definitions::binding::{definition_dataset, definition_scope};
use super::{CollectionDescription, Result, SnapshotDataset, parameter_context_matches_source};
use crate::telemetry::NativeDataset;
use crate::telemetry::{ObjectDefinitionFact, PagedCaptureHeader, SnapshotCaptureHeader, SourceObservation};
use culprit_model::ObservationBounds;
use culprit_mssql::plan_cache::definitions::MSSQL_RELATIONAL_INPUT_SCOPE_DOMAIN as SCOPE_DOMAIN;
use culprit_mssql::plan_cache::definitions::{MssqlCachedDefinition, MssqlRetainedPlanDefinition};
use culprit_mssql::plan_cache::definitions::{MssqlRelationalInputBinding, MssqlRelationalInputProof};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_mssql_portable::plan::MssqlCurrentTypeSchema;
use culprit_protocol::CollectionStop;

pub fn source_supports_relational_inputs(source: &CollectionDescription) -> bool {
    scope(source).is_ok()
}

pub fn bind_cached_relational_inputs(
    source: &CollectionDescription,
    definition: &MssqlCachedDefinition,
    bindings: Vec<MssqlRelationalInputBinding>,
) -> Result<MssqlRelationalInputProof> {
    if definition_dataset(source)
        != Some(SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CachedDefinitions)))
    {
        return Err(culprit_model::locate_error!(invalid()));
    }
    MssqlRelationalInputProof::for_cached_scope(scope(source)?, definition, bindings)
}

pub fn bind_retained_relational_inputs(
    source: &CollectionDescription,
    definition: &MssqlRetainedPlanDefinition,
    bindings: Vec<MssqlRelationalInputBinding>,
) -> Result<MssqlRelationalInputProof> {
    if definition_dataset(source) != Some(SnapshotDataset::RetainedPlans) {
        return Err(culprit_model::locate_error!(invalid()));
    }
    MssqlRelationalInputProof::for_retained_scope(scope(source)?, definition, bindings)
}

pub fn cached_relational_inputs_match(
    proof: &MssqlRelationalInputProof,
    source: &CollectionDescription,
    definition: &MssqlCachedDefinition,
) -> bool {
    definition_dataset(source) == Some(SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CachedDefinitions)))
        && scope(source).is_ok_and(|scope| scope == proof.source_scope)
        && proof.matches_cached_contents(definition)
}

pub fn retained_relational_inputs_match(
    proof: &MssqlRelationalInputProof,
    source: &CollectionDescription,
    definition: &MssqlRetainedPlanDefinition,
) -> bool {
    definition_dataset(source) == Some(SnapshotDataset::RetainedPlans)
        && scope(source).is_ok_and(|scope| scope == proof.source_scope)
        && proof.matches_retained_contents(definition)
}

impl ObjectDefinitionFact {
    pub fn native_plan_proofs_match(&self, source: &CollectionDescription) -> bool {
        match self {
            Self::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlCachedDefinition(value))) => {
                cached_plan_proofs_match(value, source)
            }
            Self::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlRetainedPlan(value))) => {
                retained_plan_proofs_match(value, source)
            }
            _ => true,
        }
    }
}

pub fn cached_plan_proofs_match(value: &MssqlCachedDefinition, source: &CollectionDescription) -> bool {
    value.relational_input_proof.as_ref().is_none_or(|proof| cached_relational_inputs_match(proof, source, value))
        && current_schema_matches_source(
            source,
            value.current_type_schema.as_ref(),
            SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CachedDefinitions)),
        )
}

pub fn retained_plan_proofs_match(value: &MssqlRetainedPlanDefinition, source: &CollectionDescription) -> bool {
    value.relational_input_proof.as_ref().is_none_or(|proof| retained_relational_inputs_match(proof, source, value))
        && value
            .parameter_context_proof
            .as_ref()
            .is_none_or(|proof| parameter_context_matches_source(proof, source, value))
        && current_schema_matches_source(source, value.current_type_schema.as_ref(), SnapshotDataset::RetainedPlans)
}

fn current_schema_matches_source(
    source: &CollectionDescription,
    schema: Option<&MssqlCurrentTypeSchema>,
    dataset: SnapshotDataset,
) -> bool {
    schema.is_none_or(|schema| {
        schema.is_valid()
            && definition_dataset(source) == Some(dataset)
            && source_supports_relational_inputs(source)
            && match &source.observation {
                SourceObservation::Snapshot { snapshot, header: None, scope: None }
                | SourceObservation::Snapshot {
                    snapshot,
                    header: Some(SnapshotCaptureHeader::SourceRead(_)),
                    scope: Some(_),
                } => ObservationBounds::new(&snapshot.observed_from, &snapshot.observed_until)
                    .is_some_and(|bounds| bounds.contains(&schema.observed_at)),
                SourceObservation::PagedSnapshot { snapshot, header: None, scope: None }
                | SourceObservation::PagedSnapshot {
                    snapshot,
                    header: Some(PagedCaptureHeader::SourceRead(_)),
                    scope: Some(_),
                } => {
                    // The stream has no final clock yet. Final capture replay checks the completion bounds again.
                    ObservationBounds::new(&snapshot.observed_from, &schema.observed_at).is_some()
                }
                _ => false,
            }
    })
}

fn scope(source: &CollectionDescription) -> Result<String> {
    definition_scope(source, SCOPE_DOMAIN)
}

fn invalid() -> culprit_model::error::Error {
    CollectionStop::InvalidPage.error()
}

#[cfg(test)]
mod tests;

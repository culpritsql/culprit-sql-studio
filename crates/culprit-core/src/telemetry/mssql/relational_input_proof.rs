//! Positive variable-input classifications retained before native plan privacy removes database namespaces.
#[cfg(feature = "telemetry")]
use super::cached_definitions::binding::{PayloadBinding, definition_dataset, definition_scope};
use super::*;
use crate::plan_facts::{RelationalInput, RelationalInputKind, RelationalInputProvenance};
#[cfg(feature = "telemetry")]
use crate::telemetry::MssqlDataset;
use serde::Deserializer;
use serde::de::{SeqAccess, Visitor};
use std::fmt;

pub const MAX_MSSQL_RELATIONAL_INPUT_BINDINGS: usize = 64;
pub const MAX_MSSQL_RELATIONAL_INPUT_PROOF_BYTES: usize = 8 * 1024;
#[cfg(feature = "telemetry")]
const SCOPE_DOMAIN: &str = "mssql-relational-input-scope-v1";
#[cfg(feature = "telemetry")]
mod execution;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct MssqlRelationalInputBinding {
    pub node_id: u32,
    pub input: RelationalInput,
}

/// This binds a source-owned classification, not an execution, counter lifetime, input cardinality or harm claim.
/// The original row receipt authenticates these facts; the hashes prevent substitution of its native inputs.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct MssqlRelationalInputProof {
    pub source_scope: String,
    pub input_sha256: String,
    #[serde(deserialize_with = "bindings")]
    pub bindings: Vec<MssqlRelationalInputBinding>,
}

impl MssqlRelationalInputProof {
    #[cfg(feature = "telemetry")]
    pub fn supports_source(source: &CollectionDescription) -> bool {
        scope(source).is_ok()
    }
    #[cfg(feature = "telemetry")]
    pub fn for_cached(
        source: &CollectionDescription,
        definition: &MssqlCachedDefinition,
        mut bindings: Vec<MssqlRelationalInputBinding>,
    ) -> Result<Self> {
        if !definition.is_valid() {
            return Err(crate::locate_error!(invalid()));
        }
        bindings.sort_by_key(|binding| binding.node_id);
        let source_scope = scope(source)?;
        let value = Self { input_sha256: cached_input(&source_scope, definition, &bindings)?, source_scope, bindings };
        if !value.matches_cached(source, definition) {
            return Err(crate::locate_error!(invalid()));
        }
        Ok(value)
    }

    #[cfg(feature = "telemetry")]
    pub fn for_retained(
        source: &CollectionDescription,
        definition: &MssqlRetainedPlanDefinition,
        mut bindings: Vec<MssqlRelationalInputBinding>,
    ) -> Result<Self> {
        if !definition.is_valid() {
            return Err(crate::locate_error!(invalid()));
        }
        bindings.sort_by_key(|binding| binding.node_id);
        let source_scope = scope(source)?;
        let value =
            Self { input_sha256: retained_input(&source_scope, definition, &bindings)?, source_scope, bindings };
        if !value.matches_retained(source, definition) {
            return Err(crate::locate_error!(invalid()));
        }
        Ok(value)
    }

    pub fn is_valid(&self) -> bool {
        valid_digest(&self.source_scope)
            && valid_digest(&self.input_sha256)
            && (1..=MAX_MSSQL_RELATIONAL_INPUT_BINDINGS).contains(&self.bindings.len())
            && self.bindings.windows(2).all(|pair| pair[0].node_id < pair[1].node_id)
            && self.bindings.iter().all(|binding| {
                binding.input.is_valid()
                    && matches!(
                        (binding.input.kind, binding.input.provenance),
                        (RelationalInputKind::TableValuedParameter, RelationalInputProvenance::NativeParameterMetadata)
                            | (RelationalInputKind::LocalTableVariable, RelationalInputProvenance::NativeDeclaration)
                    )
            })
            && crate::serialization::json_size(self, MAX_MSSQL_RELATIONAL_INPUT_PROOF_BYTES).is_ok()
    }

    #[cfg(feature = "telemetry")]
    pub fn matches_cached(&self, source: &CollectionDescription, definition: &MssqlCachedDefinition) -> bool {
        definition_dataset(source) == Some(SnapshotDataset::Mssql(MssqlDataset::CachedDefinitions))
            && scope(source).is_ok_and(|scope| scope == self.source_scope)
            && self.matches_cached_contents(definition)
    }

    #[cfg(feature = "telemetry")]
    pub fn matches_retained(&self, source: &CollectionDescription, definition: &MssqlRetainedPlanDefinition) -> bool {
        definition_dataset(source) == Some(SnapshotDataset::RetainedPlans)
            && scope(source).is_ok_and(|scope| scope == self.source_scope)
            && self.matches_retained_contents(definition)
    }

    #[cfg(feature = "telemetry")]
    pub(super) fn matches_cached_contents(&self, definition: &MssqlCachedDefinition) -> bool {
        self.inputs_available(&definition.statement, &definition.estimated_plan, definition.module_parameters.as_ref())
            && cached_input(&self.source_scope, definition, &self.bindings)
                .is_ok_and(|expected| expected == self.input_sha256)
    }

    #[cfg(feature = "telemetry")]
    pub(super) fn matches_retained_contents(&self, definition: &MssqlRetainedPlanDefinition) -> bool {
        self.inputs_available(&definition.statement, &definition.batch_plan, definition.module_parameters.as_ref())
            && retained_input(&self.source_scope, definition, &self.bindings)
                .is_ok_and(|expected| expected == self.input_sha256)
    }

    #[cfg(feature = "telemetry")]
    fn inputs_available(
        &self,
        statement: &MssqlCachedPayload,
        plan: &MssqlCachedPayload,
        parameters: Option<&MssqlModuleParameters>,
    ) -> bool {
        self.is_valid()
            && available_native(plan)
            && (self.bindings.iter().all(|binding| binding.input.kind != RelationalInputKind::TableValuedParameter)
                || available_native(statement)
                    && parameters.is_some_and(|parameters| !parameters.table_parameters.is_empty()))
    }
}

#[cfg(feature = "telemetry")]
impl ObjectDefinitionFact {
    pub fn native_plan_proofs_match(&self, source: &CollectionDescription) -> bool {
        match self {
            Self::EngineId(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlCachedDefinition(value))) => {
                value.native_plan_proofs_match(source)
            }
            Self::EngineId(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlRetainedPlan(value))) => {
                value.native_plan_proofs_match(source)
            }
            _ => true,
        }
    }
}

#[cfg(feature = "telemetry")]
impl MssqlCachedDefinition {
    pub fn native_plan_proofs_match(&self, source: &CollectionDescription) -> bool {
        self.relational_input_proof.as_ref().is_none_or(|proof| proof.matches_cached(source, self))
            && current_schema_matches_source(
                source,
                self.current_type_schema.as_ref(),
                SnapshotDataset::Mssql(MssqlDataset::CachedDefinitions),
            )
    }
}

#[cfg(feature = "telemetry")]
impl MssqlRetainedPlanDefinition {
    pub fn native_plan_proofs_match(&self, source: &CollectionDescription) -> bool {
        self.relational_input_proof.as_ref().is_none_or(|proof| proof.matches_retained(source, self))
            && self.parameter_context_proof.as_ref().is_none_or(|proof| proof.matches_retained(source, self))
            && current_schema_matches_source(source, self.current_type_schema.as_ref(), SnapshotDataset::RetainedPlans)
    }
}

#[cfg(feature = "telemetry")]
fn current_schema_matches_source(
    source: &CollectionDescription,
    schema: Option<&MssqlCurrentTypeSchema>,
    dataset: SnapshotDataset,
) -> bool {
    schema.is_none_or(|schema| {
        schema.is_valid()
            && definition_dataset(source) == Some(dataset)
            && MssqlRelationalInputProof::supports_source(source)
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

#[cfg(feature = "telemetry")]
fn scope(source: &CollectionDescription) -> Result<String> {
    definition_scope(source, SCOPE_DOMAIN)
}

#[cfg(feature = "telemetry")]
fn cached_input(
    scope: &str,
    value: &MssqlCachedDefinition,
    bindings: &[MssqlRelationalInputBinding],
) -> Result<String> {
    encoded_digest(&(
        "mssql-cached-relational-input-v1",
        scope,
        &value.context,
        &value.query_plan_hash,
        &value.module_parameters,
        PayloadBinding::from(&value.statement),
        PayloadBinding::from(&value.estimated_plan),
        bindings,
    ))
}
#[cfg(feature = "telemetry")]
fn retained_input(
    scope: &str,
    value: &MssqlRetainedPlanDefinition,
    bindings: &[MssqlRelationalInputBinding],
) -> Result<String> {
    encoded_digest(&(
        "mssql-retained-relational-input-v1",
        scope,
        &value.context,
        &value.module_parameters,
        PayloadBinding::from(&value.statement),
        PayloadBinding::from(&value.batch_plan),
        bindings,
    ))
}
#[cfg(feature = "telemetry")]
fn encoded_digest(value: &impl Serialize) -> Result<String> {
    serde_json::to_vec(value).map(|bytes| digest(&bytes)).map_err(|_| crate::locate_error!(invalid()))
}
#[cfg(feature = "telemetry")]
fn available_native(value: &MssqlCachedPayload) -> bool {
    value.is_valid()
        && value.payload.is_available()
        && value.source_utf16_bytes.as_deref().is_some_and(|bytes| bytes.parse::<u64>().is_ok_and(|bytes| bytes > 0))
        && value.native_sha256.is_some()
}
fn bindings<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Vec<MssqlRelationalInputBinding>, D::Error> {
    struct Bindings;
    impl<'de> Visitor<'de> for Bindings {
        type Value = Vec<MssqlRelationalInputBinding>;
        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("bounded native relational input bindings")
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut sequence: A) -> std::result::Result<Self::Value, A::Error> {
            let mut values = Vec::new();
            while let Some(value) = sequence.next_element()? {
                if values.len() == MAX_MSSQL_RELATIONAL_INPUT_BINDINGS {
                    return Err(serde::de::Error::custom("native relational input binding limit exceeded"));
                }
                values.push(value);
            }
            Ok(values)
        }
    }
    deserializer.deserialize_seq(Bindings)
}
#[cfg(feature = "telemetry")]
fn invalid() -> crate::Error {
    CollectionStop::InvalidPage.error()
}

#[cfg(all(test, feature = "telemetry"))]
mod tests;

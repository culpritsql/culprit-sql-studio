//! Native relational input content bindings and their wire limits.
use super::{binding::PayloadBinding, *};
use culprit_model::plan::{
    digest,
    facts::{RelationalInput, RelationalInputKind, RelationalInputProvenance},
};
use culprit_model::serialization::json_size;
use serde::{
    Deserializer,
    de::{SeqAccess, Visitor},
};
use std::fmt;
pub const MAX_MSSQL_RELATIONAL_INPUT_BINDINGS: usize = 64;
pub const MAX_MSSQL_RELATIONAL_INPUT_PROOF_BYTES: usize = 8 * 1024;
pub(super) const MSSQL_RELATIONAL_INPUT_SCOPE_DOMAIN: &str = "mssql-relational-input-scope-v1";

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct MssqlRelationalInputBinding {
    pub node_id: u32,
    pub input: RelationalInput,
}

/// This binds a source-owned classification, not an execution, counter lifetime, input cardinality or harm claim.
/// The original row receipt authenticates these facts; the hashes prevent substitution of its native inputs.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct MssqlRelationalInputProof {
    pub source_scope: String,
    pub input_sha256: String,
    #[serde(deserialize_with = "bindings")]
    pub bindings: Vec<MssqlRelationalInputBinding>,
}

impl MssqlRelationalInputProof {
    pub(super) fn for_cached_scope(
        source_scope: String,
        definition: &MssqlCachedDefinition,
        bindings: Vec<MssqlRelationalInputBinding>,
    ) -> Result<Self> {
        Self::bind(source_scope, bindings, definition.is_valid(), |scope, bindings| {
            cached_input(scope, definition, bindings)
        })
        .and_then(|proof| {
            if proof.matches_cached_contents(definition) {
                Ok(proof)
            } else {
                Err(culprit_model::locate_error!(invalid()))
            }
        })
    }

    pub(super) fn for_retained_scope(
        source_scope: String,
        definition: &MssqlRetainedPlanDefinition,
        bindings: Vec<MssqlRelationalInputBinding>,
    ) -> Result<Self> {
        Self::bind(source_scope, bindings, definition.is_valid(), |scope, bindings| {
            retained_input(scope, definition, bindings)
        })
        .and_then(|proof| {
            if proof.matches_retained_contents(definition) {
                Ok(proof)
            } else {
                Err(culprit_model::locate_error!(invalid()))
            }
        })
    }

    fn bind(
        source_scope: String,
        mut bindings: Vec<MssqlRelationalInputBinding>,
        definition_valid: bool,
        content_digest: impl FnOnce(&str, &[MssqlRelationalInputBinding]) -> Result<String>,
    ) -> Result<Self> {
        if !definition_valid {
            return Err(culprit_model::locate_error!(invalid()));
        }
        bindings.sort_by_key(|binding| binding.node_id);
        Ok(Self { input_sha256: content_digest(&source_scope, &bindings)?, source_scope, bindings })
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
            && json_size(self, MAX_MSSQL_RELATIONAL_INPUT_PROOF_BYTES).is_ok()
    }

    pub fn matches_cached_contents(&self, definition: &MssqlCachedDefinition) -> bool {
        self.inputs_available(&definition.statement, &definition.estimated_plan, definition.module_parameters.as_ref())
            && cached_input(&self.source_scope, definition, &self.bindings)
                .is_ok_and(|expected| expected == self.input_sha256)
    }

    pub fn matches_retained_contents(&self, definition: &MssqlRetainedPlanDefinition) -> bool {
        self.inputs_available(&definition.statement, &definition.batch_plan, definition.module_parameters.as_ref())
            && retained_input(&self.source_scope, definition, &self.bindings)
                .is_ok_and(|expected| expected == self.input_sha256)
    }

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
fn encoded_digest(value: &impl Serialize) -> Result<String> {
    serde_json::to_vec(value).map(|bytes| digest(&bytes)).map_err(|_| culprit_model::locate_error!(invalid()))
}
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

//! Source-owned catalog attributes and the measurements for the same object identity.
use super::CatalogExpression;
use crate::{
    MeasurementScope, NativeIdentity,
    ids::valid_evidence_key,
    native_counters::{NativeCounterSample, NativeCounterSet},
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// A catalog read either defines an object or measures that same object. The owner's dataset decides which.
#[derive(Clone, Debug)]
pub enum CatalogEvidence {
    Definition(Box<NativeCatalogDefinition>),
    Counters(Box<NativeCatalogCounters>),
}

impl CatalogEvidence {
    pub fn catalog(&self) -> &NativeCatalogDefinition {
        match self {
            Self::Definition(catalog) => catalog,
            Self::Counters(measured) => &measured.catalog,
        }
    }
}

/// Exact native catalog attributes. SQL is retained only in the inventoried expression fields.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct NativeCatalogDefinition {
    pub identity: NativeIdentity,
    pub object_type: String,
    pub properties: std::collections::BTreeMap<String, String>,
    pub definition: Option<CatalogExpression>,
    pub predicate: Option<CatalogExpression>,
    /// What the server digested of expressions that it doesn't hand out, by what they are. It tells two versions apart.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    #[ts(as = "Option<std::collections::BTreeMap<String, crate::OriginalDigest>>", optional)]
    pub digests: std::collections::BTreeMap<String, crate::OriginalDigest>,
}
impl NativeCatalogDefinition {
    /// Catalog measurements inherit their object's identity and type, including native qualifiers.
    pub fn measured(self, scope: MeasurementScope, counters: Vec<NativeCounterSample>) -> CatalogEvidence {
        let counters = NativeCounterSet {
            identity: self.identity.clone(),
            scope,
            counters,
            ratios: Vec::new(),
            ratio_gaps: Vec::new(),
            properties: std::collections::BTreeMap::from([("object_type".into(), self.object_type.clone())]),
        };
        CatalogEvidence::Counters(Box::new(NativeCatalogCounters { catalog: self, counters }))
    }

    pub fn key(&self) -> crate::Result<String> {
        self.identity.key()
    }
    pub fn is_valid(&self) -> bool {
        self.identity.is_valid()
            && valid_evidence_key(&self.object_type)
            && self.properties.len() <= 64
            && self.properties.iter().all(|(key, value)| valid_evidence_key(key) && value.len() <= 16 * 1024)
            && [&self.definition, &self.predicate].into_iter().flatten().all(|value| value.is_valid())
            && self.digests.len() <= 8
            && self
                .digests
                .iter()
                .all(|(covers, digest)| valid_evidence_key(covers) && (digest.is_md5() || digest.is_withheld()))
    }
    pub fn redact(&mut self, grammar: &crate::GrammarProfile) {
        for expression in [&mut self.definition, &mut self.predicate].into_iter().flatten() {
            expression.redact(grammar);
        }
    }
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct NativeCatalogCounters {
    pub catalog: NativeCatalogDefinition,
    pub counters: NativeCounterSet,
}
impl NativeCatalogCounters {
    pub fn is_valid(&self) -> bool {
        self.catalog.is_valid() && self.counters.is_valid() && self.catalog.identity == self.counters.identity
    }
}

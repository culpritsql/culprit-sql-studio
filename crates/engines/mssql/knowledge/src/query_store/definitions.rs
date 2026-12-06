//! Original Query Store identities and already-redacted payloads, before a host names their definitions.
use culprit_model::{
    NativePlanIdentity, NativeQueryIdentity,
    plan::DefinitionPayload,
    workload::{QueryVariantFamily, StatementOrigin},
};
use std::collections::BTreeMap;

pub struct StoredQuery {
    pub identity: NativeQueryIdentity,
    pub origin: StatementOrigin,
    pub monitoring_template_id: Option<String>,
    pub variant_family: Option<QueryVariantFamily>,
    pub context: BTreeMap<String, String>,
    pub context_available: bool,
    pub source_text_bytes: Option<usize>,
    pub sql: DefinitionPayload,
}

pub struct StoredPlan {
    pub identity: NativePlanIdentity,
    pub compatibility_level: u16,
    pub engine_version: String,
    pub source_text_bytes: Option<usize>,
    pub plan: DefinitionPayload,
}

pub enum StoredDefinition {
    Query(StoredQuery),
    Plan(StoredPlan),
}

pub enum ReferencedPlan {
    Identified(std::sync::Arc<NativePlanIdentity>),
    Missing(i64),
}

impl ReferencedPlan {
    pub fn is_valid(&self) -> bool {
        match self {
            Self::Missing(_) => true,
            Self::Identified(identity) => identity.is_valid(),
        }
    }
}

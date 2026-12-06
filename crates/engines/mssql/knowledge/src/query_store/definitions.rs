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

pub enum ReferencedPlan<'a> {
    Identified(&'a NativePlanIdentity),
    Missing(i64),
}

pub type DefinitionsPage = culprit_protocol::CollectionReadFields<StoredDefinition, String>;

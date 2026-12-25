//! Original Query Store identities and already-redacted payloads, before a host names their definitions.
use culprit_model::{
    NativePlanIdentity, NativeQueryIdentity,
    plan::DefinitionPayload,
    workload::{QueryVariantFamily, StatementOrigin},
};
use std::collections::BTreeMap;

pub mod binding;

/// The handle of one statement. sys.dm_exec_requests shows the same one while the statement runs.
pub const STATEMENT_HANDLE: &str = "statement_sql_handle";
/// Query Store records it only for a statement that uses temporary tables or table variables. It isn't the handle of a
/// statement, and it can't stand in for one.
pub const BATCH_HANDLE: &str = "batch_sql_handle";
/// The procedure, function or trigger that has the statement, with its schema. It's missing when the object is gone.
pub const OBJECT_NAME: &str = "object_name";

pub struct StoredQuery {
    pub identity: NativeQueryIdentity,
    pub origin: StatementOrigin,
    pub monitoring_template_id: Option<String>,
    pub variant_family: Option<QueryVariantFamily>,
    /// The handles and the name above, and the native settings that it was compiled with.
    pub context: BTreeMap<String, String>,
    pub context_available: bool,
    pub source_text_bytes: Option<usize>,
    pub sql: DefinitionPayload,
}

const COMPATIBILITY_LEVEL_PROPERTY: &str = "compatibility_level";

pub struct StoredPlan {
    pub identity: NativePlanIdentity,
    pub compatibility_level: u16,
    pub engine_version: String,
    pub source_text_bytes: Option<usize>,
    pub plan: DefinitionPayload,
}

impl StoredPlan {
    pub fn native_properties(&self) -> BTreeMap<String, String> {
        [(COMPATIBILITY_LEVEL_PROPERTY.into(), self.compatibility_level.to_string())].into()
    }
}

pub enum StoredDefinition {
    Query(StoredQuery),
    Plan(StoredPlan),
}

impl StoredDefinition {
    pub fn into_protocol_definition<
        S: culprit_protocol::source_observation::CollectionSource + culprit_protocol::query_definitions::DefinitionSource,
    >(
        self,
        source: &S,
    ) -> culprit_model::Result<
        std::result::Result<
            culprit_protocol::query_definitions::QueryDefinition,
            culprit_protocol::query_definitions::PlanDefinition,
        >,
    > {
        use culprit_protocol::query_definitions::{NativeDefinitionIdentity, PlanDefinition, QueryDefinition};
        Ok(match self {
            Self::Query(query) => Ok(QueryDefinition {
                id: query.identity.definition_id(source)?,
                identity: query.identity,
                origin: query.origin,
                monitoring_template_id: query.monitoring_template_id,
                variant_family: query.variant_family,
                context: query.context,
                context_available: query.context_available,
                source_text_bytes: query.source_text_bytes.map(|n| n.to_string()),
                sql: query.sql,
            }),
            Self::Plan(plan) => {
                let native_properties = plan.native_properties();
                Err(PlanDefinition {
                    id: plan.identity.definition_id(source)?,
                    query_definition_id: Some(plan.identity.query.definition_id(source)?),
                    identity: plan.identity,
                    engine_version: Some(plan.engine_version),
                    native_properties,
                    source_text_bytes: plan.source_text_bytes.map(|n| n.to_string()),
                    plan: plan.plan,
                })
            }
        })
    }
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

    pub fn statement_references<
        S: culprit_protocol::source_observation::CollectionSource + culprit_protocol::query_definitions::DefinitionSource,
    >(
        self,
        source: &S,
    ) -> culprit_model::Result<culprit_model::runtime_measurement::StatementReferences> {
        use culprit_model::NativeIdentity;
        use culprit_model::runtime_measurement::{NativeDefinitionReference, StatementReferences};
        use culprit_protocol::query_definitions::NativeDefinitionIdentity;
        match self {
            Self::Missing(id) => Ok(StatementReferences {
                query: None,
                plan: Some(NativeDefinitionReference {
                    native: NativeIdentity::new(id.to_string()),
                    definition_id: None,
                }),
            }),
            Self::Identified(identity) => Ok(StatementReferences {
                query: Some(NativeDefinitionReference {
                    native: identity.query.native(),
                    definition_id: Some(identity.query.definition_id(source)?),
                }),
                plan: Some(NativeDefinitionReference {
                    native: identity.native(),
                    definition_id: Some(identity.definition_id(source)?),
                }),
            }),
        }
    }
}

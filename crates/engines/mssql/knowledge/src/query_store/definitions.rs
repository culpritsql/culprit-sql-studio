//! Original Query Store identities and already-redacted payloads, before a host names their definitions.
use culprit_model::{
    NativePlanIdentity, NativeQueryIdentity, NativeValue,
    plan::{DefinitionPayload, PayloadUnavailable},
    workload::{QueryVariantFamily, StatementOrigin},
};
use std::collections::BTreeMap;

pub mod binding;

/// The handle of one statement. sys.dm_exec_requests shows the same one while the statement runs.
pub const STATEMENT_HANDLE: &str = "statement_sql_handle";
/// Query Store records it only for a statement that uses temporary tables or table variables. It isn't the handle of a
/// statement, and it can't stand in for one.
pub const BATCH_HANDLE: &str = "batch_sql_handle";
/// The procedure, function or trigger that has the statement, with its schema. It's missing when the object is gone, and
/// when the login may not see it.
pub const OBJECT_NAME: &str = "object_name";
/// The command that shows the name to a login with the right. It's there only when this login may not see the name.
pub const OBJECT_LOOKUP: &str = "object_lookup";
/// The right that the command needs.
pub const LOOKUP_RIGHT: &str = "object_lookup_right";

pub struct StoredQuery {
    pub identity: NativeQueryIdentity,
    pub origin: StatementOrigin,
    pub monitoring_template_id: Option<String>,
    pub variant_family: Option<QueryVariantFamily>,
    /// The handles and the name above, and the native settings that it was compiled with.
    pub context: BTreeMap<String, NativeValue>,
    pub context_available: bool,
    pub source_text_bytes: Option<usize>,
    pub sql: DefinitionPayload,
}

const COMPATIBILITY_LEVEL_PROPERTY: &str = "compatibility_level";

pub struct StoredPlan {
    pub identity: NativePlanIdentity,
    /// `None` for a plan that Query Store removed after the counters had named it.
    pub compiled_with: Option<CompiledWith>,
    pub source_text_bytes: Option<usize>,
    pub plan: DefinitionPayload,
}

pub struct CompiledWith {
    pub engine_version: String,
    pub compatibility_level: u16,
}

impl CompiledWith {
    fn native_properties(&self) -> BTreeMap<String, String> {
        [(COMPATIBILITY_LEVEL_PROPERTY.into(), self.compatibility_level.to_string())].into()
    }
}

const REMOVED: DefinitionPayload = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing };

pub enum StoredDefinition {
    Query(StoredQuery),
    Plan(StoredPlan),
}

impl StoredDefinition {
    /// Query Store removes plans and queries while it is read. The counters have named this one, so the hour keeps its
    /// work under that name, and says that the text is missing.
    pub(crate) fn removed_query(identity: NativeQueryIdentity) -> Self {
        Self::Query(StoredQuery {
            identity,
            origin: StatementOrigin::Unknown,
            monitoring_template_id: None,
            variant_family: None,
            context: BTreeMap::new(),
            context_available: false,
            source_text_bytes: None,
            sql: REMOVED,
        })
    }

    /// The same for a plan.
    pub(crate) fn removed_plan(identity: NativePlanIdentity) -> Self {
        Self::Plan(StoredPlan { identity, compiled_with: None, source_text_bytes: None, plan: REMOVED })
    }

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
                let native_properties =
                    plan.compiled_with.as_ref().map(CompiledWith::native_properties).unwrap_or_default();
                Err(PlanDefinition {
                    id: plan.identity.definition_id(source)?,
                    query_definition_id: Some(plan.identity.query.definition_id(source)?),
                    identity: plan.identity,
                    engine_version: plan.compiled_with.map(|compiled| compiled.engine_version),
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

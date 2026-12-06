//! Scope the original Query Store identities and their redacted definitions to the recorded source.
use crate::{Result, telemetry::*};
use culprit_mssql::query_store::definitions::{DefinitionsPage, ReferencedPlan, StoredDefinition};
pub fn bind_query_store_reference(
    plan: ReferencedPlan<'_>,
    source: &CollectionDescription,
) -> Result<StatementReferences> {
    match plan {
        ReferencedPlan::Missing(id) => Ok(StatementReferences {
            query: None,
            plan: Some(NativeDefinitionReference { native: NativeIdentity::new(id.to_string()), definition_id: None }),
        }),
        ReferencedPlan::Identified(identity) => Ok(StatementReferences {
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
pub fn bind_query_store_definitions(page: DefinitionsPage, source: &CollectionDescription) -> Result<CollectionRead> {
    match page {
        DefinitionsPage::Stopped(reason) => Ok(CollectionRead::Stopped(reason)),
        DefinitionsPage::Page { records, next_cursor } => {
            let records =
                records.into_iter().map(|original| bind_definition(original, source)).collect::<Result<_>>()?;
            Ok(CollectionRead::Page { records, next_cursor })
        }
    }
}
fn bind_definition(original: StoredDefinition, source: &CollectionDescription) -> Result<TelemetryRecord> {
    Ok(match original {
        StoredDefinition::Query(query) => TelemetryRecord::QueryDefinition(QueryDefinition {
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
        StoredDefinition::Plan(plan) => TelemetryRecord::PlanDefinition(PlanDefinition {
            id: plan.identity.definition_id(source)?,
            query_definition_id: Some(plan.identity.query.definition_id(source)?),
            identity: plan.identity,
            engine_version: Some(plan.engine_version),
            native_properties: [("compatibility_level".into(), plan.compatibility_level.to_string())].into(),
            source_text_bytes: plan.source_text_bytes.map(|n| n.to_string()),
            plan: plan.plan,
        }),
    })
}

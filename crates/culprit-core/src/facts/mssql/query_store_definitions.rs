//! Scope the original Query Store identities and their redacted definitions to the recorded source.

use crate::telemetry::*;
use culprit_model::error::Result;
use culprit_model::{
    error_detail::CollectionStop,
    identity::NativeIdentity,
    runtime_measurement::{NativeDefinitionReference, StatementReferences},
};
use culprit_mssql::query_store::{
    definitions::{ReferencedPlan, StoredDefinition},
    history::{HistoryPage, HistoryRow},
};
use culprit_protocol::query_definitions::{NativeDefinitionIdentity, PlanDefinition, QueryDefinition};

pub(super) fn bind_query_store_page(page: HistoryPage, source: &CollectionDescription) -> Result<CollectionRead> {
    let (records, next_cursor) = match page {
        HistoryPage::Stopped(reason) => return Ok(CollectionRead::Stopped(reason)),
        HistoryPage::Page { records, next_cursor } => (records, next_cursor),
    };
    let mut bound = Vec::with_capacity(records.len());
    for row in records {
        let record = match row {
            HistoryRow::Definition(definition) => bind_definition(definition, source)?,
            HistoryRow::Fragment { mut measurement, referent } => {
                let key = measurement.key_mut();
                key.references = bind_reference(referent, source)?;
                if !source.accepts_measurement(key) {
                    return Ok(CollectionRead::Stopped(CollectionStop::SourceChanged));
                }
                if !measurement.is_valid() {
                    return Err(culprit_mssql::row::invalid_data());
                }
                measurement.into()
            }
        };
        bound.push(record);
    }
    Ok(CollectionRead::Page { records: bound, next_cursor })
}

fn bind_reference(plan: ReferencedPlan, source: &CollectionDescription) -> Result<StatementReferences> {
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
        StoredDefinition::Plan(plan) => {
            let native_properties = plan.native_properties();
            TelemetryRecord::PlanDefinition(PlanDefinition {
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

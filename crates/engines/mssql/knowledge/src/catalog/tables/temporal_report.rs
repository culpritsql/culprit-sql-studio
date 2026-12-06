//! Persisted same-table settings, separate from measured cleanup, retained rows and parent ownership.
use super::MssqlTableTemporalConfiguration;
use crate::catalog::MssqlCatalogAvailability;
use culprit_model::{
    Result, SourceOutcome, SourceState, catalog_key, format,
    i18n::{CatalogKey, catalog_key_text},
    locate_error, t,
};
use culprit_protocol::CollectionStop;
use serde::{Deserialize, Serialize};
use ts_rs::TS;
#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct TableTemporalField {
    pub key: String,
    pub label: String,
    pub text: String,
    pub availability: MssqlCatalogAvailability,
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct TableTemporalEntry {
    pub schema: String,
    pub table: String,
    pub observation_key: Option<String>,
    pub fields: Vec<TableTemporalField>,
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct TableTemporalReport {
    pub title: String,
    pub summary: String,
    pub source_state: Option<SourceState>,
    pub source_reason: Option<String>,
    pub observed_from: Option<String>,
    pub observed_until: Option<String>,
    pub native_rows: Option<u32>,
    pub observed_rows: u32,
    pub read_complete: Option<bool>,
    pub qualification: String,
    pub entries: Vec<TableTemporalEntry>,
    pub limitations: Vec<String>,
}

pub fn entry(
    schema: &str,
    table: &str,
    observation_key: Option<String>,
    configuration: &MssqlTableTemporalConfiguration,
) -> Result<TableTemporalEntry> {
    Ok(TableTemporalEntry {
        schema: schema.into(),
        table: table.into(),
        observation_key,
        fields: configuration_fields(configuration)?,
    })
}

/// Format already supplied native catalog values. This grants no source, scope, owner or capture authority.
/// Both current-snapshot and authenticated-original entries call this same interpretation.
pub fn configuration_fields(configuration: &MssqlTableTemporalConfiguration) -> Result<Vec<TableTemporalField>> {
    if !configuration.is_valid() {
        return Err(locate_error!(invalid()));
    }
    Ok(vec![
        field(
            catalog_key!("view.table_temporal.field.type"),
            configuration.temporal_type_availability,
            configuration.temporal_type.map(|value| format::digits(value.to_string())),
        ),
        field(
            catalog_key!("view.table_temporal.field.type_desc"),
            configuration.temporal_type_desc_availability,
            configuration.temporal_type_desc.clone(),
        ),
        field(
            catalog_key!("view.table_temporal.field.history_id"),
            configuration.history_table_id_availability,
            configuration.history_table_id.map(|value| format::digits(value.to_string())),
        ),
        field(
            catalog_key!("view.table_temporal.field.retention_period"),
            configuration.history_retention_period_availability,
            configuration.history_retention_period.map(|value| format::digits(value.to_string())),
        ),
        field(
            catalog_key!("view.table_temporal.field.retention_unit"),
            configuration.history_retention_period_unit_availability,
            configuration.history_retention_period_unit.map(|value| format::digits(value.to_string())),
        ),
        field(
            catalog_key!("view.table_temporal.field.retention_unit_desc"),
            configuration.history_retention_period_unit_desc_availability,
            configuration.history_retention_period_unit_desc.clone(),
        ),
    ])
}
fn field(key: CatalogKey<'_>, availability: MssqlCatalogAvailability, value: Option<String>) -> TableTemporalField {
    let text = match availability {
        MssqlCatalogAvailability::Available => value.unwrap_or_else(|| t!("view.table_temporal.native_null")),
        MssqlCatalogAvailability::Unsupported => t!("view.table_temporal.unsupported"),
        MssqlCatalogAvailability::PermissionDenied => t!("view.table_temporal.denied"),
        MssqlCatalogAvailability::Unknown => t!("view.table_temporal.unknown"),
    };
    TableTemporalField {
        key: catalog_key_text(key).into(),
        label: culprit_model::i18n::t(key, &[]),
        text,
        availability,
    }
}
pub fn report(
    entries: Vec<TableTemporalEntry>,
    source: Option<&SourceOutcome>,
    original: Option<super::TableCatalogOriginal<'_>>,
) -> TableTemporalReport {
    let read_complete = original.as_ref().map(|original| original.read_complete);
    let mut limitations = vec![t!("view.table_temporal.limit.history")];
    if source.is_none() {
        limitations.push(t!("view.table_catalog.unknown_source"));
    }
    if source.is_some_and(|source| source.state == SourceState::Partial) {
        limitations.push(t!("view.table_catalog.partial"));
    }
    if read_complete == Some(false) {
        limitations.push(t!("view.table_temporal.limit.read"));
    }
    TableTemporalReport {
        title: t!("view.table_temporal.title"),
        summary: t!("view.table_temporal.summary", count = entries.len()),
        source_state: source.map(|source| source.state),
        source_reason: source.and_then(|source| source.reason_text().map(str::to_owned)),
        observed_from: original.as_ref().map(|original| original.context.observed_from.clone()),
        observed_until: original.as_ref().map(|original| original.context.observed_until.clone()),
        native_rows: original.map(|original| original.native_rows),
        observed_rows: entries.len() as u32,
        read_complete,
        qualification: t!("view.table_temporal.qualification"),
        entries,
        limitations,
    }
}
fn invalid() -> culprit_model::Error {
    CollectionStop::InvalidPage.error()
}

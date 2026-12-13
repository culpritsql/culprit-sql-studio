//! Informational catalog details, separate from full-text query outcomes and population progress.
use super::{MssqlFullTextChangeTracking, MssqlTableFullText};
use crate::catalog::MssqlCatalogAvailability;
use culprit_model::{Metric, Result, SourceOutcome, SourceState, catalog_key, format, locate_error, t};
use culprit_protocol::CollectionStop;

pub use culprit_mssql_portable::reports::catalog::{TableFullTextEntry, TableFullTextReport};

pub const REPORT_TITLE: culprit_check_kit::sections::SectionTitle =
    culprit_check_kit::sections::SectionTitle::new(culprit_model::catalog_key!("view.table_full_text.title"));

pub fn entry(
    schema: &str,
    table: &str,
    observation_key: Option<String>,
    state: &MssqlTableFullText,
) -> Result<TableFullTextEntry> {
    if !state.is_valid() {
        return Err(locate_error!(invalid()));
    }
    let summary = match state.availability {
        MssqlCatalogAvailability::Unsupported => t!("view.table_full_text.unsupported"),
        MssqlCatalogAvailability::PermissionDenied => t!("view.table_full_text.denied"),
        MssqlCatalogAvailability::Unknown => t!("view.table_full_text.unknown"),
        MssqlCatalogAvailability::Available if state.index.is_some() => t!("view.table_full_text.present"),
        MssqlCatalogAvailability::Available => t!("view.table_full_text.absent"),
    };
    let metrics = match &state.index {
        None => vec![],
        Some(index) => vec![
            Metric::said_text(catalog_key!("view.table_full_text.field.enabled"), flag(index.enabled)),
            Metric::said_text(
                catalog_key!("view.table_full_text.field.tracking"),
                match index.change_tracking {
                    Some(MssqlFullTextChangeTracking::Manual) => t!("view.table_full_text.tracking.manual"),
                    Some(MssqlFullTextChangeTracking::Automatic) => t!("view.table_full_text.tracking.automatic"),
                    Some(MssqlFullTextChangeTracking::Off) => t!("view.table_full_text.tracking.off"),
                    None => t!("view.database_properties.unknown"),
                },
            ),
            Metric::said_text(catalog_key!("view.table_full_text.field.last_crawl"), flag(index.last_crawl_completed)),
        ],
    };
    Ok(TableFullTextEntry {
        schema: schema.into(),
        table: table.into(),
        observation_key,
        summary,
        metrics,
        qualification: t!("view.table_full_text.limit.catalog"),
        verify: t!("view.table_full_text.verify"),
    })
}

fn flag(value: Option<bool>) -> String {
    match value {
        Some(true) => t!("view.storage.yes"),
        Some(false) => t!("view.storage.no"),
        None => t!("view.database_properties.unknown"),
    }
}

pub fn report(
    entries: Vec<TableFullTextEntry>,
    source: Option<&SourceOutcome>,
    original: Option<super::TableCatalogOriginal<'_>>,
) -> TableFullTextReport {
    let read_complete = original.as_ref().map(|original| original.read_complete);
    let mut limitations = vec![];
    if source.is_none() {
        limitations.push(t!("view.table_full_text.limit.source_unknown"));
    }
    if source.is_some_and(|source| source.state == SourceState::Partial) {
        limitations.push(t!("view.table_full_text.limit.partial"));
    }
    if read_complete == Some(false) {
        limitations.push(t!("view.table_full_text.limit.read"));
    }
    TableFullTextReport {
        title: REPORT_TITLE.display(),
        summary: t!("view.table_full_text.summary", count = format::digits(entries.len().to_string())),
        source_state: source.map(|source| source.state),
        source_reason: source.and_then(|source| {
            source.report_reason().or_else(|| {
                (source.state == SourceState::Unavailable)
                    .then(|| culprit_model::message!("view.table_full_text.source.unavailable").into())
            })
        }),
        observed_from: original.as_ref().map(|original| original.context.observed_from.clone()),
        observed_until: original.as_ref().map(|original| original.context.observed_until.clone()),
        native_rows: original.map(|original| original.native_rows),
        observed_rows: entries.len() as u32,
        read_complete,
        entries,
        limitations,
    }
}
fn invalid() -> culprit_model::Error {
    CollectionStop::InvalidPage.error()
}

//! Scope the original Query Store identities and their redacted definitions to the recorded source.

use crate::mssql::telemetry::*;
use culprit_model::error::Result;
use culprit_model::error_detail::CollectionStop;
use culprit_mssql::query_store::history::{HistoryPage, HistoryRow};

pub(super) fn bind_query_store_page(page: HistoryPage, source: &CollectionDescription) -> Result<CollectionRead> {
    let (records, next_cursor) = match page {
        HistoryPage::Stopped(reason) => return Ok(CollectionRead::Stopped(reason)),
        HistoryPage::Page { records, next_cursor } => (records, next_cursor),
    };
    let mut bound = Vec::with_capacity(records.len());
    for row in records {
        let record = match row {
            HistoryRow::Definition(definition) => match definition.into_protocol_definition(source)? {
                Ok(query) => TelemetryRecord::QueryDefinition(query),
                Err(plan) => TelemetryRecord::PlanDefinition(plan),
            },
            HistoryRow::Fragment { mut measurement, referent } => {
                let key = measurement.key_mut();
                key.references = referent.statement_references(source)?;
                if !source.accepts_measurement(key) {
                    return Ok(CollectionRead::Stopped(CollectionStop::SourceChanged));
                }
                if !measurement.is_valid() {
                    return Err(culprit_mssql::row::invalid_data());
                }
                crate::mssql::bind_fragment(measurement)
            }
        };
        bound.push(record);
    }
    Ok(CollectionRead::Page { records: bound, next_cursor })
}

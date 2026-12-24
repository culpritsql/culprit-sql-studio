//! Bind Query Store runtime-fragment captures to the owner's pure interpreter.

use crate::{query_runtime_report::QueryRuntimeFragmentReport, telemetry::*};
use culprit_model::error_detail::CollectionStop;
use culprit_model::{Result, locate_error};
use culprit_mssql::query_store::runtime_fragments as owner;
use culprit_protocol::TelemetryStream;

pub fn explain(read: &CapturedQueryHistoryRead) -> Result<QueryRuntimeFragmentReport> {
    let original = super::query_history::bind(read, TelemetryStream::QueryRuntime)?;
    let rows = read.rows.iter().map(|row| {
        let value = row.fragment.runtime().ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))?;
        Ok((&row.reference, value))
    });
    owner::render(original, rows)
}

#[cfg(test)]
mod tests;

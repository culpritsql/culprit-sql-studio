//! Bind Query Store wait-fragment captures to the owner's pure interpreter.

use crate::{query_wait_report::QueryWaitFragmentReport, telemetry::*};
use culprit_model::error_detail::CollectionStop;
use culprit_model::{Result, locate_error};
use culprit_mssql::query_store::wait_fragments as owner;
use culprit_protocol::TelemetryStream;

pub fn explain(read: &CapturedQueryHistoryRead) -> Result<QueryWaitFragmentReport> {
    let original = super::query_history::bind(read, TelemetryStream::QueryWaits)?;
    let rows = read.rows.iter().map(|row| {
        let value = row.fragment.wait().ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))?;
        Ok((&row.reference, value))
    });
    let capture = read
        .description
        .query_history()
        .and_then(|history| history.waits.as_ref())
        .map(|semantics| (semantics.capture, semantics.coverage));
    owner::render(original, rows, capture)
}

#[cfg(test)]
mod tests;

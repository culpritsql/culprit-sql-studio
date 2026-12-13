//! Bind Query Store runtime-fragment captures to the owner's pure interpreter.

use crate::{SnapshotDraft as Snapshot, query_runtime_report::QueryRuntimeFragmentReport, telemetry::*};
use culprit_model::error_detail::CollectionStop;
use culprit_model::{Result, locate_error};
use culprit_mssql::query_store::runtime_fragments as owner;
use culprit_protocol::TelemetryStream;

/// The scan and saved-report readers expose the same failure when an original cannot be replayed.
pub fn invalid_original() -> QueryRuntimeFragmentReport {
    owner::unavailable(&culprit_model::message!("view.runtime_fragments.invalid"))
}

pub fn explain_recorded(original: &RecordedQueryHistoryRead) -> Result<QueryRuntimeFragmentReport> {
    match original {
        RecordedQueryHistoryRead::Captured { read } => explain(read),
        RecordedQueryHistoryRead::Unavailable { reason } => Ok(owner::unavailable(reason)),
    }
}

pub fn explain_snapshot(snapshot: &Snapshot) -> Result<Option<QueryRuntimeFragmentReport>> {
    crate::facts::mssql::runtime_fragments(snapshot).map(explain_recorded).transpose()
}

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

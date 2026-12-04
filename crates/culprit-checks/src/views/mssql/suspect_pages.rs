//! One informational interpretation for scan facts and independently authenticated native originals.
use culprit_core::{
    Result, SnapshotDraft as Snapshot, SourceState, SuspectPageHistoryReport, locate_error, telemetry::*,
};

pub fn explain_snapshot(snapshot: &Snapshot) -> Result<Option<SuspectPageHistoryReport>> {
    if let Some(read) = culprit_core::facts::mssql::suspect_pages(snapshot) {
        if snapshot.server.engine != culprit_core::engine_ids::MSSQL
            || read.target.database().is_none_or(|database| database.database != snapshot.server.database)
            || (read.observation.is_some()
                && snapshot.sources.iter().any(|source| {
                    source.source == culprit_core::source_id::SUSPECT_PAGES && source.state == SourceState::Unavailable
                }))
        {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        }
        return explain(read).map(Some);
    }
    // Archive coverage lists missing sources across engines.
    if snapshot.server.engine != culprit_core::engine_ids::MSSQL {
        return Ok(None);
    }
    let Some(source) = snapshot.sources.iter().find(|source| source.source == culprit_core::source_id::SUSPECT_PAGES)
    else {
        return Ok(None);
    };
    SuspectPageHistoryReport::coverage_only(source).map(Some)
}

pub fn explain_captured(read: &CapturedOperationalRead) -> Result<SuspectPageHistoryReport> {
    SuspectPageHistoryReport::from_captured(read)
}

pub fn explain(read: &SuspectPageHistoryRead) -> Result<SuspectPageHistoryReport> {
    SuspectPageHistoryReport::from_scan(read)
}

#[cfg(test)]
mod tests;

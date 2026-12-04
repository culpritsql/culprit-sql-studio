//! Select a settled scan read or its recorded coverage.
use culprit_core::{GenericSection, SnapshotDraft as Snapshot, SourceState, reports::suspect_pages, telemetry::*};
use culprit_model::{Result, locate_error};

pub fn explain_snapshot(snapshot: &Snapshot) -> Result<Option<GenericSection>> {
    let coverage = snapshot.sources.iter().find(|source| source.source == suspect_pages::SECTION_ID);
    if let Some(read) = snapshot.mssql_suspect_pages() {
        if !read.rows.is_empty() && coverage.is_some_and(|source| source.state == SourceState::Unavailable) {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        }
        return suspect_pages::from_scan(snapshot, read).map(Some);
    }
    if snapshot.server.engine != culprit_core::engine_ids::MSSQL {
        return Ok(None);
    }
    coverage.map(|source| suspect_pages::coverage_only(snapshot, source)).transpose()
}

#[cfg(test)]
mod tests;

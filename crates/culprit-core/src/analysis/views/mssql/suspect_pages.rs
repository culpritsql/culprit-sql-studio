//! Select a settled scan read or its recorded coverage.

use crate::SnapshotDraft as Snapshot;
use culprit_model::error_detail::CollectionStop;
use culprit_model::{GenericSection, coverage::SourceState};
use culprit_model::{Result, SectionProvenance, UtcInstant, locate_error};
use culprit_mssql::suspect_pages;

pub fn explain_snapshot(snapshot: &Snapshot) -> Result<Option<GenericSection>> {
    let coverage = snapshot.sources.iter().find(|source| source.source == suspect_pages::SOURCE);
    if let Some(read) = snapshot.mssql_suspect_pages() {
        if !read.rows.is_empty() && coverage.is_some_and(|source| source.state == SourceState::Unavailable) {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        }
        return suspect_pages::from_scan(scan_provenance(snapshot)?, &snapshot.server.database, read).map(Some);
    }
    if snapshot.server.engine != culprit_portable_roster::engine_ids::MSSQL {
        return Ok(None);
    }
    coverage.map(|source| suspect_pages::coverage_only(scan_provenance(snapshot)?, source)).transpose()
}

fn scan_provenance(snapshot: &Snapshot) -> Result<SectionProvenance> {
    Ok(SectionProvenance {
        engine: snapshot.server.engine.clone(),
        scan_id: Some(snapshot.id.clone()),
        database: snapshot.identity.clone(),
        taken_at: UtcInstant::parse(&snapshot.taken_at)?,
    })
}

#[cfg(test)]
mod tests;

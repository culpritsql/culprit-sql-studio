//! Public section from a settled scan or authenticated original, using the owner's one interpretation.
use crate::facts::mssql::read_contract;
use crate::{Result, SnapshotDraft as Snapshot, SourceOutcome, telemetry::CollectionStop};
use culprit_model::{GenericSection, SectionProvenance, UtcInstant};
use culprit_mssql::suspect_pages::{READ, SuspectPagesRead, SuspectPagesScope, build_section};
use culprit_protocol::ObservationFrame;

pub const SECTION_ID: &str = READ.source.name;

pub fn from_scan(snapshot: &Snapshot, read: &SuspectPagesRead) -> Result<GenericSection> {
    let identity = snapshot.identity.as_ref().map(read_contract::database);
    if snapshot.server.engine != crate::engine_ids::MSSQL
        || !matches!(&read.description.scope, SuspectPagesScope::Scan { .. })
        || read.description.target.database().is_none_or(|database| {
            database.database != snapshot.server.database
                || identity.as_ref().is_some_and(|identity| database != identity)
        })
    {
        return Err(CollectionStop::InvalidPage.error());
    }
    word_read(read, scan_provenance(snapshot)?)
}

pub fn from_retained(read: &SuspectPagesRead) -> Result<GenericSection> {
    if !matches!(&read.description.scope, SuspectPagesScope::Selected { .. }) {
        return Err(CollectionStop::InvalidPage.error());
    }
    let ObservationFrame::Snapshot { observed_until, .. } = &read.description.observation else {
        return Err(CollectionStop::InvalidPage.error());
    };
    let origin = SectionProvenance {
        engine: read.description.target.engine(),
        scan_id: None,
        database: read.description.target.database().cloned(),
        taken_at: observed_until.clone(),
    };
    word_read(read, origin)
}

pub fn coverage_only(snapshot: &Snapshot, source: &SourceOutcome) -> Result<GenericSection> {
    if snapshot.server.engine != crate::engine_ids::MSSQL || source.source != SECTION_ID {
        return Err(CollectionStop::InvalidPage.error());
    }
    let mut coverage = culprit_model::Coverage::default();
    let state = read_contract::state(source.state);
    if let Some(reason) = &source.reason {
        coverage.recorded_message(&READ.source, state, reason.message());
    } else {
        coverage.recorded(&READ.source, state, None);
    }
    build_section(None, &coverage, scan_provenance(snapshot)?)?.ok_or_else(|| CollectionStop::InvalidPage.error())
}

/// Keep native target provenance inside the admitted report, out of the public evidence projection.
pub fn public_section(section: &GenericSection) -> GenericSection {
    let mut section = section.clone();
    section.header.provenance.database = None;
    section
}

fn scan_provenance(snapshot: &Snapshot) -> Result<SectionProvenance> {
    Ok(SectionProvenance {
        engine: snapshot.server.engine.clone(),
        scan_id: Some(snapshot.id.clone()),
        database: snapshot.identity.as_ref().map(read_contract::database),
        taken_at: UtcInstant::parse(&snapshot.taken_at)?,
    })
}

fn word_read(read: &SuspectPagesRead, origin: SectionProvenance) -> Result<GenericSection> {
    build_section(Some(read), &culprit_model::Coverage::default(), origin)?
        .ok_or_else(|| CollectionStop::InvalidPage.error())
}

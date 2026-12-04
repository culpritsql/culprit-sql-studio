//! Public section from a settled scan or authenticated original, using the owner's one interpretation.
use crate::facts::mssql::read_contract;
use crate::{Result, SnapshotDraft as Snapshot, SourceOutcome, message, telemetry::*};
use culprit_model::{
    GenericSection, LocalizedText, SectionBody, SectionCell, SectionHeader, SectionProvenance, SectionReason,
    SectionSource, SectionStatus, SectionValue, UtcInstant,
};
use culprit_mssql::suspect_pages::{READ, SuspectPagesRead, SuspectPagesScope, SuspectPagesSection};
use culprit_protocol::ObservationFrame;

pub const SECTION_ID: &str = READ.source.name;

pub fn from_scan(snapshot: &Snapshot, read: &SuspectPagesRead) -> Result<GenericSection> {
    let identity = snapshot.identity.as_ref().map(read_contract::database);
    if snapshot.server.engine != crate::engine_ids::MSSQL
        || read.description.target.database().is_none_or(|database| {
            database.database != snapshot.server.database
                || identity.as_ref().is_some_and(|identity| database != identity)
        })
    {
        return Err(CollectionStop::InvalidPage.error());
    }
    word_read(read, scan_provenance(snapshot)?)
}

pub fn from_retained(
    description: &CollectionDescription,
    rows: &[&crate::Observation],
    read_complete: bool,
) -> Result<GenericSection> {
    let wire = SuspectPageHistoryRead::from_source(description, rows, read_complete)?;
    let SourceObservation::Snapshot {
        scope:
            Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::SuspectPagesScope {
                native_database,
                database_writable,
            })),
        ..
    } = &description.observation
    else {
        return Err(CollectionStop::InvalidPage.error());
    };
    let read = wire.declared(SuspectPagesScope::Selected {
        native_database: read_contract::native_identity(native_database),
        database_writable: *database_writable,
    })?;
    let ObservationFrame::Snapshot { observed_until, .. } = &read.description.observation else {
        return Err(CollectionStop::InvalidPage.error());
    };
    let origin = SectionProvenance {
        engine: description.target.engine(),
        scan_id: None,
        database: description.target.database().map(read_contract::database),
        taken_at: observed_until.clone(),
    };
    word_read(&read, origin)
}

pub fn from_captured(read: &CapturedOperationalRead) -> Result<GenericSection> {
    if !read.is_valid() {
        return Err(CollectionStop::InvalidPage.error());
    }
    let rows = read.observations.iter().collect::<Vec<_>>();
    from_retained(&read.description, &rows, read.read_complete)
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
    let words = (READ.meaning)(None, &coverage)?.ok_or_else(|| CollectionStop::InvalidPage.error())?;
    Ok(project(words, scan_provenance(snapshot)?, None))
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
    let words = (READ.meaning)(Some(read), &culprit_model::Coverage::default())?
        .ok_or_else(|| CollectionStop::InvalidPage.error())?;
    Ok(project(words, origin, Some(read)))
}

fn project(
    words: SuspectPagesSection,
    provenance: SectionProvenance,
    read: Option<&SuspectPagesRead>,
) -> GenericSection {
    use culprit_model::SourceState;

    let status = match words.source_state {
        SourceState::Collected => SectionStatus::Collected,
        SourceState::Empty => SectionStatus::Empty,
        SourceState::Partial => SectionStatus::Partial,
        SourceState::Unavailable => SectionStatus::Unavailable,
        SourceState::NotApplicable => SectionStatus::NotApplicable,
    };
    let source = READ.source_id();
    let reasons =
        words.unavailable_reason.into_iter().map(|message| SectionReason { source: source.clone(), message }).collect();
    let observed_rows = read.and_then(|read| if read.rows.is_empty() { None } else { Some(1) });
    let mut values = Vec::new();
    if let Some(read) = read {
        if let ObservationFrame::Snapshot { observed_from, observed_until, .. } = &read.description.observation {
            values.extend([
                text("observed_from", LocalizedText::raw(""), observed_from.to_string()),
                text("observed_until", LocalizedText::raw(""), observed_until.to_string()),
            ]);
        }
        if let Some(point) = read.rows.first() {
            values.extend([
                text("database", message!("view.suspect_pages.database"), point.row.database.clone()),
                text(
                    "native_database_id",
                    message!("view.database_properties.native_database_id"),
                    point.row.native_database_id.to_string(),
                ),
            ]);
        }
    }
    if let Some(at) = words.observed_at {
        values.push(text("observed_at", message!("view.database_properties.native_clock"), at.to_string()));
    }
    if let (Some(retained), Some(active)) = (words.retained_rows, words.active_rows) {
        values.push(text("retained_rows", message!("view.suspect_pages.retained"), retained.get().to_string()));
        values.push(text("active_rows", message!("view.suspect_pages.active"), active.get().to_string()));
    }
    if let Some(at) = words.last_reported_time_without_offset {
        values.push(text("last_active_at", message!("view.suspect_pages.last_active_time"), at));
    }

    GenericSection {
        header: SectionHeader {
            id: SECTION_ID.into(),
            title: words.title,
            provenance,
            status,
            sources: vec![SectionSource { source, state: Some(words.source_state) }],
            observed_rows,
            unavailable_reasons: reasons,
            limitations: words.limitations,
        },
        body: SectionBody { summary: Some(words.summary), values, ..Default::default() },
    }
}

fn text(key: &str, label: impl Into<LocalizedText>, value: String) -> SectionValue {
    SectionValue { key: key.into(), label: label.into(), cell: SectionCell::Text { text: LocalizedText::raw(value) } }
}

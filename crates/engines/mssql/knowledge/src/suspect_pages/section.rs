use crate::facts::scan::OwnScan;
use culprit_check_kit::{
    own_reports::ReportContext,
    sections::{GenericDecl, SectionTitle, read_between},
};
use culprit_model::{
    Coverage, GenericSection, Result, SectionBody, SectionCell, SectionProvenance, SectionReason, SectionValue,
    SourceOutcome, SourceState, catalog_key, message,
};
use culprit_protocol::{CollectionStop, ObservationFrame};

use super::{READ, SOURCE, SuspectPagesRead, SuspectPagesScope};
use crate::snapshot_facts::MssqlSnapshotFacts;

pub const SECTION: GenericDecl = GenericDecl {
    id: SOURCE,
    source: SOURCE,
    title: SectionTitle::new(catalog_key!("view.suspect_pages.title")),
    invalid: catalog_key!("view.suspect_pages.invalid"),
    fields: &["database", "native_database_id", "observed_at", "retained_rows", "active_rows", "last_active_at"],
};

pub fn build_section(
    read: Option<&SuspectPagesRead>,
    coverage: &Coverage,
    provenance: SectionProvenance,
) -> Result<Option<GenericSection>> {
    let Some(words) = (READ.meaning)(read, coverage)? else { return Ok(None) };
    let source = READ.source_id();
    let outcome = SourceOutcome { source: source.clone(), state: words.source_state, reason: None };
    let point = read.and_then(|read| read.rows.first());

    let mut values = Vec::new();
    if let Some(point) = point {
        let database = SectionCell::name(&point.row.database);
        let native_id = SectionCell::name(point.row.native_database_id.to_string());
        values.extend([
            SectionValue::new("database", message!("view.suspect_pages.database"), database),
            SectionValue::new("native_database_id", message!("view.database_properties.native_database_id"), native_id),
        ]);
    }
    if let Some(at) = words.observed_at {
        values.push(SectionValue::new("observed_at", message!("view.database_properties.native_clock"), at.clone()));
    }
    if let (Some(retained), Some(active)) = (words.retained_rows, words.active_rows) {
        values.extend([
            SectionValue::new("retained_rows", message!("view.suspect_pages.retained"), retained),
            SectionValue::new("active_rows", message!("view.suspect_pages.active"), active),
        ]);
    }
    if let Some(at) = words.last_reported_time_without_offset {
        values.push(SectionValue::new(
            "last_active_at",
            message!("view.suspect_pages.last_active_time"),
            SectionCell::LocalTime { at },
        ));
    }

    let body = SectionBody { summary: Some(words.summary), values, ..Default::default() };
    let mut section = SECTION.section(provenance, &outcome, point.map(|_| 1), words.limitations, body);
    if let Some(reason) = words.unavailable_reason {
        section.header.unavailable_reasons.push(SectionReason { source, message: reason });
    }
    if let Some(ObservationFrame::Snapshot { observed_from, observed_until, .. }) =
        read.map(|read| &read.description.observation)
    {
        read_between(&mut section, observed_from.clone(), observed_until.clone());
    }
    Ok(Some(section))
}

pub fn from_scan(origin: SectionProvenance, database_name: &str, read: &SuspectPagesRead) -> Result<GenericSection> {
    if origin.engine != crate::ID
        || !matches!(&read.description.scope, SuspectPagesScope::Scan { .. })
        || read.description.target.database().is_none_or(|database| {
            database.database != database_name || origin.database.as_ref().is_some_and(|identity| database != identity)
        })
    {
        return Err(CollectionStop::InvalidPage.error());
    }
    word_read(read, origin)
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

/// The rows that the scan read, or why it has none.
pub(crate) fn explain_scanned(context: &ReportContext<'_>, scan: &impl OwnScan) -> Result<Option<GenericSection>> {
    let facts: Option<&MssqlSnapshotFacts> = scan.lend();
    let (origin, outcome) = (context.section_origin()?, context.source(SOURCE));
    let Some(read) = facts.and_then(|facts| facts.suspect_pages.as_ref()) else {
        return outcome.map(|outcome| coverage_only(origin, outcome)).transpose();
    };
    if !read.rows.is_empty() && outcome.is_some_and(|outcome| outcome.state == SourceState::Unavailable) {
        return Err(CollectionStop::InvalidPage.error());
    }
    from_scan(origin, &context.server.database, read).map(Some)
}

fn coverage_only(origin: SectionProvenance, source: &SourceOutcome) -> Result<GenericSection> {
    if origin.engine != crate::ID || source.source != SOURCE {
        return Err(CollectionStop::InvalidPage.error());
    }
    let mut coverage = Coverage::default();
    let state = source.state;
    if let Some(reason) = &source.reason {
        coverage.recorded(&READ.source, state, reason.message());
    } else {
        coverage.recorded(&READ.source, state, None);
    }
    build_section(None, &coverage, origin)?.ok_or_else(|| CollectionStop::InvalidPage.error())
}

fn word_read(read: &SuspectPagesRead, origin: SectionProvenance) -> Result<GenericSection> {
    build_section(Some(read), &Coverage::default(), origin)?.ok_or_else(|| CollectionStop::InvalidPage.error())
}

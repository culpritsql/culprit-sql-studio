use culprit_check_kit::sections::{SectionDecl, generic};
use culprit_model::{
    Coverage, GenericSection, Result, SectionBody, SectionCell, SectionProvenance, SectionReason, SectionValue,
    SensitiveKind, SourceOutcome, message,
};
use culprit_protocol::{CollectionStop, ObservationFrame};

use super::{READ, SOURCE, SuspectPagesRead, SuspectPagesScope};

const PUBLIC_FIELDS: &[&str] =
    &["database", "native_database_id", "observed_at", "retained_rows", "active_rows", "last_active_at"];

pub fn build_section(
    read: Option<&SuspectPagesRead>,
    coverage: &Coverage,
    provenance: SectionProvenance,
) -> Result<Option<GenericSection>> {
    let Some(words) = (READ.meaning)(read, coverage)? else { return Ok(None) };
    let source = READ.source_id();
    let sources = [source.clone()];
    let outcomes = [SourceOutcome { source: source.clone(), state: words.source_state, reason: None }];
    let declaration = SectionDecl { id: READ.source.name, sources: &sources, public_fields: PUBLIC_FIELDS };
    let point = read.and_then(|read| read.rows.first());
    let header =
        declaration.header_from_outcomes(words.title, provenance, &outcomes, point.map(|_| 1), words.limitations);

    let mut values = Vec::new();
    if let Some(point) = point {
        let database = SectionCell::private(SensitiveKind::DatabaseName, &point.row.database);
        let native_id = SectionCell::private(SensitiveKind::NativeIdentity, point.row.native_database_id.to_string());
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

    let mut section = generic(header, SectionBody { summary: Some(words.summary), values, ..Default::default() });
    if let Some(reason) = words.unavailable_reason {
        section.header.unavailable_reasons.push(SectionReason { source, message: reason });
    }
    // The acquisition frame describes attempted reads too. It is independent of observed row fields.
    if let Some(ObservationFrame::Snapshot { observed_from, observed_until, .. }) =
        read.map(|read| &read.description.observation)
    {
        drop(section.body.values.splice(
            0..0,
            [
                SectionValue::new("observed_from", message!("ui.jobs.execution.observed_from"), observed_from.clone()),
                SectionValue::new(
                    "observed_until",
                    message!("ui.jobs.execution.observed_until"),
                    observed_until.clone(),
                ),
            ],
        ));
    }
    Ok(Some(section))
}

pub fn from_scan(origin: SectionProvenance, database_name: &str, read: &SuspectPagesRead) -> Result<GenericSection> {
    if origin.engine != crate::ID
        || origin.scan_id.is_none()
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

pub fn coverage_only(origin: SectionProvenance, source: &SourceOutcome) -> Result<GenericSection> {
    if origin.engine != crate::ID || origin.scan_id.is_none() || source.source != SOURCE {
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

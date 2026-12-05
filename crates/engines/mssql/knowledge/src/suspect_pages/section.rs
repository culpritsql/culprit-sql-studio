use culprit_check_kit::sections::{SectionDecl, generic};
use culprit_model::{
    Coverage, GenericSection, LocalizedText, Result, SectionBody, SectionCell, SectionProvenance, SectionReason,
    SectionValue, SourceOutcome, message,
};
use culprit_protocol::ObservationFrame;

use super::{READ, SuspectPagesRead};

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
        values.extend([
            text("database", message!("view.suspect_pages.database"), point.row.database.clone()),
            text(
                "native_database_id",
                message!("view.database_properties.native_database_id"),
                point.row.native_database_id.to_string(),
            ),
        ]);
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
                text("observed_from", message!("ui.jobs.execution.observed_from"), observed_from.to_string()),
                text("observed_until", message!("ui.jobs.execution.observed_until"), observed_until.to_string()),
            ],
        ));
    }
    Ok(Some(section))
}

fn text(key: &str, label: impl Into<LocalizedText>, value: String) -> SectionValue {
    SectionValue { key: key.into(), label: label.into(), cell: SectionCell::Text { text: LocalizedText::raw(value) } }
}

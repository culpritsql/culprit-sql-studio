//! A section's publication policy is applied once, before the value reaches any front door.

use culprit_model::{
    Coverage, GenericSection, JobRow, JobsSection, LocalizedText, SectionBody, SectionHeader, SectionProvenance,
    SectionReason, SectionSource, SectionStatus, SourceId, SourceOutcome, SourceState, coverage::source_outcome,
};

pub struct SectionDecl<'a> {
    pub id: &'a str,
    pub sources: &'a [SourceId],
    pub public_fields: &'a [&'a str],
}

/// A coverage-derived header and the declaration's projection policy.
pub struct SectionInput<'a> {
    header: SectionHeader,
    public_fields: &'a [&'a str],
}

impl<'a> SectionDecl<'a> {
    pub fn header(
        &self,
        title: LocalizedText,
        provenance: SectionProvenance,
        coverage: &Coverage,
        observed_rows: Option<u32>,
        limitations: Vec<LocalizedText>,
    ) -> SectionInput<'a> {
        self.header_from_outcomes(title, provenance, &coverage.outcomes(), observed_rows, limitations)
    }

    /// Use the same policy with the immutable source outcomes retained in a snapshot.
    pub fn header_from_outcomes(
        &self,
        title: LocalizedText,
        provenance: SectionProvenance,
        outcomes: &[SourceOutcome],
        observed_rows: Option<u32>,
        mut limitations: Vec<LocalizedText>,
    ) -> SectionInput<'a> {
        let mut sources = Vec::with_capacity(self.sources.len());
        let mut unavailable_reasons = Vec::new();
        for source in self.sources {
            let outcome = source_outcome(outcomes, source.as_str());
            let state = outcome.map(|o| o.state);
            sources.push(SectionSource { source: source.clone(), state });
            if let Some(reason) = outcome.and_then(|outcome| outcome.reason.as_ref()) {
                match state {
                    Some(SourceState::Unavailable | SourceState::NotApplicable) => {
                        unavailable_reasons.push(SectionReason { source: source.clone(), message: reason.clone() });
                    }
                    Some(SourceState::Partial) => limitations.push(reason.clone()),
                    _ => {}
                }
            }
        }

        let status = section_status(&sources);
        let observed_rows = match status {
            SectionStatus::Collected | SectionStatus::Partial => observed_rows,
            SectionStatus::Empty => Some(0),
            SectionStatus::Unknown | SectionStatus::Unavailable | SectionStatus::NotApplicable => None,
        };
        SectionInput {
            header: SectionHeader {
                id: self.id.to_owned(),
                title,
                provenance,
                status,
                sources,
                observed_rows,
                unavailable_reasons,
                limitations,
            },
            public_fields: self.public_fields,
        }
    }
}

fn section_status(sources: &[SectionSource]) -> SectionStatus {
    let has = |state| sources.iter().any(|source| source.state == Some(state));
    let available = has(SourceState::Collected) || has(SourceState::Empty);
    let unknown = sources.iter().any(|source| source.state.is_none());
    if has(SourceState::Partial) || (available && (unknown || has(SourceState::Unavailable))) {
        SectionStatus::Partial
    } else if has(SourceState::Collected) {
        SectionStatus::Collected
    } else if has(SourceState::Empty) {
        SectionStatus::Empty
    } else if has(SourceState::Unavailable) {
        SectionStatus::Unavailable
    } else if !unknown && has(SourceState::NotApplicable) {
        SectionStatus::NotApplicable
    } else {
        SectionStatus::Unknown
    }
}

/// Project only declared fields. Prose and entry headings must already be public wording.
pub fn generic(input: SectionInput<'_>, mut body: SectionBody) -> GenericSection {
    let observed =
        matches!(input.header.status, SectionStatus::Collected | SectionStatus::Partial | SectionStatus::Empty);
    let allowed = |key: &str| observed && input.public_fields.contains(&key);
    body.values.retain(|value| allowed(&value.key));
    for entry in &mut body.entries {
        entry.values.retain(|value| allowed(&value.key));
    }
    for table in &mut body.tables {
        table.columns.retain(|column| allowed(&column.key));
        for row in &mut table.rows {
            row.retain(|key, _| table.columns.iter().any(|column| column.key == *key));
        }
    }
    body.tables.retain(|table| !table.columns.is_empty());
    GenericSection { header: input.header, body }
}

/// Publish only rows from an observed source with the declaration's permitted metrics.
pub fn jobs<Row: JobRow>(input: SectionInput<'_>, mut rows: Vec<Row>) -> JobsSection<Row> {
    rows.retain(|row| {
        input.header.sources.iter().any(|source| {
            source.source == *row.source()
                && matches!(source.state, Some(SourceState::Collected | SourceState::Partial))
        })
    });
    for row in &mut rows {
        row.retain_metrics(&|key| input.public_fields.contains(&key));
    }
    JobsSection { header: input.header, rows }
}

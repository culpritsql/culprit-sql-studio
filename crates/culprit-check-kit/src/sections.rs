//! A section's publication policy is applied once, before the value reaches any front door.

use culprit_model::{
    Coverage, EngineId, EngineRefusal, GenericSection, JobRow, JobsSection, LocalizedText, Result, SectionBody,
    SectionHeader, SectionProvenance, SectionReason, SectionSource, SectionStatus, SourceId, SourceOutcome,
    SourceState, StateSourceCoverage,
    coverage::source_outcome,
    i18n::{CatalogKey, Message, MessageValue},
};
use culprit_model::{i18n::ReportText, message};

mod detail;
pub mod failures;
mod generic_decl;

pub use detail::{DetailSection, DetailSources};
pub use generic_decl::{GenericDecl, read_between};

pub const JOBS_SECTION_ID: &str = "jobs";

/// The declaration owns the same fixed, argument-free heading for production and replay.
#[derive(Clone, Copy)]
pub struct SectionTitle(CatalogKey<'static>);

impl SectionTitle {
    pub const fn new(key: CatalogKey<'static>) -> Self {
        Self(key)
    }

    fn message(self) -> Message {
        Message::catalog(self.0, &[])
    }

    pub fn localized(self) -> LocalizedText {
        self.message().into()
    }

    pub fn display(self) -> ReportText {
        self.message().into()
    }

    /// The producer or the saved header must prove which section supplied the text.
    pub fn checked<'a>(self, body: &'a ReportText, saved: Option<&'a LocalizedText>) -> Option<&'a LocalizedText> {
        let header = saved.unwrap_or(body.localized());
        let declared = self.message();
        (header.text() == body.as_str()
            && body.source().is_none_or(|source| Some(source) == header.source())
            && header.source() == Some(&declared)
            && declared.matches_rendering(header.text()))
        .then_some(header)
    }
}

/// What a report says about an entry of a server's log that Culprit has no words of its own for. Its code is what a person
/// looks up, so its digits stay in a report. An entry without a code has only its columns.
pub fn unclassified_failure_texts(code: Option<&str>) -> (ReportText, ReportText, ReportText) {
    if let Some(code) = code.map(MessageValue::name) {
        return (
            message!("view.native_failures.cause.unknown.code_title", code = code.clone()).into(),
            message!("view.native_failures.cause.unknown.code_explanation", code = code.clone()).into(),
            message!("view.native_failures.cause.unknown.code_investigation", code = code.clone()).into(),
        );
    }
    (
        ReportText::from(message!("view.native_failures.cause.unknown.title")),
        ReportText::from(message!("view.native_failures.cause.unknown.explanation")),
        ReportText::from(message!("view.native_failures.cause.unknown.investigation")),
    )
}

/// Explain the recorded source coverage of a memory-participant report.
pub fn memory_source_limitation(source: Option<&SourceOutcome>) -> Option<culprit_model::i18n::ReportText> {
    match source.map(|source| source.state) {
        None => Some(culprit_model::i18n::ReportText::from(culprit_model::message!(
            "view.memory_participants.limit.source_unknown"
        ))),
        Some(SourceState::Partial) => Some(culprit_model::i18n::ReportText::from(culprit_model::message!(
            "view.memory_participants.limit.source_partial"
        ))),
        Some(SourceState::Unavailable | SourceState::NotApplicable) => Some(culprit_model::i18n::ReportText::from(
            culprit_model::message!("view.memory_participants.limit.source_unavailable"),
        )),
        Some(SourceState::Collected | SourceState::Empty) => None,
    }
}

type SourceFields<'a> = &'a [(&'a str, &'a [&'a str])];

pub fn job_source_outcome(source: &StateSourceCoverage, rows: usize, read_complete: bool) -> Result<SourceOutcome> {
    let readable = matches!(source.state, SourceState::Collected | SourceState::Empty | SourceState::Partial);
    let missing = readable && (!read_complete || rows != source.records as usize);
    let reason = if missing {
        Some(message!("view.jobs.limit.read"))
    } else {
        source
            .failure_message(|_| message!("view.jobs.source.unavailable"))
            .or_else(|| (source.state == SourceState::Partial).then(|| message!("view.jobs.source.partial")))
    };
    Ok(SourceOutcome {
        source: source.source_id()?,
        state: if missing { SourceState::Partial } else { source.state },
        reason: reason.map(LocalizedText::new),
    })
}

pub type ReportedClientStepFn = fn(&culprit_model::plan::ActivityClient) -> Option<(String, String)>;

/// One native scheduler's publication policy. The owner qualifies observations before supplying rows.
pub struct JobsDecl {
    owner: EngineId,
    sources: &'static [&'static str],
    title: SectionTitle,
    observed_title: Option<(&'static str, SectionTitle)>,
    public_fields: &'static [&'static str],
    source_fields: SourceFields<'static>,
    pub reported_client_step: Option<ReportedClientStepFn>,
}

pub struct JobsContent<Row> {
    pub title: LocalizedText,
    pub observed_rows: u32,
    pub limitations: Vec<LocalizedText>,
    pub rows: Vec<Row>,
}

impl JobsDecl {
    pub const fn new(
        owner: EngineId,
        sources: &'static [&'static str],
        title: SectionTitle,
        public_fields: &'static [&'static str],
    ) -> Self {
        Self {
            owner,
            sources,
            title,
            observed_title: None,
            public_fields,
            source_fields: &[],
            reported_client_step: None,
        }
    }

    pub const fn with_reported_client_step(
        mut self,
        reported_client_step: fn(&culprit_model::plan::ActivityClient) -> Option<(String, String)>,
    ) -> Self {
        self.reported_client_step = Some(reported_client_step);
        self
    }

    pub const fn title(&self) -> SectionTitle {
        self.title
    }

    pub const fn with_observed_title(mut self, source: &'static str, title: SectionTitle) -> Self {
        self.observed_title = Some((source, title));
        self
    }

    /// The title reflects the observed population before presentation limits. A
    /// truncated partial read may omit every displayed row of its special source.
    pub fn checked_title<'a, 'r>(
        &self,
        title: &'a ReportText,
        saved: Option<&'a LocalizedText>,
        source_state: impl FnOnce(&str) -> Option<SourceState>,
        mut rows: impl Iterator<Item = &'r SourceId>,
        limited: bool,
    ) -> Option<&'a LocalizedText> {
        if let Some((source, alternate)) = self.observed_title {
            let state = source_state(source);
            if rows.any(|row| row.as_str() == source) || (limited && state == Some(SourceState::Collected)) {
                return alternate.checked(title, saved);
            }
            if limited && state == Some(SourceState::Partial) {
                return alternate.checked(title, saved).or_else(|| self.title.checked(title, saved));
            }
        }
        self.title.checked(title, saved)
    }

    pub const fn with_source_fields(mut self, fields: SourceFields<'static>) -> Self {
        self.source_fields = fields;
        self
    }

    pub fn owns(&self, engine: &EngineId, source: &str) -> bool {
        &self.owner == engine && self.sources.contains(&source)
    }

    pub fn project<Row: JobRow>(
        &self,
        origin: SectionProvenance,
        outcomes: &[SourceOutcome],
        content: Option<JobsContent<Row>>,
    ) -> Result<Option<JobsSection<Row>>> {
        if origin.engine != self.owner || origin.database.as_ref().is_some_and(|db| db.engine != self.owner) {
            return Err(EngineRefusal::InvalidSource.into());
        }
        let sources = self.sources.iter().map(|source| SourceId::parse(source)).collect::<Result<Vec<_>>>()?;
        let declaration = SectionDecl { id: JOBS_SECTION_ID, sources: &sources, public_fields: self.public_fields };
        let section = match content {
            Some(content) => {
                if outcomes.iter().any(|outcome| !sources.contains(&outcome.source))
                    || content.rows.iter().any(|row| !sources.contains(row.source()))
                {
                    return Err(EngineRefusal::InvalidSource.into());
                }
                let input = declaration.header_from_outcomes(
                    content.title,
                    origin,
                    outcomes,
                    Some(content.observed_rows),
                    content.limitations,
                );
                jobs_with_source_fields(input, content.rows, self.source_fields)
            }
            None => {
                // Keep the original outcome even when there is no qualified row projection.
                let known: Vec<_> =
                    outcomes.iter().filter(|outcome| sources.contains(&outcome.source)).cloned().collect();
                let title = self.title.message().into();
                let mut input = declaration.header_from_outcomes(title, origin, &known, None, vec![]);
                if known.iter().any(|outcome| matches!(outcome.state, SourceState::Collected | SourceState::Partial)) {
                    // The recorded source outcome stands. Without qualified content the section establishes no rows.
                    input.header.status = SectionStatus::Unknown;
                    input.header.limitations.push(culprit_model::message!("view.jobs.invalid").into());
                }
                jobs(input, vec![])
            }
        };
        Ok(section.header.sources.iter().any(|source| source.state.is_some()).then_some(section))
    }
}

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
        limitations: Vec<LocalizedText>,
    ) -> SectionInput<'a> {
        let mut coverage = SectionCoverage::default();
        for source in self.sources {
            let outcome = source_outcome(outcomes, source.as_str());
            coverage.record(source, outcome.map(|o| o.state), outcome.and_then(|o| o.reason.as_ref()));
        }
        SectionInput {
            header: coverage.header(self.id, title, provenance, observed_rows, limitations),
            public_fields: self.public_fields,
        }
    }
}

/// A declaration can select the current scan's source outcomes. A retained
/// section instead records each original outcome, even when a source repeats.
#[derive(Default)]
pub struct SectionCoverage {
    sources: Vec<SectionSource>,
    unavailable_reasons: Vec<SectionReason>,
    limitations: Vec<LocalizedText>,
}

impl SectionCoverage {
    pub fn record(&mut self, source: &SourceId, state: Option<SourceState>, reason: Option<&LocalizedText>) {
        self.record_reason(source, state, None, |_| reason.cloned());
    }

    /// On replay the report body has a display string. The corresponding header slot
    /// keeps its recipe only if the stored wording and all typed arguments still agree.
    pub fn record_report(
        &mut self,
        source: &SourceId,
        state: Option<SourceState>,
        reason: Option<&ReportText>,
        saved: Option<&SectionHeader>,
    ) {
        self.record_reason(source, state, saved, |stored| reason.map(|text| text.matching_localized(stored).clone()));
    }

    fn record_reason(
        &mut self,
        source: &SourceId,
        state: Option<SourceState>,
        saved: Option<&SectionHeader>,
        reason: impl FnOnce(Option<&LocalizedText>) -> Option<LocalizedText>,
    ) {
        self.sources.push(SectionSource { source: source.clone(), state });
        match state {
            Some(SourceState::Unavailable | SourceState::NotApplicable) => {
                let stored = saved
                    .and_then(|header| header.unavailable_reasons.get(self.unavailable_reasons.len()))
                    .filter(|item| item.source == *source)
                    .map(|item| &item.message);
                if let Some(message) = reason(stored) {
                    self.unavailable_reasons.push(SectionReason { source: source.clone(), message });
                }
            }
            Some(SourceState::Partial) => {
                let stored = saved.and_then(|header| header.limitations.get(self.limitations.len()));
                if let Some(message) = reason(stored) {
                    self.limitations.push(message);
                }
            }
            _ => {}
        }
    }

    pub fn outcome(&mut self, outcome: &SourceOutcome) {
        self.record(&outcome.source, Some(outcome.state), outcome.reason.as_ref());
    }

    pub fn header(
        self,
        id: &str,
        title: LocalizedText,
        provenance: SectionProvenance,
        observed_rows: Option<u32>,
        mut limitations: Vec<LocalizedText>,
    ) -> SectionHeader {
        let status = section_status(&self.sources);
        let observed_rows = match status {
            SectionStatus::Collected | SectionStatus::Partial => observed_rows,
            SectionStatus::Empty => Some(0),
            SectionStatus::Unknown | SectionStatus::Unavailable | SectionStatus::NotApplicable => None,
        };
        limitations.extend(self.limitations);
        SectionHeader {
            id: id.to_owned(),
            title,
            provenance,
            status,
            sources: self.sources,
            observed_rows,
            unavailable_reasons: self.unavailable_reasons,
            limitations,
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
pub fn jobs<Row: JobRow>(input: SectionInput<'_>, rows: Vec<Row>) -> JobsSection<Row> {
    jobs_with_source_fields(input, rows, &[])
}

fn jobs_with_source_fields<Row: JobRow>(
    input: SectionInput<'_>,
    mut rows: Vec<Row>,
    source_fields: SourceFields<'_>,
) -> JobsSection<Row> {
    rows.retain(|row| {
        input.header.sources.iter().any(|source| {
            source.source == *row.source()
                && matches!(source.state, Some(SourceState::Collected | SourceState::Partial))
        })
    });
    for row in &mut rows {
        let additional = source_fields
            .iter()
            .find(|(source, _)| *source == row.source().as_str())
            .map_or(&[][..], |(_, fields)| *fields);
        row.retain_metrics(&|key| input.public_fields.contains(&key) || additional.contains(&key));
    }
    JobsSection { header: input.header, rows }
}

//! A section that is only labels and values needs no type, text or screen of its own. Its owner declares it here.

use super::{SectionDecl, SectionTitle, generic};
use culprit_model::i18n::{CatalogKey, Message};
use culprit_model::{
    GenericSection, LocalizedText, SectionBody, SectionProvenance, SectionStatus, SectionValue, SourceId,
    SourceOutcome, SourceState, UtcInstant, message,
};

/// Where a labelled section is shown besides the app and the full JSON of a report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reach {
    /// Also in the terminal, in an agent's answer and, masked, in a shared report.
    Published,
    /// Also in the terminal and in an agent's answer. A shared report leaves it out.
    Answers,
    /// Nowhere else. A shared report leaves it out.
    Report,
}

pub struct GenericDecl {
    pub id: &'static str,
    pub source: &'static str,
    pub title: SectionTitle,
    /// What to say when the scan recorded this read and nothing of it holds up.
    pub invalid: CatalogKey<'static>,
    /// The keys that a value may have. A value with another key isn't shown.
    pub fields: &'static [&'static str],
    pub reach: Reach,
}

impl GenericDecl {
    pub fn source_id(&self) -> SourceId {
        SourceId::parse(self.source).expect("a declared source has a valid ID")
    }

    pub fn invalid(&self) -> Message {
        Message::catalog(self.invalid, &[])
    }

    pub fn section(
        &self,
        origin: SectionProvenance,
        outcome: &SourceOutcome,
        observed_rows: Option<u32>,
        limitations: Vec<LocalizedText>,
        body: SectionBody,
    ) -> GenericSection {
        let sources = [self.source_id()];
        let declaration = SectionDecl { id: self.id, sources: &sources, public_fields: self.fields };
        let outcomes = std::slice::from_ref(outcome);
        generic(
            declaration.header_from_outcomes(self.title.localized(), origin, outcomes, observed_rows, limitations),
            body,
        )
    }

    /// What the scan recorded about the source, when it holds no read to explain.
    pub fn without_read(&self, origin: SectionProvenance, outcome: &SourceOutcome) -> GenericSection {
        let mut section = self.section(origin, outcome, None, Vec::new(), SectionBody::default());
        if matches!(outcome.state, SourceState::Collected | SourceState::Empty) {
            section.header.status = SectionStatus::Unknown;
            section.header.observed_rows = None;
            section.header.limitations.push(self.invalid().into());
        }
        section
    }
}

/// Say when the rows were read. A failed read has these times too, so they don't depend on what it observed.
pub fn read_between(section: &mut GenericSection, from: UtcInstant, until: UtcInstant) {
    let bounds = [
        SectionValue::new("observed_from", message!("ui.jobs.execution.observed_from"), from),
        SectionValue::new("observed_until", message!("ui.jobs.execution.observed_until"), until),
    ];
    section.body.values.splice(0..0, bounds);
}

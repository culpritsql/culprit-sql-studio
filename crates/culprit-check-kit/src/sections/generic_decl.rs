//! A section that is only labels and values needs no type, text or screen of its own. Its owner declares it here.

use super::{SectionDecl, SectionTitle, generic};
use crate::{
    own_reports::{Explained, Refused, ReportContext},
    presentation::section::{SectionMask, brief_json},
};
use culprit_model::i18n::{CatalogKey, Message};
use culprit_model::{
    GenericSection, LocalizedText, Result, SectionBody, SectionProvenance, SectionStatus, SectionValue, SourceId,
    SourceOutcome, SourceState, UtcInstant, coverage::same_source, disclosure::SqlDisclosure, message,
};
use serde_json::Value;

pub struct GenericDecl {
    pub id: &'static str,
    pub source: &'static str,
    pub title: SectionTitle,
    /// What to say when the scan recorded this read and nothing of it holds up.
    pub invalid: CatalogKey<'static>,
    /// The keys that a value may have. A value with another key isn't shown.
    pub fields: &'static [&'static str],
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

    /// What a scan says here. A read that doesn't hold up is refused, and the section says so in its place. `None` is a
    /// scan that holds no read of the source: then the section says how the read ended, if the scan knows it.
    pub fn explained(
        &self,
        context: &ReportContext<'_>,
        section: Result<Option<GenericSection>>,
    ) -> Explained<Box<GenericSection>> {
        let (outcome, refused) = match section {
            Ok(Some(section)) => return Explained { report: Some(Box::new(section)), refused: Vec::new() },
            Ok(None) => (context.source(self.source).cloned(), Vec::new()),
            Err(_) => {
                let refused = Refused { source: self.source.to_owned(), reason: self.invalid() };
                (Some(self.unavailable(self.invalid())), vec![refused])
            }
        };
        let report = outcome.zip(context.section_origin().ok());
        let report = report.map(|(outcome, origin)| Box::new(self.without_read(origin, &outcome)));
        Explained { report, refused }
    }

    /// The source as one that nothing could be read from.
    pub fn unavailable(&self, reason: Message) -> SourceOutcome {
        SourceOutcome { source: self.source_id(), state: SourceState::Unavailable, reason: Some(reason.into()) }
    }

    /// Its brief JSON. `None` is the operator who saved the read.
    pub fn shown(&self, section: &GenericSection, policy: Option<SqlDisclosure>) -> Value {
        let Some(policy) = policy else { return brief_json(section) };
        let mut section = section.clone();
        SectionMask::new(policy, &|_, source| same_source(self.source, source)).section(&mut section);
        brief_json(&section)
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

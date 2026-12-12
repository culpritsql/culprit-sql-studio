//! Open provider source labels are data. Only registered terminology is public.
//! A single projection keeps each coverage outcome joined to its notes and retained rows.
use super::{labels::DetachedLabels, postgres::retention, public_evidence_issue};
use crate::{CollectorNote, EngineId, Observation, SourceOutcome};
use culprit_model::{SensitiveKind, SourceId, StampLookup};

pub(crate) struct SourceLabels<'a, 's> {
    owner: &'a EngineId,
    lookup: &'a StampLookup<'s>,
    detached: DetachedLabels,
}

impl<'a, 's> SourceLabels<'a, 's> {
    pub(super) fn new(owner: &'a EngineId, lookup: &'a StampLookup<'s>) -> Self {
        Self { owner, lookup, detached: DetachedLabels::default() }
    }

    pub(super) fn name(&mut self, source: &str) -> String {
        if source == self.owner.as_str()
            || matches!(source, crate::observation::SOURCE_ACQUISITION | crate::observation::PROVIDER_ACQUISITION)
            || crate::source_id::ALL.iter().any(|id| crate::same_source(id, source))
            || retention::known_source(source)
        {
            return source.to_owned();
        }
        self.detached.distinct(SensitiveKind::SourceName, source, self.lookup)
    }

    pub(super) fn note(&mut self, note: &mut CollectorNote, grammar: &crate::dialect::GrammarProfile) {
        if note.table.is_none() && public_evidence_issue(&note.collector, note.message.source()) {
            note.refresh_language();
        } else {
            note.message.set(crate::message!("core.redact.collection_omitted"));
        }
        note.collector = self.name(&note.collector);
        note.table = note
            .table
            .as_deref()
            .and_then(|table| culprit_model::sql::redact_identifier_chain_for_grammar(table, grammar));
    }

    pub(super) fn outcome(&mut self, source: &mut SourceOutcome) {
        if public_evidence_issue(&source.source, source.reason.as_ref().and_then(crate::LocalizedText::source)) {
            source.refresh_language();
        } else if let Some(reason) = &mut source.reason {
            reason.set(crate::message!("core.redact.collection_omitted"));
        }
        source.source =
            SourceId::try_from(self.name(&source.source)).expect("a valid source ID or a bounded public label");
    }

    pub(super) fn observation(&mut self, observation: &mut Observation) {
        // A snapshot slot cannot claim a captured sample's key or timing. Validate before
        // dropping the optional private identity so a malformed receipt cannot become valid.
        if !observation.is_valid_sample() {
            observation.key.clear();
            observation.window = None;
        } else if observation.body.has_provider_sample_key() {
            observation.key = self.detached.distinct(SensitiveKind::ObservationId, &observation.key, self.lookup);
        }
        observation.identity = None;
        observation.source = self.name(&observation.source).into();
        if let Some(coverage) = &mut observation.coverage {
            self.outcome(coverage);
        }
    }
}

#[cfg(test)]
mod tests;

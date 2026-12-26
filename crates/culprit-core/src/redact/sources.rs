//! What a shared scan says about its sources: their names, and which of the words about them are ours.
use crate::{NativeSourceVocabulary, Observation};
use culprit_model::{
    CollectorNote, EngineId, LocalizedText, Profile, REDACTED_PLACEHOLDER, coverage::SourceOutcome, hide_secrets,
    without_secrets,
};
use culprit_protocol::redact::ShareRows;

/// Shared by snapshot redaction and every display projection of a source reference.
pub fn public_source_name(owner: &EngineId, source: &str) -> bool {
    source == owner.as_str()
        || matches!(source, crate::observation::SOURCE_ACQUISITION | crate::observation::PROVIDER_ACQUISITION)
        || crate::source_id::ALL.iter().any(|id| culprit_model::coverage::same_source(id, source))
}

/// The code and the name of an error that `owner` documents. A shared copy shows them in place of the error's text, in a
/// finding and in every other sentence.
pub fn public_error_label(owner: &Profile, error: &str) -> Option<String> {
    crate::engines::native_spec_for_id(owner.id).source_vocabulary().public_statement_error(owner, error)
}

pub(crate) struct SourceLabels {
    profile: &'static Profile,
    vocabulary: &'static dyn NativeSourceVocabulary,
    samples: &'static dyn crate::NativeSamples,
}

impl SourceLabels {
    pub(super) fn new(
        profile: &'static Profile,
        vocabulary: &'static dyn NativeSourceVocabulary,
        samples: &'static dyn crate::NativeSamples,
    ) -> Self {
        Self { profile, vocabulary, samples }
    }

    #[cfg(test)]
    pub(crate) fn for_test(owner: &EngineId) -> Self {
        let roster = culprit_portable_roster::builtin_roster();
        let profile = roster.engines().find(|engine| engine.id() == *owner).unwrap().spec();
        let native = crate::engines::native_spec_for_id(owner);
        Self::new(profile, native.source_vocabulary(), native.samples())
    }

    pub(super) fn grammar(&self) -> &'static culprit_model::GrammarProfile {
        self.profile.grammar()
    }

    pub(super) fn statement_error(&self, error: &str) -> String {
        self.vocabulary.public_statement_error(self.profile, error).unwrap_or_else(|| REDACTED_PLACEHOLDER.into())
    }

    pub(super) fn note(&self, note: &mut CollectorNote) {
        self.reason(&mut note.message);
        hide_secrets([&mut note.collector]);
        let grammar = self.profile.grammar();
        note.table = note
            .table
            .as_deref()
            .and_then(|table| culprit_model::sql::redact_identifier_chain_for_grammar(table, grammar));
    }

    /// The reason of a source or of a part of the server that nobody could read. Our sentence stays.
    pub(super) fn reason(&self, reason: &mut LocalizedText) {
        if !reason.share(self.profile.grammar()) {
            reason.set(culprit_model::message!("core.redact.collection_omitted"));
        }
    }

    pub(crate) fn outcome(&self, source: &mut SourceOutcome) {
        if let Some(reason) = &mut source.reason {
            self.reason(reason);
        }
        source.source =
            without_secrets(&source.source).into_owned().try_into().expect("a source ID without a password");
    }
}

impl ShareRows for SourceLabels {
    type Row = Observation;

    fn observation(&mut self, observation: &mut Observation) {
        if !observation.is_valid_sample_for(self.profile.id, self.samples) {
            observation.key.clear();
            observation.window = None;
        } else if observation.body.has_provider_sample_key() {
            hide_secrets([&mut observation.key]);
        }
        observation.identity = None;
        observation.source = without_secrets(&observation.source).as_ref().into();
        if let Some(coverage) = &mut observation.coverage {
            self.outcome(coverage);
        }
    }
}

#[cfg(test)]
mod tests;

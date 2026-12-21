//! Open provider source labels are data. Only registered terminology is public.
//! A single projection keeps each coverage outcome joined to its notes and retained rows.
use crate::{NativeSourceVocabulary, Observation};
use culprit_model::{CollectorNote, EngineId, StampLookup, coverage::SourceOutcome};
use culprit_protocol::redact::{SourceLabelPolicy, SourceLabelProjector, SourceLabels as ProtocolSourceLabels};

/// Shared by snapshot redaction and every display projection of a source reference.
pub fn public_source_name(owner: &EngineId, source: &str) -> bool {
    registered_source(owner, crate::engines::native_spec_for_id(owner).source_vocabulary(), source)
}

fn registered_source(owner: &EngineId, vocabulary: &dyn NativeSourceVocabulary, source: &str) -> bool {
    source == owner.as_str()
        || matches!(source, crate::observation::SOURCE_ACQUISITION | crate::observation::PROVIDER_ACQUISITION)
        || crate::source_id::ALL.iter().any(|id| culprit_model::coverage::same_source(id, source))
        || vocabulary.declares_native_source(source)
        || !vocabulary.public_evidence_issues(source).is_empty()
}

pub(crate) struct CoreSourceLabelPolicy<'a> {
    owner: &'a EngineId,
    vocabulary: &'static dyn NativeSourceVocabulary,
    states: &'static [&'static str],
}

impl SourceLabelPolicy for CoreSourceLabelPolicy<'_> {
    fn is_registered_source(&self, source: &str) -> bool {
        registered_source(self.owner, self.vocabulary, source)
    }

    fn is_public_evidence_issue(&self, source: &str, key: &str) -> bool {
        matches!(
            (source, key),
            (crate::source_id::SESSIONS, "view.connection_outcomes.invalid")
                | (crate::source_id::RESOURCES, "collection.invalid_source")
                | (crate::source_id::WAITS, "view.wait_counters.invalid")
        ) || self
            .vocabulary
            .public_evidence_issues(source)
            .iter()
            .any(|declared| culprit_model::i18n::catalog_key_text(declared) == key)
    }

    fn public_statement_error(&self, profile: &culprit_model::Profile, error: &str) -> Option<String> {
        self.vocabulary.public_statement_error(profile, error)
    }

    fn transaction_states(&self) -> &'static [&'static str] {
        self.states
    }

    fn declares_replication_counter(&self, key: &str, native_name: &str) -> bool {
        self.vocabulary.declares_replication_counter(key, native_name)
    }
}

pub(crate) struct SourceLabels<'a, 's> {
    inner: ProtocolSourceLabels<'a, 's, CoreSourceLabelPolicy<'a>>,
    samples: &'static dyn crate::NativeSamples,
}

impl<'a, 's> SourceLabels<'a, 's> {
    pub(super) fn new(
        owner: &'a EngineId,
        vocabulary: &'static dyn NativeSourceVocabulary,
        samples: &'static dyn crate::NativeSamples,
        record_profile: Option<&'static culprit_model::Profile>,
        lookup: &'a StampLookup<'s>,
    ) -> Self {
        let states = record_profile.map_or(&[][..], culprit_model::Profile::session_states);
        let policy = CoreSourceLabelPolicy { owner, vocabulary, states };
        Self { inner: ProtocolSourceLabels::new(policy, lookup), samples }
    }

    #[cfg(test)]
    pub(super) fn for_test(owner: &'a EngineId, lookup: &'a StampLookup<'s>) -> Self {
        let spec = crate::engines::native_spec_for_id(owner);
        Self::new(owner, spec.source_vocabulary(), spec.samples(), spec.record_profile(), lookup)
    }

    pub(super) fn withholds_replication_topology_source(&self, source: &str) -> bool {
        self.inner.policy().vocabulary.withholds_replication_topology_source(source)
    }

    /// Only published reads occupy local ordinals. If the post-projection check refuses a
    /// read, a second sharing pass will see only the gap and must assign the same labels.
    pub(crate) fn try_read<T>(
        &mut self,
        project: impl FnOnce(&mut Self) -> culprit_model::error::Result<T>,
    ) -> culprit_model::error::Result<T> {
        ProtocolSourceLabels::try_read_with_owner(self, |owner| &mut owner.inner, project)
    }

    pub(super) fn statement_error(&self, profile: &culprit_model::Profile, error: &str) -> String {
        self.inner.statement_error(profile, error)
    }

    pub(super) fn transaction_states(&self) -> &'static [&'static str] {
        self.inner.transaction_states()
    }

    pub(super) fn project_replication(
        &mut self,
        sample: &mut culprit_model::replication::NativeReplicationSample,
    ) -> culprit_model::Result<()> {
        self.inner.project_replication(sample)
    }

    pub(crate) fn name(&mut self, source: &str) -> String {
        self.inner.name(source)
    }

    pub(super) fn public_evidence_issue(&self, source: &str, message: Option<&culprit_model::i18n::Message>) -> bool {
        self.inner.public_evidence_issue(source, message)
    }

    pub(super) fn note(&mut self, note: &mut CollectorNote, grammar: &culprit_model::dialect::grammar::GrammarProfile) {
        self.inner.note(note, grammar, || culprit_model::message!("core.redact.collection_omitted"));
    }

    pub(super) fn outcome(&mut self, source: &mut SourceOutcome) {
        self.inner.outcome(source, || culprit_model::message!("core.redact.collection_omitted"));
    }

    pub(super) fn observation(&mut self, observation: &mut Observation) {
        let is_valid = observation.is_valid_sample_for(self.inner.policy().owner, self.samples);
        let has_key = observation.body.has_provider_sample_key();
        self.inner.redact_observation_envelope(
            is_valid,
            has_key,
            &mut observation.key,
            &mut observation.window,
            &mut observation.identity,
            &mut observation.source,
            &mut observation.coverage,
            || culprit_model::message!("core.redact.collection_omitted"),
        );
    }
}

impl SourceLabelProjector for SourceLabels<'_, '_> {
    type Row = Observation;

    fn name(&mut self, raw: &str) -> String {
        Self::name(self, raw)
    }

    fn observation(&mut self, row: &mut Observation) {
        Self::observation(self, row);
    }

    fn try_read<T>(&mut self, project: impl FnOnce(&mut Self) -> culprit_model::Result<T>) -> culprit_model::Result<T> {
        Self::try_read(self, project)
    }
}

#[cfg(test)]
mod tests;

//! Open provider source labels are data. Only registered terminology is public.
//! A single projection keeps each coverage outcome joined to its notes and retained rows.
use crate::Observation;
use culprit_model::{CollectorNote, EngineId, StampLookup, coverage::SourceOutcome};
use culprit_protocol::redact::{SourceLabelPolicy, SourceLabelProjector, SourceLabels as ProtocolSourceLabels};

/// Shared by snapshot redaction and every display projection of a source reference.
pub fn public_source_name(owner: &EngineId, source: &str) -> bool {
    registered_source(owner, crate::engines::native_spec_for_id(owner), source)
}

fn registered_source(owner: &EngineId, native: &dyn crate::engines::NativeEngineSpec, source: &str) -> bool {
    source == owner.as_str()
        || matches!(source, crate::observation::SOURCE_ACQUISITION | crate::observation::PROVIDER_ACQUISITION)
        || crate::source_id::ALL.iter().any(|id| culprit_model::coverage::same_source(id, source))
        || native.declares_native_source(source)
        || !native.public_evidence_issues(source).is_empty()
}

pub(crate) struct CoreSourceLabelPolicy<'a> {
    owner: &'a EngineId,
    native: &'static dyn crate::engines::NativeEngineSpec,
}

impl SourceLabelPolicy for CoreSourceLabelPolicy<'_> {
    fn is_registered_source(&self, source: &str) -> bool {
        registered_source(self.owner, self.native, source)
    }

    fn is_public_evidence_issue(&self, source: &str, key: &str) -> bool {
        matches!(
            (source, key),
            (crate::source_id::SESSIONS, "view.connection_outcomes.invalid")
                | (crate::source_id::RESOURCES, "collection.invalid_source")
                | (crate::source_id::WAITS, "view.wait_counters.invalid")
        ) || self
            .native
            .public_evidence_issues(source)
            .iter()
            .any(|declared| culprit_model::i18n::catalog_key_text(declared) == key)
    }

    fn public_statement_error(&self, profile: &culprit_model::Profile, error: &str) -> Option<String> {
        self.native.public_statement_error(profile, error)
    }

    fn transaction_states(&self) -> &'static [&'static str] {
        self.native
            .record_profile()
            .map_or_else(|| self.native.transaction_states(), |profile| profile.session_states())
    }

    fn declares_replication_counter(&self, key: &str, native_name: &str) -> bool {
        self.native.declares_replication_counter(key, native_name)
    }
}

pub(crate) struct SourceLabels<'a, 's> {
    inner: ProtocolSourceLabels<'a, 's, CoreSourceLabelPolicy<'a>>,
}

impl<'a, 's> SourceLabels<'a, 's> {
    pub(super) fn new(owner: &'a EngineId, lookup: &'a StampLookup<'s>) -> Self {
        let policy = CoreSourceLabelPolicy { owner, native: crate::engines::native_spec_for_id(owner) };
        Self { inner: ProtocolSourceLabels::new(policy, lookup) }
    }

    pub(super) fn withholds_replication_topology_source(&self, source: &str) -> bool {
        self.inner.policy().native.withholds_replication_topology_source(source)
    }

    /// Only published reads occupy local ordinals. If the post-projection check refuses a
    /// read, a second sharing pass will see only the gap and must assign the same labels.
    pub(crate) fn try_read<T>(
        &mut self,
        project: impl FnOnce(&mut Self) -> culprit_model::error::Result<T>,
    ) -> culprit_model::error::Result<T> {
        let mut inner_fn = Some(project);
        // Delegate checkpoint/rollback through the underlying protocol SourceLabels.
        let ptr = self as *mut Self;
        self.inner.try_read(|_| {
            let project = inner_fn.take().expect("invoked once");
            // SAFETY: `try_read` saves a checkpoint before and rolls back after `project` returns;
            // the outer closure does not access `self.inner` concurrently.
            project(unsafe { &mut *ptr })
        })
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
        let is_valid = observation.is_valid_sample_for(self.inner.policy().owner);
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

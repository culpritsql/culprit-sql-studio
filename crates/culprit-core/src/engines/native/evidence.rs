//! What an engine's own facts of a scan say about the evidence of the checks.

use crate::SnapshotDraft;
use culprit_check_kit::evidence::requirements::{EvidenceContribution, EvidencePolicy};
use culprit_model::{Engine, LocalizedText};

pub trait NativeCheckEvidence: Send + Sync {
    /// Whether the engine's tuning advice and the measured workload are about the same work. Only then may a finding of
    /// the one explain a finding of the other.
    fn advice_covers_workload(&self, _snapshot: &crate::SnapshotDraft) -> bool {
        false
    }

    /// Settings and tuning evidence that this owner can contribute to Kit.
    fn check_contributions(
        &self,
        _source: crate::ResolvedSnapshot<'_>,
        _origin: culprit_model::SectionProvenance,
    ) -> culprit_model::error::Result<Option<culprit_check_kit::Contributions>> {
        Ok(None)
    }

    /// Why the index catalog of the judged tables is incomplete.
    fn index_catalog_problem(
        &self,
        _snapshot: &SnapshotDraft,
        _judged: &dyn Fn(&str, &str) -> bool,
    ) -> Option<LocalizedText> {
        None
    }

    /// Why the settings of this scan can't be judged.
    fn configuration_applicability_problem(&self, _snapshot: &SnapshotDraft) -> Option<LocalizedText> {
        None
    }

    fn query_has_internal_retries(&self, _snapshot: &SnapshotDraft, _query_id: &str) -> bool {
        false
    }
}

impl NativeCheckEvidence for super::Portable {}

/// What the engine declares about its evidence, with what its own facts of the scan add.
pub(crate) struct EngineEvidence {
    policy: EvidencePolicy,
    facts: &'static dyn NativeCheckEvidence,
}

impl EngineEvidence {
    pub(crate) fn of(engine: Engine) -> Self {
        Self { policy: crate::own_policies(&engine.id()).evidence, facts: crate::native_spec(engine).evidence() }
    }
}

impl EvidenceContribution<SnapshotDraft> for EngineEvidence {
    fn policy(&self) -> EvidencePolicy {
        self.policy
    }

    fn index_catalog_problem(
        &self,
        snapshot: &SnapshotDraft,
        judged: &dyn Fn(&str, &str) -> bool,
    ) -> Option<LocalizedText> {
        self.facts.index_catalog_problem(snapshot, judged)
    }

    fn configuration_applicability_problem(&self, snapshot: &SnapshotDraft) -> Option<LocalizedText> {
        self.facts.configuration_applicability_problem(snapshot)
    }

    fn query_has_internal_retries(&self, snapshot: &SnapshotDraft, query_id: &str) -> bool {
        self.facts.query_has_internal_retries(snapshot, query_id)
    }
}

//! What an engine's own facts of a scan add to the evidence of the checks.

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
}

impl NativeCheckEvidence for super::Portable {}

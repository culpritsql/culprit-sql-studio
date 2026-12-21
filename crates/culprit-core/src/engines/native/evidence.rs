//! Native evidence for check eligibility, detection and refinement.

use culprit_check_kit::evidence::requirements::EvidenceContribution;

pub trait NativeCheckEvidence: EvidenceContribution<crate::SnapshotDraft> + Send + Sync {
    /// Settings and tuning evidence that this owner can contribute to Kit.
    fn check_contributions(
        &self,
        _source: crate::ResolvedSnapshot<'_>,
        _origin: culprit_model::SectionProvenance,
    ) -> culprit_model::error::Result<Option<culprit_check_kit::Contributions>> {
        Ok(None)
    }

    /// Typed cross-boundary refinement proofs derived from this owner's native snapshot sections.
    fn refinement_inputs(&self, _snapshot: &crate::SnapshotDraft) -> culprit_checks::refine::RefinementInputs {
        Default::default()
    }
}

impl EvidenceContribution<crate::SnapshotDraft> for super::Portable {}
impl NativeCheckEvidence for super::Portable {}

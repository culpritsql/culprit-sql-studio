//! Use the same cleanup evidence rules for live checks and retained explanations.

pub trait NativeCleanup: Send + Sync {
    fn check_evidence(
        &self,
        _: crate::ResolvedSnapshot<'_>,
    ) -> culprit_model::error::Result<Vec<culprit_check_kit::maintenance::RetainedCleanup>> {
        Ok(Vec::new())
    }

    fn check_words(&self) -> Option<culprit_check_kit::maintenance::CleanupWords> {
        None
    }

    /// Explain this owner's retained cleanup population on a live or replayed snapshot.
    fn explain_snapshot(
        &self,
        _snapshot: &mut crate::SnapshotDraft,
        _out: &mut Option<culprit_model::cleanup_report::CleanupReport>,
    ) {
    }

    /// Validate an authenticated retained cleanup capture against this engine's source & partition rules.
    fn verify_capture(
        &self,
        _source: &crate::telemetry::CollectionDescription,
        _native: &crate::telemetry::StateSnapshotDescription,
        _rows: &mut dyn Iterator<Item = &crate::Observation>,
    ) -> culprit_model::Result<()> {
        Err(culprit_model::error_detail::DeliveryProblem::Integrity.error())
    }

    /// Whether a captured source group in a retained cleanup capture contributes to this engine's cleanup report.
    fn explains_source(
        &self,
        _source: &crate::telemetry::CollectionDescription,
        _native: &crate::telemetry::StateSnapshotDescription,
        _group_source: &str,
    ) -> bool {
        false
    }
}

impl NativeCleanup for super::Portable {}

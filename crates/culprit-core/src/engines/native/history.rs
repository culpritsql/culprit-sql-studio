//! Compare earlier measurements with the current snapshot and verify retained plan baselines.

pub trait NativeHistory: Send + Sync {
    /// Only an engine with a matching read needs earlier unpartitioned observations.
    fn apply_baselines(
        &self,
        _current: &mut crate::SnapshotDraft,
        _previous: &mut dyn Iterator<Item = std::borrow::Cow<'_, crate::SnapshotDraft>>,
    ) {
    }

    /// Attach prior-scan baselines to engine-specific operational observations when comparing two snapshots.
    fn compare_observations(&self, _previous: &crate::SnapshotDraft, _current: &mut crate::SnapshotDraft) {}

    /// The earlier readings that the engine's own facts are compared with.
    fn baseline_references(&self, _snapshot: &crate::SnapshotDraft) -> Vec<culprit_model::BaselineReference> {
        Vec::new()
    }

    /// An engine must opt into comparing its retained plan measurements.
    fn plan_recovery(
        &self,
        _baseline: &culprit_model::reports::digest::PlanBaseline,
        _current: &crate::SnapshotDraft,
    ) -> culprit_checks::views::verification::PlanRecovery {
        culprit_checks::views::verification::PlanRecovery::Unsupported
    }
}

impl NativeHistory for super::Portable {}

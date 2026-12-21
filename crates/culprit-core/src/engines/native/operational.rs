//! Project captured operational reads and render the corresponding local reports.

pub trait NativeOperationalReports: Send + Sync {
    /// Whether this engine projects an operational check snapshot from `dataset`.
    fn supports_dataset(&self, _dataset: crate::telemetry::NativeDataset) -> bool {
        false
    }

    /// Populate a retained check snapshot from an engine-owned native operational dataset.
    fn populate_dataset(
        &self,
        _dataset: crate::telemetry::NativeDataset,
        _original: &crate::evidence::NativeProjection<'_>,
        _snapshot: &mut crate::SnapshotDraft,
        _measured: &mut culprit_evidence::original_projection::finding::OperationalEvidence,
    ) -> culprit_model::Result<()> {
        Err(culprit_model::locate_error!(culprit_model::error_detail::DeliveryProblem::Integrity.error()))
    }

    /// Populate engine-owned operational/cleanup observations onto a retained check snapshot.
    fn populate_snapshot(
        &self,
        _original: &crate::evidence::NativeProjection<'_>,
        _header: &crate::telemetry::StateSnapshotDescription,
        _snapshot: &mut crate::SnapshotDraft,
        _measured: &mut culprit_evidence::original_projection::finding::OperationalEvidence,
    ) -> culprit_model::Result<()> {
        Ok(())
    }

    /// The caller already checked that the report accepts the dataset. A different
    /// owner at this point means the capture is inconsistent, even with no rows.
    fn explain_local_report(
        &self,
        _kind: crate::LocalCaptureAnalysisKind,
        _read: &crate::telemetry::CapturedOperationalRead,
        _context: culprit_protocol::NativeReadContext,
        _access: culprit_model::engine_access::EngineAccess,
    ) -> culprit_model::Result<crate::LocalSnapshotReport> {
        Err(culprit_model::locate_error!(culprit_model::error_detail::DeliveryProblem::Integrity.error()))
    }
}

impl NativeOperationalReports for super::Portable {}

//! Project captured operational reads and render the corresponding local reports.

pub trait NativeOperationalReports: Send + Sync {
    /// The caller already checked that the report accepts the dataset. A different
    /// owner at this point means the capture is inconsistent, even with no rows.
    fn explain_local_report(
        &self,
        _kind: crate::LocalCaptureAnalysisKind,
        _read: &crate::telemetry::VerifiedOperationalRead,
        _context: culprit_protocol::NativeReadContext,
        _access: culprit_model::engine_access::EngineAccess,
    ) -> culprit_model::Result<crate::LocalSnapshotReport> {
        Err(culprit_model::locate_error!(culprit_model::error_detail::DeliveryProblem::Integrity.error()))
    }
}

impl NativeOperationalReports for super::Portable {}

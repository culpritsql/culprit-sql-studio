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

    /// Explain an engine-owned `LocalCaptureAnalysisKind` variant from a captured operational read.
    fn explain_local_report(
        &self,
        _kind: crate::LocalCaptureAnalysisKind,
        _read: &crate::telemetry::CapturedOperationalRead,
        _context: culprit_protocol::NativeReadContext,
        _access: culprit_model::engine_access::EngineAccess,
        _out: &mut Option<culprit_model::Result<crate::LocalSnapshotReport>>,
    ) {
    }
}

impl NativeOperationalReports for super::Portable {}

impl dyn NativeOperationalReports {
    pub(crate) fn explain_local_snapshot_report_for_kind(
        kind: crate::LocalCaptureAnalysisKind,
        read: &crate::telemetry::CapturedOperationalRead,
        context: culprit_protocol::NativeReadContext,
        access: culprit_model::engine_access::EngineAccess,
    ) -> Option<culprit_model::Result<crate::LocalSnapshotReport>> {
        for owner in super::registry::builtin().entries() {
            let mut out = None;
            owner.spec.operational().explain_local_report(kind, read, context.clone(), access, &mut out);
            if out.is_some() {
                return out;
            }
        }
        None
    }
}

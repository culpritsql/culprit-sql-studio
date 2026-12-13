//! The immutable native result owns its original participant and roster even when warehouse rows are missing.
use super::{
    CapturedState, DeliveryProblem, EvidenceCapture, MaintenanceProgressSnapshot, Result, SnapshotDataset,
    SourceOutcome, invalid,
};
use crate::retained_synthesis::remap_integrity;
use crate::{MaintenanceProgressReport, collected_resource_analysis::CollectedMaintenanceProgressAnalysis};
use culprit_model::locate_error;
use culprit_protocol::DiagnosticEvidenceRef;

pub fn maintenance_progress(capture: &EvidenceCapture) -> Result<CollectedMaintenanceProgressAnalysis> {
    let evidence = CapturedMaintenance::new(capture)?;
    let mut report =
        culprit_core::analysis::maintenance_progress::explain(&evidence.snapshot, capture.is_read_complete())
            .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    evidence.qualify_report(&mut report);
    Ok(CollectedMaintenanceProgressAnalysis {
        context: culprit_evidence::original_projection::context::from_capture(capture),
        report,
    })
}

pub(super) struct CapturedMaintenance<'a> {
    capture: &'a EvidenceCapture,
    pub snapshot: MaintenanceProgressSnapshot,
    outcome: SourceOutcome,
}

impl<'a> CapturedMaintenance<'a> {
    pub(super) fn new(capture: &'a EvidenceCapture) -> Result<Self> {
        let Some((native, result)) = capture.source().observation.maintenance_progress_result() else {
            return Err(DeliveryProblem::UnsupportedSchema.error());
        };
        if !result.is_valid_source(capture.source(), native) || !capture.source().partition_is_consistent() {
            return Err(locate_error!(invalid()));
        }
        culprit_evidence::original_projection::references::validate_capture(capture)?;
        let input = CapturedState::new(capture, SnapshotDataset::MaintenanceProgress)?;
        input.database()?;
        let observations = input.rows()?.into_iter().cloned().collect::<Vec<_>>();
        let outcome = input.outcome(observations.len())?;
        let snapshot = MaintenanceProgressSnapshot {
            source: input.coverage.source.clone(),
            context: result.read_context(capture.source(), native),
            coverage: input.coverage.clone(),
            result: result.clone(),
            observations,
        };
        if !snapshot.is_valid_read(capture.is_read_complete()) {
            return Err(locate_error!(invalid()));
        }
        Ok(Self { capture, snapshot, outcome })
    }

    /// Receipt linkage is required only for composition; standalone native points do not need durable revisions.
    pub(super) fn observation_reference(&self) -> Result<Option<DiagnosticEvidenceRef>> {
        match self.capture.records() {
            [] => Ok(None),
            [record] => culprit_evidence::original_projection::references::from_record(self.capture, record).map(Some),
            _ => Err(locate_error!(invalid())),
        }
    }

    pub(super) fn qualify_report(&self, report: &mut MaintenanceProgressReport) {
        report.source_state = self.outcome.state;
        report.source_reason = self.outcome.reason_text().map(str::to_owned);
    }
}

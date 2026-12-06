//! Jobs use the original native descriptor and retained rows; no current definition or worker is consulted.
use super::{
    CapturedState, DeliveryProblem, EvidenceCapture, Result, Roster, SnapshotDataset, TelemetryRecord, invalid,
};
use crate::evidence::NativeProjection;
use crate::retained_synthesis::remap_integrity;
use crate::{collected_resource_analysis::CollectedJobsAnalysis, facts::EngineFact, locate_error};
use culprit_evidence::original_projection::OriginalProjection;
pub fn jobs_in(capture: &EvidenceCapture, roster: &crate::Roster) -> Result<CollectedJobsAnalysis> {
    CapturedState::sources(capture, SnapshotDataset::Jobs)?;
    let original = capture.verified_original()?;
    let snapshot = from_original(&original)?;
    culprit_evidence::original_projection::admit_records_in(
        original.source(),
        original.records().iter().map(|row| row.row()),
        roster,
    )?;
    let owner = roster.require(&capture.source().target.engine())?;
    let report = culprit_core::analysis::jobs::explain(&snapshot, crate::EngineAccess::admitted(owner), roster)
        .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    let section = culprit_core::analysis::jobs::retained_section(owner, &report)?;
    Ok(CollectedJobsAnalysis {
        context: crate::retained_synthesis::collected_context::from_capture(capture),
        report,
        section,
    })
}
/// Recover a typed read from its authenticated original for structural validation.
pub fn from_original(original: &dyn OriginalProjection<NativeProjection>) -> Result<EngineFact> {
    if original.source().observation.snapshot().is_none_or(|snapshot| snapshot.dataset != SnapshotDataset::Jobs) {
        return Err(DeliveryProblem::UnsupportedSchema.error());
    }
    let rows = original
        .records()
        .iter()
        .map(|row| {
            let TelemetryRecord::Operational(native) = &row.row().record else {
                return Err(locate_error!(invalid()));
            };
            Ok(native.clone())
        })
        .collect::<Result<Vec<_>>>()?;
    EngineFact::jobs_from_source(original.source(), rows, original.is_read_complete())
        .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))
}

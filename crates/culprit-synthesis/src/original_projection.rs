//! Convert selected, authenticated originals into inputs for native operational analysis.
use culprit_core::evidence::NativeProjection;
use culprit_core::telemetry::{CapturedOperationalRead, CapturedSnapshotPosition, TelemetryRecord};
use culprit_evidence::original_projection::OriginalProjection;
use culprit_model::{Result, error_detail::DeliveryProblem, locate_error};

/// Reconstruct selected operational observations for native analysis.
pub fn operational_read(original: &dyn OriginalProjection<NativeProjection>) -> Result<CapturedOperationalRead> {
    let records = original.records();
    let mut positions = Vec::new();
    let mut observations = Vec::new();
    let mut selected =
        records.iter().filter(|row| matches!(row.row().record, TelemetryRecord::Operational(_))).collect::<Vec<_>>();
    selected.sort_by_key(|row| row.row_ordinal());
    for row in selected {
        let TelemetryRecord::Operational(observation) = &row.row().record else {
            return Err(locate_error!(DeliveryProblem::Integrity.error()));
        };
        positions.push(CapturedSnapshotPosition::from_export(row.row(), row.row_ordinal())?);
        observations.push(observation.clone());
    }
    CapturedOperationalRead::captured(
        original.source().clone(),
        original.original().clone(),
        positions,
        observations,
        original.is_read_complete(),
    )
}

//! Convert selected, authenticated originals into inputs for native operational analysis.
use crate::evidence::NativeProjection;
use crate::telemetry::{CapturedOperationalRead, CapturedSnapshotPosition, TelemetryRecord};
use culprit_evidence::original_projection::{OriginalProjection, references::ordered_stream};
use culprit_model::{Result, error_detail::DeliveryProblem, locate_error};
use culprit_protocol::TelemetryStream;

/// Reconstruct selected operational observations for native analysis.
pub fn operational_read(original: &dyn OriginalProjection<NativeProjection>) -> Result<CapturedOperationalRead> {
    let selected = ordered_stream(original, TelemetryStream::OperationalSamples)?;
    let mut positions = Vec::with_capacity(selected.len());
    let mut observations = Vec::with_capacity(selected.len());
    for row in selected {
        let TelemetryRecord::Operational(observation) = &row.row().record else {
            return Err(locate_error!(DeliveryProblem::Integrity.error()));
        };
        positions.push(CapturedSnapshotPosition {
            row_ordinal: row.row_ordinal(),
            payload_sha256: row.native_payload_sha256().into(),
        });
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

//! Bind original receipts to their native scope and reconstruct selected observations.
use crate::evidence::NativeProjection;
use crate::telemetry::{CapturedOperationalRead, CapturedSnapshotPosition, TelemetryRecord};
use culprit_evidence::original_projection::{
    OriginalProjection,
    references::{ordered_stream, validate_projection},
};
use culprit_model::{Result, error_detail::DeliveryProblem, locate_error};
use culprit_protocol::{CapturedRange, TelemetryStream};

/// Recheck the exact selected streams, positions and digests before borrowing
/// a native payload. An earlier settings comparison input may not be a catalog head.
pub(super) fn verified_range(original: &dyn OriginalProjection<NativeProjection>) -> Result<CapturedRange> {
    let source = original.source();
    let range = source.captured_range()?;
    validate_projection(original, &range.scope_id, source.observation.collection().streams())?;
    Ok(range)
}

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

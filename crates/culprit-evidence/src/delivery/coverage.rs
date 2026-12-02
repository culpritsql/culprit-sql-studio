use super::contract::*;
use culprit_core::locate_error;
use culprit_core::{Result, telemetry::DeliveryProblem};
pub fn coverage_key(range: &culprit_core::telemetry::CapturedRange) -> Result<Option<String>> {
    if !valid_digest(&range.scope_id) {
        return Err(locate_error!(DeliveryProblem::Integrity.error(), "evidence.coverage_key.scope_digest"));
    }
    if matches!(range.range, culprit_core::telemetry::TelemetryRange::Current) {
        return Ok(None);
    }
    let canonical = range.range.canonical()?;
    let bytes = serde_json::to_vec(&(&range.scope_id, canonical))
        .map_err(|_| locate_error!(DeliveryProblem::Integrity.error(), "evidence.coverage_key.serialize"))?;
    if bytes.len() > culprit_core::telemetry::MAX_CURSOR_BYTES {
        return Err(locate_error!(DeliveryProblem::Capacity.error()));
    }
    Ok(Some(culprit_core::telemetry::digest(&bytes)))
}

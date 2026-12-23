//! Archive acknowledgement retires local replay metadata; the recovery pending index owns old work admission.

use super::*;

pub(crate) use capture_journal::retention::diagnostic_generation as generation;

pub(crate) fn archived_capture(tx: &CaptureTx<'_>, capture: &capture_journal::Capture) -> Result<()> {
    if capture.request.collection() == TelemetryCollection::Diagnostics {
        stored::release_archived_heads(tx, &capture.identity.observation_id)?;
    }
    archived(tx, &capture.identity.observation_id)
}

pub(crate) fn archived(tx: &CaptureTx<'_>, observation_id: &str) -> Result<()> {
    stored::archived(tx, observation_id)?;
    compact(tx)
}

pub(crate) fn compact(tx: &CaptureTx<'_>) -> Result<()> {
    stored::compact::<DiagnosticEpisode>(tx)
}

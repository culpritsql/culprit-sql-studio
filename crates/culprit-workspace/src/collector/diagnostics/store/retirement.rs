//! Archive acknowledgement retires local replay metadata; the recovery pending index owns old work admission.

use super::*;
use culprit_model::locate_error;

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
    stored::compact(tx, protect_checkpoint)
}

fn protect_checkpoint(protected: &mut BTreeSet<String>, json: &str) -> Result<()> {
    let checkpoint: DiagnosticCheckpoint = decode(json)?;
    if !checkpoint.is_valid() {
        return Err(locate_error!(integrity()));
    }
    protected.insert(checkpoint.input.capture.observation_id.clone());
    for reference in super::journal::checkpoint_references(&checkpoint) {
        protected.insert(reference.capture.observation_id.clone());
    }
    for episode in &checkpoint.episodes {
        for result in episode.source_read_captures() {
            protected.insert(result.capture.observation_id.clone());
        }
        if let Some(recovery) = &episode.recovery {
            protected.insert(recovery.capture().capture.observation_id.clone());
            if let DiagnosticRecoveryProof::FocusedParticipantGone { parent, .. } = recovery {
                protected.insert(parent.capture.observation_id.clone());
            }
        }
    }
    Ok(())
}

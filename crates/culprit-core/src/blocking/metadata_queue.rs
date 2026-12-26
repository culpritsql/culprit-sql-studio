//! Who queues for a lock, from the engine's record of each lock or from a read of its own.
use super::NativeLockResource;
use crate::telemetry::ActivityFrameEvidence;
use culprit_model::Result;
use culprit_protocol::blocking::queue as proof;

pub type MetadataQueueCascade = proof::MetadataQueueCascade<NativeLockResource>;
pub type MetadataQueueEvidence = proof::MetadataQueueEvidence<NativeLockResource>;

pub fn metadata_queue(frame: &ActivityFrameEvidence<'_>) -> Result<MetadataQueueEvidence> {
    match frame.source().own_lock_read() {
        Some((read, _)) => read.lock_queue(frame),
        None => culprit_checks::blocking::metadata_queue(&frame.blocking_frame()),
    }
}

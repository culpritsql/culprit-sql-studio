//! An engine's own read of who queues for a lock. Most engines record the queue beside each lock and need none.
use super::{EngineFact, ask};
use crate::{
    blocking::{MetadataQueueEvidence, NativeLockEvidence},
    telemetry::{ActivityBlockingFocusResult, ActivityFrameEvidence, SessionNativeContext},
};
use culprit_model::{Result, error_detail::CollectionStop};
use culprit_protocol::blocking::own_lock::{HostLock, OwnLockRead};

impl EngineFact {
    /// What the read found out about the request that it was asked about.
    pub(crate) fn asked_lock_wait(&self) -> Option<&ActivityBlockingFocusResult> {
        ask!(lock_reads, self, |own| own.asked(), None)
    }

    pub(crate) fn accepts_lock_frame(&self, frame: &ActivityFrameEvidence<'_>) -> bool {
        ask!(lock_reads, self, |own| own.accepts_frame(frame), false)
    }

    pub(crate) fn lock_queue(&self, frame: &ActivityFrameEvidence<'_>) -> Result<MetadataQueueEvidence> {
        ask!(lock_reads, self, |own| queue_of(own, frame), Err(CollectionStop::InvalidPage.error()))
    }
}

fn queue_of<Own>(own: &Own, frame: &ActivityFrameEvidence<'_>) -> Result<MetadataQueueEvidence>
where
    Own: OwnLockRead<SessionNativeContext, NativeLockEvidence>,
    NativeLockEvidence: HostLock<Own::Lock>,
{
    Ok(own.queue(frame)?.map_resource(<NativeLockEvidence as HostLock<Own::Lock>>::resource))
}

//! An engine's own read of who queues for a lock. Most engines record the queue beside each lock and need none.
use super::{EngineFact, ask};
use crate::{
    blocking::MetadataQueueEvidence,
    telemetry::{ActivityBlockingFocusResult, ActivityFrameEvidence},
};
#[cfg(engine_answers = "lock_reads")]
use crate::{blocking::NativeLockEvidence, telemetry::SessionNativeContext};
use culprit_model::{Result, error_detail::CollectionStop};
#[cfg(engine_answers = "lock_reads")]
use culprit_protocol::blocking::own_lock::{HostLock, OwnLockRead};

#[cfg_attr(
    not(engine_answers = "lock_reads"),
    expect(unused_variables, reason = "Only selected engines consume these arguments.")
)]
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

#[cfg(engine_answers = "lock_reads")]
fn queue_of<Own>(own: &Own, frame: &ActivityFrameEvidence<'_>) -> Result<MetadataQueueEvidence>
where
    Own: OwnLockRead<SessionNativeContext, NativeLockEvidence>,
    NativeLockEvidence: HostLock<Own::Lock>,
{
    Ok(own.queue(frame)?.map_resource(<NativeLockEvidence as HostLock<Own::Lock>>::resource))
}

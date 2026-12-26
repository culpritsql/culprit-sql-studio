//! What Culprit asks an engine about the lock that a request waits for. The engine answers in its Knowledge.
use super::{output::OutputLock, queue::MetadataQueueEvidence, queue::QueueLock};
use crate::{
    CollectionTarget,
    activity::{ActivityBlockingFocusResult, ActivityFrameEvidence, ActivityFrameSource, ActivityLock, RequestPoint},
    own_rows::Lends,
};
use culprit_model::{ActivityKey, NativeIdentity, ObservationBounds, Result};

/// What the read of a lock was asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockQuestion {
    /// Who blocks this request, and who blocks them. Every engine is asked this in the same way.
    WhoBlocksWhom,
    /// A question that only this engine has, because its server can't say who waits for whom.
    OwnOfEngine,
}

/// The read that recorded a lock.
pub struct LockRead<'a> {
    pub target: &'a CollectionTarget,
    pub bounds: ObservationBounds,
    /// The request whose wait the read was about, and the statement that it ran.
    pub asked: &'a ActivityKey,
    pub statement: Option<&'a NativeIdentity>,
    pub question: LockQuestion,
}

/// What one engine recorded about a lock wait.
pub trait OwnLock: QueueLock + OutputLock<Relation = <Self as QueueLock>::Resource> {
    /// The request that waits.
    fn waiter(&self) -> &ActivityKey;
    /// Whether this read can have recorded it: from this engine, in the time of the read, and about what it was asked.
    fn fits_read(&self, read: &LockRead<'_>) -> bool;
}

/// The host's union of all engines' locks, as far as one engine may look into it.
pub trait HostLock<Own: OwnLock>: QueueLock + Lends<Own> {
    /// What this engine's lock is about, as the host keeps it.
    fn resource(own: Own::Resource) -> Self::Resource;
}

/// A read with which an engine finds out who stands in a queue, because its server can't say who waits for whom. Its rows
/// only make sense together with the request that it was asked about.
pub trait OwnLockRead<N, L: ActivityLock> {
    /// The lock that such a read records.
    type Lock: OwnLock;
    /// What the read found out about the request. `None` if the fact is no such read.
    fn asked(&self) -> Option<&ActivityBlockingFocusResult<RequestPoint<N, L>>>;
    /// Whether the rows are everybody whom the read was about, and nobody else.
    fn accepts_frame<Source: ActivityFrameSource<RequestPoint<N, L>>>(
        &self,
        frame: &ActivityFrameEvidence<'_, RequestPoint<N, L>, Source>,
    ) -> bool;
    /// Who stands in the queue. It fails if the frame isn't this read's.
    fn queue<Source: ActivityFrameSource<RequestPoint<N, L>>>(
        &self,
        frame: &ActivityFrameEvidence<'_, RequestPoint<N, L>, Source>,
    ) -> Result<MetadataQueueEvidence<<Self::Lock as QueueLock>::Resource>>;
}

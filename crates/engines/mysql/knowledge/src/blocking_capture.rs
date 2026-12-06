//! Held native participants and lock evidence before the host attaches the original receipt.

use crate::{metadata_locks::MysqlMetadataLockPoint, session_context::MysqlSessionContext};
use culprit_model::{
    ActivityKey, NativeIdentity,
    identity::{BlockingRequestState, FocusedRequestBinding, FocusedRequestMembership},
    wait_resources::ObservedWaitResource,
};
use culprit_protocol::{
    NativeReadContext,
    activity::{ActivityFrameParticipant, ActivityPoint, ActivityWaitOwner, BlockingClosureStatus, LockWait},
};

pub const SOURCE: &str = "mysql-blocking";
pub const MAX_NATIVE_DEPTH: u32 = 1;

#[derive(Clone, Copy)]
pub enum BlockingDetail {
    Blocking,
    MetadataLocks,
}

#[derive(Clone)]
pub struct BlockingParticipant {
    pub point: ActivityPoint<MysqlSessionContext>,
    pub lock: Option<BlockingLocks>,
}

#[derive(Clone, Default)]
pub struct BlockingLocks {
    pub owners: Vec<ActivityWaitOwner>,
    pub resources: Vec<LockWait<MysqlMetadataLockPoint>>,
    pub identified: Vec<ObservedWaitResource>,
}

impl ActivityFrameParticipant for BlockingParticipant {
    fn activity_key(&self) -> &ActivityKey {
        &self.point.key
    }

    fn current_statement_identity(&self) -> Option<&NativeIdentity> {
        self.point.statement_identity.as_ref()
    }

    fn blocking_owners(&self) -> &[ActivityWaitOwner] {
        self.lock.as_ref().map_or_else(|| &[][..], |lock| lock.owners.as_slice())
    }

    fn is_valid(&self) -> bool {
        self.point.is_valid()
    }

    fn has_session_generation_authority(&self) -> bool {
        self.point.has_session_generation_authority()
    }
}

pub struct BlockingCapture {
    pub detail: BlockingDetail,
    pub context: NativeReadContext,
    pub at: String,
    pub participants: Vec<BlockingParticipant>,
    pub binding: FocusedRequestBinding,
    pub membership: FocusedRequestMembership,
    pub request_end: BlockingRequestState,
    pub status: BlockingClosureStatus,
    pub limited: bool,
}

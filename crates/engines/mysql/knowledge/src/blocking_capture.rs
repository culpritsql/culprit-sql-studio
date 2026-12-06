//! Held native participants and lock evidence before the host attaches the original receipt.

use crate::activity::MysqlActivityPoint;
use culprit_model::identity::{BlockingRequestState, FocusedRequestBinding, FocusedRequestMembership};
use culprit_protocol::{NativeReadContext, activity::BlockingClosureStatus};

pub const SOURCE: &str = "mysql-blocking";
pub const MAX_NATIVE_DEPTH: u32 = 1;

#[derive(Clone, Copy)]
pub enum BlockingDetail {
    Blocking,
    MetadataLocks,
}

pub struct BlockingCapture {
    pub detail: BlockingDetail,
    pub context: NativeReadContext,
    pub at: String,
    pub participants: Vec<MysqlActivityPoint>,
    pub binding: FocusedRequestBinding,
    pub membership: FocusedRequestMembership,
    pub request_end: BlockingRequestState,
    pub status: BlockingClosureStatus,
    pub limited: bool,
}

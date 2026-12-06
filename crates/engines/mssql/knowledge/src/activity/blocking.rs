//! Native coordinates selected from a blocking parent and the completed bounded follow-up.
use super::MssqlActivityPoint;
use culprit_model::{NativeActivityIdentity, identity::BlockingRequestState};
use culprit_protocol::{
    activity::{ActivityFrame, BlockingClosureDescription},
    request_work::{FocusedRequestOutcome, NativeRequestOrigin},
};

pub const SOURCE: &str = "mssql-blocking";

pub struct BlockingLookup {
    pub origin: NativeRequestOrigin,
    pub epoch: String,
    pub query_hash: Option<String>,
    pub owner_sessions: Vec<NativeActivityIdentity>,
}

pub struct BlockingRead {
    pub frame: ActivityFrame<MssqlActivityPoint>,
    pub outcome: FocusedRequestOutcome,
    pub request_end: BlockingRequestState,
    pub closure: BlockingClosureDescription,
}

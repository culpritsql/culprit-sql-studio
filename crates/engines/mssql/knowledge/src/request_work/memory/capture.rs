//! Original request coordinates and rows from the held execution-grant source.
use super::NativeExecutionGrant;
use culprit_model::NativeIdentity;
use culprit_protocol::{LocalResourceReadScope, NativeReadContext, request_work::NativeRequestOrigin};

pub struct GrantLookup {
    pub origin: NativeRequestOrigin,
    pub epoch: String,
    /// The output-wait investigation also requires this qualified local execution owner.
    pub execution: Option<LocalResourceReadScope>,
}

pub enum GrantParticipants {
    Observed { subject: NativeIdentity, resource: Option<NativeIdentity>, peers: Vec<NativeIdentity> },
    NotObserved,
    Unverified,
}

pub struct GrantRead {
    pub context: NativeReadContext,
    pub complete_scope: bool,
    pub participants: Option<GrantParticipants>,
    pub grants: Vec<NativeExecutionGrant>,
}

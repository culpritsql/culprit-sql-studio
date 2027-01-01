//! What a follow-up asks about a blocking, taken from the poll that saw it.
use super::validate_blocking_focus;
use crate::activity::reads::held::blocking::{ChainEnd, RecordedWork, WantedName};
use culprit_model::{NativeActivityIdentity, Result};
use culprit_protocol::activity::{AskedChain, ChainMember};
use culprit_protocol::request_work::NativeRequestOrigin;

pub struct BlockingLookup {
    pub origin: NativeRequestOrigin,
    /// `None` if the server hid it from the poll.
    pub epoch: Option<String>,
    pub query_hash: Option<String>,
    /// Without a lock there is no chain to follow. The question is then only about what the poll had recorded.
    pub waits_for_lock: bool,
    pub owner_sessions: Vec<NativeActivityIdentity>,
    /// What the poll had recorded of everybody in the question.
    pub recorded: Vec<RecordedWork>,
    /// Those of them for whom others waited, and who waited for nobody.
    pub ends: Vec<ChainEnd>,
    /// The locks that they waited for, whose names nobody knows yet.
    pub locks: Vec<WantedName>,
}

impl BlockingLookup {
    pub fn from_focus<SessionCtx, Lock>(
        focus: &culprit_protocol::activity::ActivityRequestFocus<
            culprit_protocol::activity::RequestPoint<SessionCtx, Lock>,
        >,
        chain: &AskedChain,
    ) -> Result<Self>
    where
        SessionCtx: culprit_protocol::activity::RequestSession,
        Lock: culprit_protocol::activity::ActivityLock,
    {
        validate_blocking_focus(
            focus.has_others_to_ask_about(),
            &focus.source,
            &focus.target,
            focus.original.has_session_generation_authority_for_profile(&culprit_mssql_portable::PROFILE),
            focus.database_writable,
            &focus.partition,
        )?;
        if !focus.accepts_chain(chain) {
            return Err(culprit_protocol::CollectionStop::InvalidPage.error());
        }
        let owners = focus
            .original
            .wait
            .iter()
            .flat_map(|wait| &wait.owners)
            .filter_map(culprit_protocol::ActivityWaitOwner::session);
        let own = std::iter::once(ChainMember::of(&focus.original));
        let asked = own.chain(chain.members.iter().cloned()).collect::<Vec<_>>();
        Ok(Self {
            recorded: asked.iter().filter_map(|member| RecordedWork::in_chain(member, chain)).collect(),
            ends: ChainEnd::all_in(&asked),
            locks: asked.iter().filter_map(WantedName::of).collect(),
            origin: focus.request_origin().into_owned(),
            epoch: focus.epoch.clone(),
            query_hash: focus.original.query_hash.clone(),
            owner_sessions: owners.collect(),
            waits_for_lock: focus.is_blocking_focus(),
        })
    }
}

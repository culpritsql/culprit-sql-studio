//! A pending gate, a granted holder and a directly reported wait owner are distinct
//! native roles. Only a sole current request may supply optional statement context.
use super::{BlockingFrame, queue::MetadataQueueEvidence};
use crate::{
    ActivityWaitOwner, BlockingObservation, NativeReadContext,
    activity::{ActivityBlockingFocusResult, ActivityFrameEntry},
};
use culprit_model::{ActivityKey, Result, error_detail::CollectionStop};
use std::collections::BTreeSet;

pub enum Participant<'a> {
    Gate { gate: &'a ActivityKey, waiter: &'a ActivityKey },
    Holder { holder: &'a ActivityKey, gate: &'a ActivityKey },
    Owner { owner: &'a ActivityWaitOwner, waiter: &'a ActivityKey, context: Option<&'a ActivityKey> },
}

impl<'a, Row: ActivityFrameEntry> BlockingFrame<'a, Row> {
    pub fn participants<Resource, Candidate>(
        &self,
        context: &NativeReadContext,
        result: &'a ActivityBlockingFocusResult<Row>,
        relationships: &'a [BlockingObservation],
        queue: &'a MetadataQueueEvidence<Resource, Candidate>,
    ) -> Result<Vec<Participant<'a>>> {
        let waiter = result.focus.original.activity_key();
        let mut participants = Vec::new();
        let mut gates = BTreeSet::new();
        for case in queue.affecting(waiter) {
            let gate = &case.gatekeeper;
            gates.insert(&gate.session);
            participants.push(Participant::Gate { gate, waiter });
            for holder in &case.holders {
                participants.push(Participant::Holder { holder: &holder.actor, gate });
            }
        }
        if !result.observed_locally(context) {
            return Ok(participants);
        }
        if !self.index.by_key().contains_key(waiter) {
            return Err(CollectionStop::InvalidPage.error());
        }
        for owner in relationships.iter().filter_map(|edge| edge.identified_owner_of(waiter)) {
            let session = owner.session();
            if session.as_ref().is_some_and(|identity| gates.contains(identity)) {
                continue;
            }
            let context = session
                .as_ref()
                .and_then(|identity| self.index.sole_session_member(identity))
                .map(ActivityFrameEntry::activity_key);
            participants.push(Participant::Owner { owner, waiter, context });
        }
        Ok(participants)
    }
}

//! What later polls add to an answer. The answer starts with the poll that opened the incident, and the questions
//! about it follow within seconds, so everything in it is about the beginning of a wait that can go on for an hour.
use super::{CaseExplanation, Role, verdict};
use culprit_model::Counter;
use culprit_protocol::derived_diagnosis::participants::{DerivedActor, DerivedParticipant, DerivedParticipants};

/// How long the requests of the case had waited at a later poll.
#[derive(Clone, Debug, PartialEq)]
pub(super) struct StillWaiting {
    pub longest_ms: Counter,
    /// All of them together at that moment.
    pub waited_ms: u64,
    /// Nobody was at the end of the wait whom the answer doesn't have there as well.
    pub for_the_same: bool,
}

impl CaseExplanation {
    /// Nobody is added: `later` is what one poll saw, and it can't say what the questions about the first one found out.
    pub fn seen_later(&mut self, later: &DerivedParticipants) {
        self.case.still_waiting.extend(still_waiting(&self.case.participants, later));
    }
}

fn still_waiting(case: &DerivedParticipants, later: &DerivedParticipants) -> Option<StillWaiting> {
    let is_known =
        |one: &DerivedParticipant| one.actor.is_some() && case.entries.iter().any(|then| then.actor == one.actor);
    let mut known = later.clone();
    known.entries.retain(is_known);
    known.edges.retain(|edge| known.entries.iter().any(|one| one.id() == edge.waiter));
    known.shared_waits.retain(|wait| case.shared_waits.iter().any(|then| then.waited_for == wait.waited_for));
    let moments = verdict::moments(&known);
    let longest_ms = moments.values().filter_map(|moment| moment.longest_ms).max()?;
    let waited_ms = moments.values().map(|moment| moment.waited_ms).max().unwrap_or_default();
    let is_end = |one: &&DerivedParticipant| {
        [Role::HeadBlocker, Role::LastKnownBlocker, Role::Holder].into_iter().any(|role| one.is(role))
    };
    let session = |one: &DerivedParticipant| one.actor.as_ref().and_then(DerivedActor::session);
    let was_end = |now: &DerivedParticipant| {
        let mut then = case.entries.iter().filter(is_end);
        session(now).is_some() && then.any(|then| session(then) == session(now))
    };
    let for_the_same = later.entries.iter().filter(is_end).all(was_end);
    Some(StillWaiting { longest_ms, waited_ms, for_the_same })
}

#[cfg(test)]
mod tests;

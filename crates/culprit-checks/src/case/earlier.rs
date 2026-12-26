//! What an incident's answer takes over from the one before it. An original that the earlier one read can be gone by now.
use super::{Before, CaseExplanation, Role};
use culprit_model::{Result, i18n::Message, message};
use culprit_protocol::derived_diagnosis::{
    DerivedImpact,
    explanation::IncidentExplanation,
    participants::{DerivedActor, DerivedParticipant, DerivedParticipants},
};

impl CaseExplanation {
    /// Starts with everybody and everything that the earlier answer named, and with what it said the case cost. Whatever is
    /// read now adds to it. If every original that the incident links to is here, its sentences are said again from what is
    /// in there now. Otherwise the earlier ones still hold.
    pub fn after(mut earlier: IncidentExplanation, impact: DerivedImpact, originals: Originals) -> Result<Self> {
        let mut next = Self::default();
        let mut participants = std::mem::take(&mut earlier.participants);
        next.case.before = Some(Before {
            omitted_entries: std::mem::take(&mut participants.omitted_entries),
            omitted_edges: std::mem::take(&mut participants.omitted_edges),
            omitted_shared_waits: std::mem::take(&mut participants.omitted_shared_waits),
            impact,
        });
        next.case.merge(participants)?;
        // What is missing stays missing.
        if earlier.limitations.contains(&not_kept()) {
            next.miss_the_earlier_answer();
        }
        next.earlier = (originals != Originals::AllAreHere).then_some((earlier, originals));
        Ok(next)
    }

    /// It goes without its evidence, because a part of that belongs to something else.
    pub fn go_without_evidence(&mut self) {
        self.add_limitation(message!("view.synthesis.limit.evidence_refused"));
    }

    /// There was one, and nobody can say any more what it had.
    pub fn miss_the_earlier_answer(&mut self) {
        self.add_limitation(not_kept());
    }
}

/// Whether the originals that an incident links to can still be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Originals {
    AllAreHere,
    SomeAreGone,
    /// One of them doesn't belong to the incident, so none of them is used.
    OneIsRefused,
}

/// Whether an answer is still true for a later poll: everybody who held others up is still there, as the same session in
/// the same transaction. The number of a session alone can be used again.
pub fn still_holds(answer: &DerivedParticipants, now: Option<&DerivedParticipants>) -> bool {
    let held_others_up =
        |one: &&DerivedParticipant| one.actor.is_some() && one.all_roles().into_iter().any(Role::had_part);
    answer.entries.iter().filter(held_others_up).all(|then| {
        let session = |one: &DerivedParticipant| one.actor.as_ref().and_then(DerivedActor::session);
        let is_same = |now: &&DerivedParticipant| session(then).is_some() && session(now) == session(then);
        now.into_iter().flat_map(|now| &now.entries).filter(is_same).any(|now| is_same_work(then, now))
    })
}

fn is_same_work(then: &DerivedParticipant, now: &DerivedParticipant) -> bool {
    let request = |one: &DerivedParticipant| one.actor.as_ref().and_then(DerivedActor::request).cloned();
    let transaction =
        |one: &DerivedParticipant| one.sightings.iter().rev().find_map(|seen| seen.transaction.as_ref()?.id.clone());
    match (transaction(then), transaction(now)) {
        (None, None) => request(then).is_some() && request(then) == request(now),
        (then, now) => then == now,
    }
}

fn not_kept() -> Message {
    message!("view.synthesis.limit.earlier_answer_not_kept")
}

/// A sentence that is said again takes the place of the one from then. The others still hold: each says what was seen.
pub(super) fn add_unsaid(now: &mut IncidentExplanation, earlier: IncidentExplanation, originals: Originals) {
    let IncidentExplanation { victim_summary, claims, action, verify, machines, .. } = earlier;
    now.victim_summary = now.victim_summary.take().or(victim_summary);
    now.action = now.action.take().or(action);
    now.verify = now.verify.take().or(verify);
    now.machines = now.machines.take().or(machines);
    let is_unsaid = |(_, claim): &(_, _)| !now.claims.iter().any(|(_, said)| said.restates(claim));
    let unsaid: Vec<_> = claims.into_iter().filter(is_unsaid).collect();
    now.claims.splice(0..0, unsaid);
    if originals == Originals::SomeAreGone {
        now.add_limitation(message!("view.synthesis.limit.earlier_answer"));
    }
}

#[cfg(test)]
mod tests;

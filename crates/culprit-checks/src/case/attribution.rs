//! How far the cause of a case is known. It is decided for each time at which somebody was at the end of a wait, because a
//! proof from one look says nothing about another one.
use super::{Case, DerivedParticipant, Role, Statement, Status, holders, holds, proves};
use culprit_model::derived_diagnosis::DerivedWaitBasis;
use culprit_protocol::derived_diagnosis::{
    participants::{
        DerivedNarrowing, DerivedRelation, DerivedSighting, DerivedWaitEdge, DerivedWhen, ResponsiblePart, ShownFor,
    },
    responsibility::StatementEvidence,
};

/// Somebody who can be the reason why the others waited at one time, and what counts for that time.
pub(super) struct End<'c> {
    pub entry: &'c DerivedParticipant,
    pub when: &'c DerivedWhen,
    pub role: Role,
    pub known: Known<'c>,
    /// The server didn't say of anybody that they waited for it. The read concluded it.
    pub is_concluded: bool,
    /// Nobody else in the server's list can be the one, and somebody can be missing there.
    pub is_only_candidate: bool,
}

/// Its statements that count for one time and one role.
pub(super) struct Known<'c> {
    pub proven: Vec<&'c Statement>,
    /// Each has a proof, and another proof contradicts it.
    pub disputed: Vec<&'c Statement>,
    pub supported: Vec<&'c Statement>,
    pub narrowed: Vec<&'c DerivedNarrowing>,
}

impl Case {
    /// Only the end of a chain can confirm why it formed. A proof further up explains the wait right behind it. If
    /// something else is responsible, the statements that contributed most are named and aren't the cause. What only likely
    /// had a part counts as long as nobody is known.
    pub(super) fn attribution(&self) -> Status {
        let part = if self.has_a_proven_part() { Status::PartConfirmed } else { Status::Unestablished };
        match self.ends().iter().map(End::status).fold(part, Status::max) {
            Status::Unestablished if !self.participants.parts.is_empty() => Status::CandidatesOnly,
            known => known,
        }
    }

    /// What only likely had a part, if the case knows nothing better.
    pub(super) fn likely_part(&self) -> Option<&ResponsiblePart> {
        let is_known = |end: &End| end.status() != Status::Unestablished;
        let part = self.participants.parts.first().filter(|_| !self.has_a_proven_part())?;
        (!self.ends().iter().any(is_known)).then_some(part)
    }

    fn has_a_proven_part(&self) -> bool {
        self.participants.parts.iter().any(|part| !part.is_only_likely())
    }

    /// What proves the statements that are responsible. Nothing, if none is.
    pub(super) fn confirmed_by(&self) -> Vec<StatementEvidence> {
        let ends = self.ends();
        let confirmed = ends.iter().filter(|end| end.status() == Status::StatementConfirmed);
        let proven = confirmed.flat_map(|end| &end.known.proven);
        let proofs = proven.filter_map(|known| match known {
            Statement::Responsible { statement } => Some(statement.proof().kind()),
            _ => None,
        });
        proofs.collect()
    }

    /// Everybody who was the end of a wait at one look, and as what.
    pub(super) fn places_of_ends(&self) -> impl Iterator<Item = (&DerivedParticipant, &DerivedWhen, Role)> {
        let blocks = [Role::HeadBlocker, Role::LastKnownBlocker, Role::IntermediateBlocker];
        let has_chain = self.participants.entries.iter().any(|entry| blocks.iter().any(|role| entry.is(*role)));
        let is_free = !has_chain && !self.has_a_proven_part();
        let roles = self.participants.entries.iter().flat_map(|entry| {
            entry.roles.iter().flat_map(move |at| at.roles.iter().map(move |role| (entry, &at.when, *role)))
        });
        roles.filter(move |(entry, when, role)| match role {
            Role::HeadBlocker | Role::LastKnownBlocker => true,
            // A ring has no end, so each of its members counts as one.
            Role::IntermediateBlocker => self.participants.waits_in_ring(entry.id(), when),
            Role::Holder | Role::Retainer | Role::Contributor => is_free,
            Role::Affected | Role::Ended | Role::Context => false,
        })
    }

    pub(super) fn ends(&self) -> Vec<End<'_>> {
        let end = |(entry, when, role)| End {
            entry,
            when,
            role,
            known: self.known_at(entry, when, role),
            is_concluded: self.follows_only_from(DerivedWaitBasis::is_concluded, entry, when),
            is_only_candidate: self.follows_only_from(|basis| basis == DerivedWaitBasis::OnlyCandidate, entry, when),
        };
        self.places_of_ends().map(end).collect()
    }

    /// Whether the server neither named it for one of the others nor counted those who waited for it, but all of that
    /// follows from `basis`.
    fn follows_only_from(
        &self,
        basis: impl Fn(DerivedWaitBasis) -> bool,
        entry: &DerivedParticipant,
        when: &DerivedWhen,
    ) -> bool {
        let seen = |seen: &&DerivedSighting| when.is_look_at(&seen.observed_at);
        let counted = |seen: &DerivedSighting| seen.waiters.is_some_and(|waiters| waiters.at_least > 0);
        let mut behind = self.edges_to(entry, when).peekable();
        behind.peek().is_some()
            && behind.all(|edge| basis(edge.basis))
            && !entry.sightings.iter().filter(seen).any(counted)
    }

    pub(super) fn edges_to<'c>(
        &'c self,
        entry: &'c DerivedParticipant,
        when: &'c DerivedWhen,
    ) -> impl Iterator<Item = &'c DerivedWaitEdge> {
        let edges = self.participants.edges.iter();
        edges.filter(|edge| edge.blocker_id() == Some(entry.id()) && when.is_look_at(&edge.observed_at))
    }

    pub(super) fn known_at<'c>(&'c self, entry: &'c DerivedParticipant, when: &DerivedWhen, role: Role) -> Known<'c> {
        let counts = |relations: &[DerivedRelation], shown_for: ShownFor| {
            relations.iter().any(|relation| self.participants.counts_at(entry, relation, shown_for, when))
        };
        let (mut proven, mut disputed, mut supported) = (Vec::new(), Vec::new(), Vec::new());
        for known in &entry.statements {
            match known {
                Statement::Responsible { statement } | Statement::Disputed { statement, .. }
                    if proves(statement.proof(), role)
                        && counts(statement.relations(), statement.proof().shown_for()) =>
                {
                    let is_disputed = matches!(known, Statement::Disputed { .. });
                    if is_disputed { &mut disputed } else { &mut proven }.push(known);
                }
                Statement::Supported { support, .. }
                    if support.iter().any(|reason| counts(&reason.relations, reason.why.shown_for())) =>
                {
                    supported.push(known);
                }
                _ => {}
            }
        }
        let narrowed = entry.narrowed.iter().filter(|few| holds(role) && counts(&few.relations, few.shown_for()));
        Known { proven, disputed, supported, narrowed: narrowed.collect() }
    }
}

impl End<'_> {
    /// Whether nobody knows for certain that it had some of what the others waited for.
    pub(super) fn is_likely_part(&self) -> bool {
        self.likely_had_some() || self.was_on_affected_object()
    }

    /// It had an amount, and that this was part of what ran short only follows from something else.
    pub(super) fn likely_had_some(&self) -> bool {
        self.can_have_a_part() && holders::had_it_likely(self.entry, self.when)
    }

    /// It was at work on the object that the trouble is about.
    pub(super) fn was_on_affected_object(&self) -> bool {
        self.can_have_a_part() && holders::was_on_affected_object(self.entry, self.when)
    }

    fn can_have_a_part(&self) -> bool {
        matches!(self.role, Role::Holder | Role::Contributor)
    }

    pub(super) fn status(&self) -> Status {
        let Known { proven, disputed, supported, narrowed } = &self.known;
        let has_candidates = !disputed.is_empty() || !supported.is_empty();
        // Nobody saw whether the last known one waited too, so nothing about it ends the chain. The only candidate may not
        // be the one at all, however certain it is what its statement did.
        if self.role == Role::LastKnownBlocker || self.is_only_candidate {
            let is_candidate = has_candidates || self.is_only_candidate && !proven.is_empty();
            return if is_candidate { Status::CandidatesOnly } else { Status::Unestablished };
        }
        // Only a ring makes one of these an end, and what is known of one member says nothing about the others.
        if self.role == Role::IntermediateBlocker {
            return Status::Ring;
        }
        if !proven.is_empty() {
            // What the statement did is certain, and that the others waited for it isn't.
            if self.is_concluded { Status::CandidatesOnly } else { Status::StatementConfirmed }
        } else if !narrowed.is_empty() {
            Status::Narrowed
        } else if has_candidates {
            Status::CandidatesOnly
        } else if self.entry.is_identified() {
            Status::ActorOnly
        } else {
            Status::Unestablished
        }
    }
}

#[cfg(test)]
mod tests;

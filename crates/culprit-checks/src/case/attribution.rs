//! How far the cause of a case is known.
use super::{Case, DerivedActor, DerivedParticipant, Role, Statement, Status, holds, proves};

impl Case {
    /// Only the end of a chain can confirm why it formed. A proof further up explains the wait right behind it. A ring has
    /// no end, so each of its members counts as one. If something else is responsible, the statements that contributed
    /// most are named and aren't the cause.
    pub(super) fn attribution(&self) -> Status {
        let blocks = |entry: &DerivedParticipant| {
            [Role::HeadBlocker, Role::LastKnownBlocker, Role::IntermediateBlocker].iter().any(|role| entry.is(*role))
        };
        let case = &self.participants;
        let (part, ends): (_, &[Role]) = match (case.entries.iter().any(blocks), case.parts.is_empty()) {
            (true, true) => (Status::Unestablished, &[Role::HeadBlocker]),
            (true, false) => (Status::PartConfirmed, &[Role::HeadBlocker]),
            (false, true) => (Status::Unestablished, &[Role::Holder, Role::Contributor]),
            (false, false) => (Status::PartConfirmed, &[]),
        };
        let of = |entry: &DerivedParticipant| match self.ring_at(entry.id()) {
            Some(_) => known_of(entry, &[Role::IntermediateBlocker]),
            None => known_of(entry, ends),
        };
        case.entries.iter().map(of).fold(part, Status::max)
    }
}

fn known_of(entry: &DerivedParticipant, ends: &[Role]) -> Status {
    let ends: Vec<Role> = ends.iter().copied().filter(|role| entry.is(*role)).collect();
    let confirmed = entry.statements.iter().any(|statement| {
        matches!(statement, Statement::Responsible { statement }
            if ends.iter().any(|role| proves(statement.proof(), *role)))
    });
    let supported = entry.statements.iter().any(|statement| matches!(statement, Statement::Supported { .. }));
    if confirmed {
        Status::StatementConfirmed
    } else if !entry.narrowed.is_empty() && ends.iter().copied().any(holds) {
        Status::Narrowed
    } else if supported && (!ends.is_empty() || entry.is(Role::LastKnownBlocker)) {
        Status::CandidatesOnly
    } else if !ends.is_empty() && entry.actor.as_ref().is_some_and(DerivedActor::is_identified) {
        Status::ActorOnly
    } else {
        Status::Unestablished
    }
}

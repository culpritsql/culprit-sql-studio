//! What the evidence of one case amounts to: who is the same, who is the head, what is confirmed, and who is left out if
//! there are too many. Every engine's participants come in here, and nobody else decides any of this.
//!
//! An engine says what it saw and which proof its server allows. It can't confirm anything by itself: a role that its
//! own evidence contradicts is refused, and a proof counts only for the role that it fits.
use culprit_model::{
    Result,
    derived_diagnosis::{DerivedAttributionStatus as Status, DerivedParticipantRole as Role},
    error_detail::DeliveryProblem,
    i18n::Message,
    locate_error, message,
};
use culprit_protocol::{
    ActivityWaitOwner, TransactionWaitOwner,
    derived_diagnosis::{
        CaseVerdict,
        participants::{
            DerivedActor, DerivedParticipant, DerivedParticipantStatement as Statement, DerivedParticipants,
            DerivedSharedWait, DerivedStatement, DerivedStatementProof, DerivedStatementSupport, DerivedWaitEdge,
            ResponsiblePart,
        },
    },
};

mod attribution;
mod earlier;
mod explanation;
mod finding;
mod limits;
mod merge;
mod ring;
#[cfg(test)]
mod tests;
mod verdict;
pub mod words;
pub use explanation::{CaseExplanation, JudgedExplanation};
pub use finding::{has_room_for, of_finding};

/// One case while its evidence is put together.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Case {
    participants: DerivedParticipants,
    /// The participants about whom two readings disagree.
    disagreements: Vec<String>,
}

/// The answer as it is saved, with what a reader has to know about its gaps.
#[derive(Clone, Debug, PartialEq)]
pub struct JudgedCase {
    pub participants: DerivedParticipants,
    pub verdict: CaseVerdict,
    pub limitations: Vec<Message>,
}

impl Case {
    /// Adds a participant, or what is new about one that is already here. The ID is for the edges.
    pub fn add(&mut self, participant: DerivedParticipant) -> Result<String> {
        if !fits_its_roles(&participant) || (participant.is(Role::HeadBlocker) && !may_be_head(&participant, &[])) {
            return Err(invalid());
        }
        self.join(participant)
    }

    /// Whoever waited at the moment for which it is the head is refused.
    pub fn connect(&mut self, edge: DerivedWaitEdge) -> Result<()> {
        let waited = std::slice::from_ref(&edge);
        let was_head = |waiter: &DerivedParticipant| waiter.is(Role::HeadBlocker) && !may_be_head(waiter, waited);
        if self.participants.get(&edge.waiter).is_some_and(was_head) {
            return Err(invalid());
        }
        self.join_edge(edge)
    }

    pub fn share(&mut self, wait: DerivedSharedWait) -> Result<()> {
        if self.participants.shared_waits.contains(&wait) {
            return Ok(());
        }
        self.participants.share(wait)
    }

    /// Something other than a statement or a session is responsible.
    pub fn blame(&mut self, part: ResponsiblePart) -> Result<()> {
        if !self.worker_may_be_responsible(&part) {
            return Err(invalid());
        }
        self.join_part(part)
    }

    /// The caller saw more than it added.
    pub fn leave_out(&mut self, participants: u32, edges: u32) {
        let case = &mut self.participants;
        case.omitted_entries = case.omitted_entries.saturating_add(participants);
        case.omitted_edges = case.omitted_edges.saturating_add(edges);
    }

    /// Everything is decided: what is confirmed, and what had to go so that it can be saved.
    pub fn judge(mut self) -> JudgedCase {
        let mut limitations = Vec::new();
        if !self.disagreements.is_empty() {
            let who = self.disagreements.join(", ");
            limitations.push(message!("view.synthesis.limit.readings_disagree", who = who));
        }
        self.judge_rings();
        // What it cost doesn't depend on how much of it can be saved.
        let impact = verdict::impact(&self.participants);
        limitations.extend(self.limit());
        let verdict = verdict::verdict(&self, impact);
        JudgedCase { verdict, participants: self.participants, limitations }
    }

    /// Who worked for a responsible job or for maintenance has to be the one who held up the others.
    fn worker_may_be_responsible(&self, part: &ResponsiblePart) -> bool {
        part.worker().is_none_or(|id| {
            self.participants.get(id).is_some_and(|worker| worker.is(Role::HeadBlocker) || worker.is(Role::Holder))
        })
    }
}

/// A statement can only be the cause, or a candidate, of a participant that had a part in it.
fn fits_its_roles(participant: &DerivedParticipant) -> bool {
    let had_part = |fits: fn(Role) -> bool| participant.roles.iter().any(|role| fits(*role));
    let statements = participant.statements.iter().all(|statement| match statement {
        Statement::Suffered { .. } | Statement::Current { .. } | Statement::Previous { .. } => true,
        Statement::Supported { .. } => had_part(|role| !matches!(role, Role::Affected | Role::Context)),
        Statement::Responsible { statement } => participant.roles.iter().any(|role| proves(statement.proof(), *role)),
    });
    statements && (participant.narrowed.is_empty() || had_part(holds))
}

/// Others waited for what it had.
fn holds(role: Role) -> bool {
    matches!(role, Role::HeadBlocker | Role::IntermediateBlocker | Role::Holder)
}

/// Work is no proof of a lock, and a lock is none of work.
fn proves(proof: &DerivedStatementProof, role: Role) -> bool {
    match proof {
        DerivedStatementProof::MeasuredWork => role == Role::Contributor,
        DerivedStatementProof::StatementReservation => matches!(role, Role::Contributor | Role::Holder),
        DerivedStatementProof::QueuedRequest => role == Role::IntermediateBlocker,
        DerivedStatementProof::RunningTask | DerivedStatementProof::StatementTransaction { .. } => holds(role),
    }
}

/// A session is the head only if a complete reading saw it wait for nobody at that same moment.
fn may_be_head(entry: &DerivedParticipant, edges: &[DerivedWaitEdge]) -> bool {
    entry.actor.as_ref().is_some_and(never_waits)
        || entry.sightings.iter().any(|sighting| {
            sighting.waited == Some(false)
                && !edges.iter().any(|edge| edge.waiter == entry.id() && edge.observed_at == sighting.observed_at)
        })
}

/// Nobody works in such a transaction, so it can't wait for another session.
fn never_waits(actor: &DerivedActor) -> bool {
    matches!(actor, DerivedActor::WaitOwner(ActivityWaitOwner::Transaction { owner, .. })
        if !matches!(owner, TransactionWaitOwner::Active))
}

fn invalid() -> culprit_model::Error {
    locate_error!(DeliveryProblem::InvalidContract.error())
}

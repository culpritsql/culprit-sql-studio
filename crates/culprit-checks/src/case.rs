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
    workload::share::RecordedShare,
};
use culprit_protocol::{
    ActivityWaitOwner, TransactionWaitOwner,
    derived_diagnosis::{
        CaseVerdict, DerivedImpact,
        participants::{
            DerivedActor, DerivedPartProof, DerivedParticipant, DerivedParticipantStatement as Statement,
            DerivedParticipants, DerivedRelation, DerivedRolesAt, DerivedSharedWait, DerivedStatementProof,
            DerivedWaitEdge, DerivedWhen, ResponsiblePart, ShownFor,
        },
        responsibility::{Responsibility, StatementEvidence, Suspect},
    },
};

mod attribution;
mod beginning;
mod disputes;
mod doubts;
mod earlier;
pub use earlier::Originals;
mod end_counts;
mod explanation;
mod finding;
mod held_up;
mod history;
mod holders;
mod hour;
mod limits;
mod line;
pub mod live;
mod looks;
pub mod machines;
mod merge;
mod parts;
pub use parts::{CasePart, Refusal};
mod ring;
pub mod scan;
mod still_waiting;
#[cfg(test)]
mod tests;
mod unnamed;
mod verdict;
pub mod words;
pub use culprit_check_kit::who;
pub use explanation::{CaseExplanation, JudgedExplanation};
pub use finding::{
    RowsOfFinding, StorageUser, has_room_for, of_a_record, of_changed_rows, of_finding, of_recorded_work,
};
pub use held_up::{of_failed_runs, of_waiting_statement, waited_for_locks};
pub use history::{FoundStatement, find_in_history, with_later_history};
pub use hour::{is_news, waits_of_its_hour};
pub(crate) use limits::shorten_texts;
pub(crate) use line::stood_in_line;
pub(crate) use ring::may_be_responsible;
pub(crate) use verdict::of_waiting;

/// One case while its evidence is put together.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Case {
    participants: DerivedParticipants,
    /// The participants about whom two readings disagree.
    disagreements: Vec<String>,
    before: Option<Before>,
    still_waiting: Vec<still_waiting::StillWaiting>,
    /// Of the statement that the case is about, in the newest hour that was measured.
    shares: Vec<RecordedShare>,
    /// The same over the last day.
    over_day: Vec<RecordedShare>,
}

/// What an earlier answer counted. It no longer has everybody whom it counted.
#[derive(Clone, Debug, PartialEq)]
struct Before {
    omitted_entries: u32,
    omitted_edges: u32,
    omitted_shared_waits: u32,
    impact: DerivedImpact,
}

/// The answer as it is saved, with what a reader has to know about its gaps.
#[derive(Clone, Debug, PartialEq)]
pub struct JudgedCase {
    pub participants: DerivedParticipants,
    pub verdict: CaseVerdict,
    pub limitations: Vec<Message>,
    /// What confirms a statement, if one is confirmed.
    pub(crate) confirmed_by: Vec<StatementEvidence>,
}

impl Case {
    /// Adds a participant, or what is new about one that is already here. The ID is for the edges.
    pub fn add(&mut self, participant: DerivedParticipant) -> Result<String> {
        if !fits_its_roles(&participant) || !heads_waited_for_nobody(&participant, &[]) {
            return Err(invalid());
        }
        self.join(participant)
    }

    /// Whoever waited at the moment for which it is the head is refused.
    pub fn connect(&mut self, edge: DerivedWaitEdge) -> Result<()> {
        let waited = std::slice::from_ref(&edge);
        if self.participants.get(&edge.waiter).is_some_and(|waiter| !heads_waited_for_nobody(waiter, waited)) {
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

    pub fn measured(&mut self, shares: Vec<RecordedShare>, over_day: Vec<RecordedShare>) {
        if !shares.is_empty() || !over_day.is_empty() {
            (self.shares, self.over_day) = (shares, over_day);
        }
    }

    /// The caller saw more than it added.
    pub fn leave_out(&mut self, participants: u32, edges: u32) {
        let case = &mut self.participants;
        case.omitted_entries = case.omitted_entries.saturating_add(participants);
        case.omitted_edges = case.omitted_edges.saturating_add(edges);
    }

    /// Everything is decided: what is confirmed, and what had to go so that it can be saved. `rule` is what the check or
    /// the signal behind this case declared. A proof that it doesn't name confirms nothing.
    pub fn judge(mut self, rule: Responsibility) -> JudgedCase {
        let mut limitations = Vec::new();
        self.keep_declared(rule);
        self.settle();
        self.set_small_holders_apart();
        self.drop_what_counts_for_nothing();
        if !self.disagreements.is_empty() {
            let who = self.disagreements.join(", ");
            limitations.push(message!("view.synthesis.limit.readings_disagree", who = who));
        }
        ring::judge(&mut self.participants);
        // A wait that has to go can't settle what is in dispute.
        self.dispute_proofs();
        // What it cost doesn't depend on how much of it can be saved.
        let before = self.before.as_ref().map(|before| &before.impact);
        let shares = [&mut self.shares, &mut self.over_day].map(std::mem::take);
        let waits = verdict::Waits::of(&self.participants, shares, before, &self.still_waiting);
        limitations.extend(self.limit());
        // The wait that connected a proof with another look can be one of those that had to go.
        self.drop_what_counts_for_nothing();
        limitations.extend(self.disputes());
        let verdict = verdict::verdict(&self, waits, rule);
        let confirmed_by = self.confirmed_by();
        JudgedCase { verdict, participants: self.participants, limitations, confirmed_by }
    }

    fn keep_declared(&mut self, rule: Responsibility) {
        for entry in &mut self.participants.entries {
            for known in &mut entry.statements {
                if let Statement::Responsible { statement } | Statement::Disputed { statement, .. } = known
                    && !rule.expects(Suspect::Statement(statement.proof().kind()))
                {
                    *known = Statement::Previous { statement: statement.statement().clone() };
                }
            }
        }
        self.participants.parts.retain(|part| rule.expects(Suspect::Part(part.kind(), part.proof().kind())));
    }

    /// Who worked for a responsible job or for maintenance has to be the one who held up the others at that same time.
    fn worker_may_be_responsible(&self, part: &ResponsiblePart) -> bool {
        let DerivedPartProof::RanAsParticipant { participant, when } = part.proof() else { return true };
        let held_up_others = |at: &DerivedRolesAt| {
            [Role::HeadBlocker, Role::Holder].iter().any(|role| at.roles.contains(role))
                && when.iter().any(|worked| worked.is_same(&at.when))
        };
        self.participants.get(participant).is_some_and(|worker| worker.roles.iter().any(held_up_others))
    }

    /// A proof or a reason that counts for no time at which its session had a part leaves only what the session ran. Nobody in
    /// a ring is the one to blame, so none counts for a ring. Which few statements can have taken a lock is no blame.
    fn drop_what_counts_for_nothing(&mut self) {
        let case = &self.participants;
        let stands: Vec<(Vec<bool>, Vec<bool>)> = case
            .entries
            .iter()
            .map(|entry| {
                let in_ring = |when: &DerivedWhen| case.waits_in_ring(entry.id(), when);
                let counts = |relations: &[DerivedRelation], shown_for, fits: &dyn Fn(Role) -> bool| {
                    let at = |at: &DerivedRolesAt| at.roles.iter().any(|role| fits(*role)) && !in_ring(&at.when);
                    case.counts_in(entry, relations, shown_for, at)
                };
                let statements = entry.statements.iter().map(|known| match known {
                    Statement::Suffered { .. } | Statement::Current { .. } | Statement::Previous { .. } => true,
                    Statement::InRing { relations, .. } => relations.iter().any(|ring| in_ring(&ring.when)),
                    Statement::InLine { relations, .. } => {
                        counts(relations, ShownFor::ThatTime, &|role| role == Role::IntermediateBlocker)
                    }
                    // Whoever doubts a proof has to see both.
                    Statement::Disputed { statement, .. } => {
                        !statement.relations().iter().all(|relation| in_ring(&relation.when))
                    }
                    Statement::Supported { support, .. } => {
                        support.iter().any(|reason| counts(&reason.relations, reason.why.shown_for(), &Role::had_part))
                    }
                    Statement::Responsible { statement } => {
                        let proof = statement.proof();
                        counts(statement.relations(), proof.shown_for(), &|role| proves(proof, role))
                    }
                });
                let holds_at = |at: &DerivedRolesAt| at.roles.iter().any(|role| holds(*role));
                let narrowed = entry.narrowed.iter();
                let narrowed = narrowed.map(|few| case.counts_in(entry, &few.relations, few.shown_for(), holds_at));
                (statements.collect(), narrowed.collect())
            })
            .collect();
        for (entry, (statements, narrowed)) in self.participants.entries.iter_mut().zip(stands) {
            for (known, stands) in entry.statements.iter_mut().zip(statements) {
                if !stands {
                    *known = Statement::Current { statement: known.statement().clone() };
                }
            }
            let mut narrowed = narrowed.into_iter();
            entry.narrowed.retain(|_| narrowed.next().unwrap_or_default());
        }
        self.drop_innocent_parts();
    }
}

/// A statement can only be the cause, or a candidate, of a participant that had a part in it. For which time it counts is
/// decided once everything is read.
fn fits_its_roles(entry: &DerivedParticipant) -> bool {
    let had = |fits: &dyn Fn(Role) -> bool| entry.all_roles().into_iter().any(fits);
    let statements = entry.statements.iter().all(|known| match known {
        Statement::Suffered { .. } | Statement::Current { .. } | Statement::Previous { .. } => true,
        Statement::InRing { .. } | Statement::InLine { .. } => had(&|role| role == Role::IntermediateBlocker),
        Statement::Supported { .. } => had(&Role::had_part),
        Statement::Responsible { statement } | Statement::Disputed { statement, .. } => {
            had(&|role| proves(statement.proof(), role))
        }
    });
    statements && (entry.narrowed.is_empty() || had(&holds))
}

/// Others waited for what it had.
fn holds(role: Role) -> bool {
    matches!(role, Role::HeadBlocker | Role::IntermediateBlocker | Role::Holder)
}

/// Work is no proof of a lock, and a lock is none of work.
fn proves(proof: &DerivedStatementProof, role: Role) -> bool {
    match proof {
        DerivedStatementProof::MeasuredWork | DerivedStatementProof::AskedForIt => role == Role::Contributor,
        DerivedStatementProof::StatementReservation => matches!(role, Role::Contributor | Role::Holder),
        DerivedStatementProof::RunningTask => holds(role),
        DerivedStatementProof::StatementTransaction { .. } => holds(role),
        DerivedStatementProof::WholeTransaction => role == Role::Retainer,
    }
}

/// A session is the head only if a complete reading saw it wait for nobody at that same moment.
fn heads_waited_for_nobody(entry: &DerivedParticipant, edges: &[DerivedWaitEdge]) -> bool {
    let is_head = |at: &&DerivedRolesAt| at.roles.contains(&Role::HeadBlocker);
    entry.roles.iter().filter(is_head).all(|at| may_be_head(entry, &at.when, edges))
}

fn may_be_head(entry: &DerivedParticipant, when: &DerivedWhen, edges: &[DerivedWaitEdge]) -> bool {
    let mut seen = entry.sightings.iter().filter(|seen| when.is_look_at(&seen.observed_at));
    entry.actor.as_ref().is_some_and(never_waits)
        || (seen.any(|seen| seen.waited == Some(false)) && !waited_at(entry, when, edges))
}

fn waited_at(entry: &DerivedParticipant, when: &DerivedWhen, edges: &[DerivedWaitEdge]) -> bool {
    entry.sightings.iter().any(|seen| seen.waited == Some(true) && when.is_look_at(&seen.observed_at))
        || edges.iter().any(|edge| edge.waiter == entry.id() && when.is_look_at(&edge.observed_at))
}

/// Nobody works in such a transaction, so it can't wait for another session.
fn never_waits(actor: &DerivedActor) -> bool {
    matches!(actor, DerivedActor::WaitOwner(ActivityWaitOwner::Transaction { owner, .. })
        if !matches!(owner, TransactionWaitOwner::Active))
}

fn invalid() -> culprit_model::Error {
    locate_error!(DeliveryProblem::InvalidContract.error())
}

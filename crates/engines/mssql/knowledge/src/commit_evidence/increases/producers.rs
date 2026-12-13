//! Bind a producer only to a single original, idle actor on the native transaction's observation bracket.
use culprit_model::{Result, SourceState, time::ObservationBounds};
use culprit_protocol::reports::commit_pipeline::{CommitPipelineIncrease, CommitPipelineProducerActor};
use culprit_protocol::{
    ActivitySnapshotDescription, DiagnosticEvidenceRef, NativeReadContext, activity::ActivityPoint,
};

use super::{Pair, Transaction};

pub struct LogIncreases<'a> {
    primary: &'a NativeReadContext,
    transactions: Vec<PendingTransaction<'a>>,
    pub(super) allocation: Option<CommitPipelineIncrease>,
}
struct PendingTransaction<'a> {
    position: usize,
    before: &'a DiagnosticEvidenceRef,
    after: &'a Transaction<'a>,
    bytes: String,
    window: ObservationBounds,
    candidate: Candidate,
}
enum Candidate {
    Absent,
    One(Box<CommitPipelineProducerActor>),
    Ambiguous,
}

impl<'a> LogIncreases<'a> {
    pub(super) fn new(primary: &'a NativeReadContext) -> Self {
        Self { primary, transactions: Vec::new(), allocation: None }
    }

    pub(super) fn transaction(&mut self, Pair { before, after, position, bytes }: Pair<'a, Transaction<'a>>) {
        let Some(window) = ObservationBounds::new(&before.context.observed_from, &after.context.observed_until) else {
            return;
        };
        self.transactions.push(PendingTransaction {
            position,
            before: before.value.reference,
            after: &after.value,
            bytes,
            window,
            candidate: Candidate::Absent,
        });
    }

    /// Validate each relevant frame once even when several generations gained log bytes.
    pub fn activity<'s>(
        &'s mut self,
        snapshot: &'s ActivitySnapshotDescription,
        read_complete: bool,
        context: impl FnOnce() -> Result<NativeReadContext>,
    ) -> Result<Option<ProducerFrame<'s, 'a>>> {
        if !read_complete
            || !snapshot.coverage.complete_scope
            || snapshot.coverage.state != SourceState::Collected
            || !self.transactions.iter().any(|change| change.window.contains(&snapshot.at))
        {
            return Ok(None);
        }
        let context = context()?;
        if context.target != self.primary.target
            || context.partition != self.primary.partition
            || context.database_writable != self.primary.database_writable
        {
            return Ok(None);
        }
        Ok(Some(ProducerFrame {
            transactions: &mut self.transactions,
            at: &snapshot.at,
            role_matches: snapshot.database_writable == context.database_writable,
        }))
    }

    pub fn finish(mut self) -> impl Iterator<Item = CommitPipelineIncrease> {
        // Preserve the supplied after-point order, independently of native identity ordering.
        self.transactions.sort_unstable_by_key(|point| point.position);
        self.transactions
            .into_iter()
            .map(|point| {
                let actor = match point.candidate {
                    Candidate::One(actor) => Some(actor),
                    Candidate::Absent | Candidate::Ambiguous => None,
                };
                CommitPipelineIncrease::TransactionLogBytes {
                    session: point.after.transaction.session.clone(),
                    transaction: point.after.transaction.transaction.clone(),
                    before: Box::new(point.before.clone()),
                    after: Box::new(point.after.reference.clone()),
                    bytes: point.bytes,
                    actor,
                }
            })
            .chain(self.allocation)
    }
}

pub struct ProducerFrame<'s, 'a> {
    transactions: &'s mut [PendingTransaction<'a>],
    at: &'s str,
    role_matches: bool,
}

impl ProducerFrame<'_, '_> {
    pub fn observe<Session, Lock>(
        &mut self,
        actor: &ActivityPoint<Session, Lock>,
        reference: &DiagnosticEvidenceRef,
        generation_qualified: bool,
    ) {
        if !self.role_matches || !generation_qualified || !actor.idle || actor.key.request.is_some() {
            return;
        }
        for change in &mut *self.transactions {
            let tx = change.after.transaction;
            if actor.key.session != tx.session
                || actor.key.transaction.as_deref() != Some(tx.transaction.id.as_str())
                || !change.window.contains(self.at)
            {
                continue;
            }
            change.candidate = if matches!(change.candidate, Candidate::Absent) {
                Candidate::One(Box::new(CommitPipelineProducerActor {
                    actor: actor.key.clone(),
                    reference: reference.clone(),
                }))
            } else {
                Candidate::Ambiguous
            };
        }
    }
}

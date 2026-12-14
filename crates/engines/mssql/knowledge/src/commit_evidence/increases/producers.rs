//! Bind a producer only to a single original, idle actor on the native transaction's observation bracket.
use culprit_model::{Result, SourceState, locate_error, time::ObservationBounds};
use culprit_protocol::reports::commit_pipeline::{CommitPipelineIncrease, CommitPipelineProducerActor};
use culprit_protocol::{
    CollectionStop, DiagnosticEvidenceRef, NativeReadContext,
    activity::{ActivityFrameEvidence, ActivityLock, ActivityPoint, ActivitySession},
};

use super::{Pair, Transaction};

pub(super) struct LogIncreases<'a> {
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

    /// A producer is eligible only inside the measured bracket on the same
    /// complete primary frame. An ambiguous transaction has no producer.
    pub(super) fn observe<S: ActivitySession, L: ActivityLock, Source>(
        &mut self,
        frame: &ActivityFrameEvidence<'_, ActivityPoint<S, L>, Source>,
    ) -> Result<()> {
        let snapshot = frame.native();
        let context = frame.context();
        if !frame.read_complete()
            || !snapshot.coverage.complete_scope
            || snapshot.coverage.state != SourceState::Collected
            || !self.transactions.iter().any(|change| change.window.contains(&snapshot.at))
            || context.target != self.primary.target
            || context.partition != self.primary.partition
            || context.database_writable != self.primary.database_writable
            || snapshot.database_writable != context.database_writable
        {
            return Ok(());
        }
        for row in frame.rows() {
            let reference = row.reference.ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))?;
            let actor = row.observation;
            if !actor.idle || actor.key.request.is_some() || !frame.has_session_generation_authority(&actor.key.session)
            {
                continue;
            }
            for change in &mut self.transactions {
                change.observe(actor, reference, &snapshot.at);
            }
        }
        Ok(())
    }

    pub(super) fn finish(mut self) -> impl Iterator<Item = CommitPipelineIncrease> {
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

impl PendingTransaction<'_> {
    fn observe<S, L>(&mut self, actor: &ActivityPoint<S, L>, reference: &DiagnosticEvidenceRef, at: &str) {
        let tx = self.after.transaction;
        if actor.key.session != tx.session
            || actor.key.transaction.as_deref() != Some(tx.transaction.id.as_str())
            || !self.window.contains(at)
        {
            return;
        }
        self.candidate = if matches!(self.candidate, Candidate::Absent) {
            Candidate::One(Box::new(CommitPipelineProducerActor {
                actor: actor.key.clone(),
                reference: reference.clone(),
            }))
        } else {
            Candidate::Ambiguous
        };
    }
}

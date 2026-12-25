//! Whether the statement at the end of the chain took the lock that the others wait for.
//!
//! What the poll saw is asked about, so a session that has gone on since then proves nothing.
use super::super::{ActivityReader, SqlServerSession};
use crate::activity::locks::MssqlObjectLockMode;
use crate::request_work::lock_proof::{self as proof, LockHead, NotTried, ShownBy, UnknownTaker, lock_takers};
use crate::rights;
use culprit_model::{
    ActivityKey, Result, derived_diagnosis::DerivedLockBasis, error::SourceRefusal,
    wait_resources::ObservedWaitResource,
};
use culprit_protocol::{
    CollectionStop,
    activity::{ActivityWait, ChainAnswer, HeldLock, HeldLockMode, LockTaker, NativeSessionDetails, RequestPoint},
    derived_diagnosis::participants::DerivedUnproven,
};

/// What SQL Server calls a resource in front of a lock's name. An application chooses the rest of some of them.
const LOCK_KINDS: [&str; 14] = [
    "DATABASE",
    "FILE",
    "OBJECT",
    "PAGE",
    "KEY",
    "EXTENT",
    "RID",
    "APPLICATION",
    "METADATA",
    "HOBT",
    "ALLOCATION_UNIT",
    "XACT",
    "OIB",
    "ROW_GROUP",
];

/// A session that waits for nobody while others wait for a lock of it, as the poll saw it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainEnd {
    key: ActivityKey,
    head: Result<LockHead, UnknownTaker>,
    transaction: Option<String>,
    wait_type: String,
    resource: Option<ObservedWaitResource>,
    kind: Option<&'static str>,
}

impl ChainEnd {
    pub fn all_in<N: NativeSessionDetails, L>(rows: &[&RequestPoint<N, L>]) -> Vec<Self> {
        let lock_waits =
            rows.iter().filter(|row| row.waiting_on_lock == Some(true)).filter_map(|row| row.wait.as_ref());
        let lock_waits = lock_waits.collect::<Vec<_>>();
        let waits_for_nobody = |row: &&&RequestPoint<N, L>| row.wait.as_ref().is_none_or(|wait| wait.owners.is_empty());
        let ends = rows.iter().filter(waits_for_nobody).filter_map(|end| {
            let is_named = |wait: &&&ActivityWait<L>| {
                wait.owners.iter().any(|owner| owner.session().as_ref() == Some(&end.key.session))
            };
            let mut asked = lock_waits.iter().filter(is_named).map(|wait| Self::new(end, wait));
            let first = asked.next()?;
            // The others can wait for a lock that is easier to judge.
            Some(if first.head.is_ok() { first } else { asked.find(|next| next.head.is_ok()).unwrap_or(first) })
        });
        ends.collect()
    }

    fn new<N: NativeSessionDetails, L>(end: &RequestPoint<N, L>, wait: &ActivityWait<L>) -> Self {
        let wait_type = wait.native_type.clone().unwrap_or_default();
        let observed = wait.identified_resources.first();
        let resource = observed.map(|resource| resource.native.id.as_str());
        let head = match (end.open_transaction(), resource) {
            (Some(transaction), Some(resource)) => match end.last_request() {
                Some((began, _)) => LockHead::idle(&end.key, began, transaction, &wait_type, resource),
                None => LockHead::new(&end.key, end.statement_identity.as_ref(), transaction, &wait_type, resource),
            },
            _ => Err(UnknownTaker::Unclear),
        };
        let named = resource.and_then(|resource| resource.split(':').next());
        let kind = LOCK_KINDS.into_iter().find(|kind| Some(*kind) == named);
        let transaction = end.open_transaction().map(str::to_owned);
        Self { key: end.key.clone(), head, transaction, wait_type, resource: observed.cloned(), kind }
    }

    /// SQL Server was asked about the transaction that the poll had seen, so it is the same one.
    fn held(&self, seen_at: &str, mode: Option<MssqlObjectLockMode>) -> Option<HeldLock> {
        Some(HeldLock {
            seen_at: seen_at.into(),
            transaction: self.transaction.clone()?,
            resource: self.resource.clone()?,
            mode: mode.map(|mode| HeldLockMode {
                changes_object: mode == MssqlObjectLockMode::SchemaModification,
                native: mode.native().into(),
            }),
        })
    }

    fn answer(&self, taker: proof::LockTaker) -> LockTaker {
        let basis = |shown| match shown {
            ShownBy::Locks => DerivedLockBasis::ServerListed,
            ShownBy::Transaction => DerivedLockBasis::ConcludedFromTransaction,
        };
        match taker {
            proof::LockTaker::CurrentStatement(shown) => LockTaker::Statement { basis: basis(shown) },
            proof::LockTaker::ProbablyCurrentStatement => LockTaker::ProbablyStatement,
            proof::LockTaker::LastRequest(shown) => LockTaker::LastRequest { basis: basis(shown) },
            proof::LockTaker::Unknown(reason) => LockTaker::Unknown { reason: self.unproven(reason) },
        }
    }

    fn unproven(&self, reason: UnknownTaker) -> DerivedUnproven {
        let situation = |name: &str| DerivedUnproven::UntestedSituation { native_kind: name.into() };
        match reason {
            UnknownTaker::RightMissing => {
                DerivedUnproven::Refused { refusal: SourceRefusal::missing_right(rights::STATE) }
            }
            UnknownTaker::NotAsked => DerivedUnproven::NotAsked,
            UnknownTaker::ReadFailed(stop) => DerivedUnproven::ReadStopped { stop },
            UnknownTaker::NoStatement => DerivedUnproven::NoCurrentStatement,
            UnknownTaker::MovedOn => DerivedUnproven::StatementChanged,
            UnknownTaker::NoConflictingLock => DerivedUnproven::QueuedBehindAnother,
            UnknownTaker::WaitEnded => DerivedUnproven::WaitEnded,
            UnknownTaker::HeldByCursor | UnknownTaker::HeldBySession | UnknownTaker::InsideAnotherStatement => {
                DerivedUnproven::NotOfTheStatement
            }
            UnknownTaker::OpenCursor => DerivedUnproven::AnotherHolderPossible,
            UnknownTaker::OpenTransaction => DerivedUnproven::EarlierStatements,
            UnknownTaker::Unclear => DerivedUnproven::AnswerIncomplete,
            UnknownTaker::NotTried(NotTried::LockedResource) => match self.kind {
                Some(kind) => DerivedUnproven::UntestedLock { native_kind: kind.into() },
                None => DerivedUnproven::AnswerIncomplete,
            },
            UnknownTaker::NotTried(NotTried::LockMode) => {
                DerivedUnproven::UntestedLock { native_kind: self.wait_type.clone() }
            }
            UnknownTaker::NotTried(NotTried::SeveralRequests) => situation("MARS"),
            UnknownTaker::NotTried(NotTried::DistributedTransaction) => situation("DTC"),
            UnknownTaker::NotTried(NotTried::ClrCode) => situation("CLR"),
            UnknownTaker::NotTried(NotTried::CompiledToNativeCode) => situation("NATIVE_COMPILATION"),
            UnknownTaker::NotTried(NotTried::ServiceBroker) => situation("SERVICE_BROKER"),
        }
    }
}

impl<R: SqlServerSession> ActivityReader<R> {
    /// One query for every end of the chain, and none if nothing of them can be asked about. Returns why nothing more can
    /// be asked.
    pub(super) async fn find_lock_takers(
        &mut self,
        ends: &[ChainEnd],
        stopped: Option<CollectionStop>,
        answers: &mut Vec<ChainAnswer>,
    ) -> Result<Option<CollectionStop>> {
        let heads = ends.iter().filter_map(|end| end.head.clone().ok()).collect::<Vec<_>>();
        let not_read = |stop| proof::LockTakers::unread(heads.len(), UnknownTaker::ReadFailed(stop));
        let (found, stopped) = match stopped {
            Some(stop) => (not_read(stop), Some(stop)),
            None => match lock_takers(&mut self.io, &heads).await {
                Ok(found) => (found, None),
                // SQL Server confirmed that it stopped, so what was read before still holds.
                Err(error) if CollectionStop::from_error(&error) == CollectionStop::TimedOut => {
                    (not_read(CollectionStop::TimedOut), Some(CollectionStop::TimedOut))
                }
                Err(error) => return Err(error),
            },
        };
        let read_at = found.read_at;
        let mut found = found.takers.into_iter().zip(found.held);
        for end in ends {
            let (taker, mode) = match &end.head {
                Ok(_) => found.next().unwrap_or((proof::LockTaker::Unknown(UnknownTaker::NotAsked), None)),
                Err(reason) => (proof::LockTaker::Unknown(reason.clone()), None),
            };
            let has_lock = mode.is_some() || !matches!(taker, proof::LockTaker::Unknown(_));
            let answer = super::answer_for(answers, &end.key);
            answer.held = read_at.as_deref().filter(|_| has_lock).and_then(|at| end.held(at, mode));
            answer.lock = Some(end.answer(taker));
        }
        Ok(stopped)
    }
}

#[cfg(test)]
mod tests;

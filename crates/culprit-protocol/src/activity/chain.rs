//! What a follow-up asks about the others in a chain, and what it brings back.
//!
//! A chain is often gone before anybody can look at it again. A server that names a statement by a handle still knows its
//! text then. So the question keeps the rows of the poll, and the answer belongs to what those rows named and never to what
//! the same sessions run by now.
use super::{ActivityLock, ActivityRequestFocus, CodeContent, RequestCode, RequestPoint, RequestSession};
use crate::{
    DiagnosticEvidenceRef, NativeRecordIdentity, TelemetryStream,
    derived_diagnosis::{participants::DerivedUnproven, valid_derived_utc},
};
use culprit_model::{
    ActivityKey,
    derived_diagnosis::{DerivedLockBasis, DerivedObjectKind},
    plan::{DefinitionPayload, PayloadUnavailable},
    wait_resources::ObservedWaitResource,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use ts_rs::TS;

/// Each one costs a text. The request that the question is about is one of them.
pub const MAX_CHAIN_MEMBERS: usize = 12;
/// More than the longest name with its schema.
const MAX_NAME_BYTES: usize = 1024;

/// Another session of the chain, as the same poll saw it.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct ChainMember<Row> {
    pub parent: DiagnosticEvidenceRef,
    pub original: Row,
}

/// What the server still knew about one row of the poll.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct ChainAnswer {
    pub key: ActivityKey,
    /// The text of the statement that ran. It is missing if the row named only a batch or a procedure, and not collected if
    /// the rows of this read show it already.
    pub statement: DefinitionPayload,
    /// The batch or procedure around it, or the last one of a session that ran nothing.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub code: Option<RequestCode>,
    /// Only for the end of a chain. `None` if nobody asked.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub lock: Option<LockTaker>,
    /// The lock of this row that was in the way of the others, if this reading saw that it still had it.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub held: Option<HeldLock>,
    /// What this row waited for, if the server has a name for it.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub waited_for: Option<LockedObject>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct HeldLock {
    /// When the server showed it. The poll was earlier.
    pub seen_at: String,
    /// The transaction that had the lock. The poll and this reading both saw it, so the reading counts for the poll too.
    pub transaction: String,
    /// As a row that waited for it names it.
    pub resource: ObservedWaitResource,
    /// `None` if the server didn't list its locks.
    pub mode: Option<HeldLockMode>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct HeldLockMode {
    pub native: String,
    /// The owner of the engine knows this mode as the one of a session that changes the object itself, and not its rows.
    pub changes_object: bool,
}

/// The table, index or procedure behind a lock. The server gave this name when it was asked, and not when somebody waited.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct LockedObject {
    pub name: String,
    pub index: Option<String>,
    pub kind: Option<DerivedObjectKind>,
    pub seen_at: String,
}

/// Whether what a row had named took the lock that the others wait for, as far as the server shows it.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum LockTaker {
    /// The statement did, and it still ran.
    Statement {
        basis: DerivedLockBasis,
    },
    /// Everything says that the statement did, but something else of the session can have the lock, such as a cursor.
    ProbablyStatement,
    /// The session ran nothing. One of the statements of its last request took the lock.
    LastRequest {
        basis: DerivedLockBasis,
    },
    Unknown {
        reason: DerivedUnproven,
    },
}

impl HeldLock {
    fn is_valid(&self) -> bool {
        valid_derived_utc(&self.seen_at)
            && is_name(&self.transaction)
            && self.resource.is_valid()
            && self.mode.as_ref().is_none_or(|mode| is_name(&mode.native))
    }
}

impl LockedObject {
    fn is_valid(&self) -> bool {
        is_name(&self.name) && self.index.as_deref().is_none_or(is_name) && valid_derived_utc(&self.seen_at)
    }
}

fn is_name(text: &str) -> bool {
    !text.trim().is_empty() && text.len() <= MAX_NAME_BYTES
}

impl ChainAnswer {
    /// Nothing is known yet.
    pub fn about(key: ActivityKey) -> Self {
        let statement = DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected };
        Self { key, statement, code: None, lock: None, held: None, waited_for: None }
    }

    /// Whether it says more than the poll did: a text, the name of a procedure, or what took the lock.
    pub fn is_known(&self) -> bool {
        self.statement.is_available()
            || self.lock.as_ref().is_some_and(|lock| !matches!(lock, LockTaker::Unknown { .. }))
            || self.held.is_some()
            || self.waited_for.is_some()
            || self.code.as_ref().is_some_and(|code| match &code.content {
                CodeContent::Batch { text } => text.is_available(),
                CodeContent::Module { name, .. } => name.is_some(),
                CodeContent::Unknown => false,
            })
    }

    /// Whether it has the SQL of a statement or of a whole batch.
    pub fn has_text(&self) -> bool {
        let batch = self.code.as_ref().and_then(RequestCode::batch);
        self.statement.is_available() || batch.is_some_and(DefinitionPayload::is_available)
    }

    fn is_valid<N: RequestSession, L>(&self, asked: &RequestPoint<N, L>) -> bool {
        let lock_fits = self.lock.as_ref().is_none_or(|lock| match lock {
            LockTaker::Statement { .. } | LockTaker::ProbablyStatement => asked.statement_identity.is_some(),
            LockTaker::LastRequest { .. } => asked.last_request().is_some(),
            LockTaker::Unknown { reason } => reason.is_valid(),
        });
        // What the server says later counts for the poll only as long as the same transaction has the lock.
        let is_proven = !matches!(self.lock, None | Some(LockTaker::Unknown { .. }));
        let held_fits = self
            .held
            .as_ref()
            .map_or(!is_proven, |held| held.is_valid() && asked.open_transaction() == Some(held.transaction.as_str()));
        self.key == asked.key
            && self.statement.is_valid()
            && self.code.as_ref().is_none_or(RequestCode::is_valid)
            && lock_fits
            && held_fits
            && self.waited_for.as_ref().is_none_or(|object| asked.request_wait().is_some() && object.is_valid())
    }
}

impl<N: RequestSession, L: ActivityLock> ActivityRequestFocus<RequestPoint<N, L>> {
    /// The poll that named the request also saw them, each of them once.
    pub fn accepts_chain(&self, chain: &[ChainMember<RequestPoint<N, L>>]) -> bool {
        let mut seen = BTreeSet::from([&self.original.key]);
        chain.len() < MAX_CHAIN_MEMBERS
            && chain.iter().all(|member| {
                let ChainMember { parent, original } = member;
                parent.is_valid()
                    && parent.stream == TelemetryStream::ActivityObservations
                    && parent.capture_ref() == self.parent.capture_ref()
                    && matches!(&parent.native_key, NativeRecordIdentity::Activity(key) if *key == original.key)
                    && original.is_valid()
                    && seen.insert(&original.key)
            })
    }
}

/// Every answer is about a row of the question, and there is one for each at most.
pub(super) fn answers_question<'a, N: RequestSession + 'a, L: 'a>(
    answers: &[ChainAnswer],
    asked: impl Iterator<Item = &'a RequestPoint<N, L>>,
) -> bool {
    let mut asked = asked.map(|row| (&row.key, row)).collect::<BTreeMap<_, _>>();
    answers.iter().all(|answer| asked.remove(&answer.key).is_some_and(|row| answer.is_valid(row)))
}

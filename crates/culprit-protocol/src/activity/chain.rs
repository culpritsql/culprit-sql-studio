//! What a follow-up asks about the others in a chain, and what it brings back.
//!
//! A chain is often gone before anybody can look at it again. A server that names a statement by a handle still knows its
//! text then. So the question keeps the rows of the poll, and the answer belongs to what those rows named and never to what
//! the same sessions run by now.
use super::{ActivityLock, ActivityRequestFocus, CodeContent, RequestCode, RequestPoint, RequestSession};
use crate::{
    DiagnosticEvidenceRef, NativeRecordIdentity, TelemetryStream, derived_diagnosis::participants::DerivedUnproven,
};
use culprit_model::{ActivityKey, derived_diagnosis::DerivedLockBasis, plan::DefinitionPayload};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use ts_rs::TS;

/// Each one costs a text. The request that the question is about is one of them.
pub const MAX_CHAIN_MEMBERS: usize = 12;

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

impl ChainAnswer {
    /// Whether it says more than the poll did: a text, the name of a procedure, or what took the lock.
    pub fn is_known(&self) -> bool {
        self.statement.is_available()
            || self.lock.as_ref().is_some_and(|lock| !matches!(lock, LockTaker::Unknown { .. }))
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
        self.key == asked.key
            && self.statement.is_valid()
            && self.code.as_ref().is_none_or(RequestCode::is_valid)
            && lock_fits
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

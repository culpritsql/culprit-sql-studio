//! What is known of a participant's statement. Its kind says what the text may be used for: the current SQL of a
//! session that blocks is context, and only a proof of its own makes a statement responsible.
use super::bounded;
use crate::{
    DiagnosticCaptureRef, DiagnosticEvidenceRef,
    activity::{CodeContent, CodeIdentity, RequestCode, RequestPoint},
    derived_diagnosis::validation::{leave_long_sql_in_original, valid_receipts, valid_sql_payload},
};
use culprit_model::{
    NativeIdentity, NativePlanIdentity, NativeQueryIdentity, Result, derived_diagnosis::DerivedPlanLink,
    error_detail::DeliveryProblem, locate_error, plan::DefinitionPayload,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum DerivedParticipantStatement {
    /// The statement that waited or failed.
    Suffered {
        statement: DerivedStatement,
    },
    /// What the session ran when it was read. It says nothing about what it ran before.
    Current {
        statement: DerivedStatement,
    },
    /// The last statement of a session that ran nothing when it was read.
    Previous {
        statement: DerivedStatement,
    },
    /// It may be responsible, for the reasons given. None of them is a proof.
    Supported {
        statement: DerivedStatement,
        support: Vec<DerivedStatementSupport>,
    },
    Responsible {
        statement: ResponsibleStatement,
    },
}

impl DerivedParticipantStatement {
    pub fn statement(&self) -> &DerivedStatement {
        match self {
            Self::Suffered { statement }
            | Self::Current { statement }
            | Self::Previous { statement }
            | Self::Supported { statement, .. } => statement,
            Self::Responsible { statement } => &statement.statement,
        }
    }

    /// The statement and the batch around it, as far as they were read.
    pub(super) fn texts_mut(&mut self) -> impl Iterator<Item = &mut DefinitionPayload> {
        let statement = match self {
            Self::Suffered { statement }
            | Self::Current { statement }
            | Self::Previous { statement }
            | Self::Supported { statement, .. } => statement,
            Self::Responsible { statement } => &mut statement.statement,
        };
        statement.texts_mut()
    }

    pub fn evidence(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        let support = match self {
            Self::Supported { support, .. } => support.as_slice(),
            _ => &[],
        };
        let proof = match self {
            Self::Responsible { statement } => statement.evidence.as_slice(),
            _ => &[],
        };
        let seen = support.iter().filter_map(|reason| match reason {
            DerivedStatementSupport::SeenOnObject { evidence, .. } => Some(evidence.as_slice()),
            _ => None,
        });
        let history = self.statement().history.as_ref().map_or(&[][..], DerivedHistoryMatch::evidence);
        proof.iter().chain(seen.flatten()).chain(history)
    }

    pub(super) fn is_valid(&self) -> bool {
        match self {
            Self::Suffered { statement } | Self::Current { statement } | Self::Previous { statement } => {
                statement.is_valid()
            }
            Self::Supported { statement, support } => {
                statement.is_valid() && !support.is_empty() && support.iter().all(DerivedStatementSupport::is_valid)
            }
            Self::Responsible { statement } => statement.is_valid(),
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct DerivedStatement {
    pub identity: Option<DerivedStatementIdentity>,
    /// The batch or module it ran in. It never stands in for the identity of the statement, and the text of a whole
    /// batch is never shown as the statement's own.
    pub code: Option<RequestCode>,
    pub query_hash: Option<String>,
    /// The object it worked on.
    pub object: Option<String>,
    pub sql: DefinitionPayload,
    /// When a session was seen with it. `None` for a statement that only the query history knows.
    pub observed_at: Option<String>,
    /// `None` until somebody could look for it in the query history.
    pub history: Option<DerivedHistoryMatch>,
}

impl DerivedStatement {
    pub fn new(sql: DefinitionPayload) -> Self {
        Self { identity: None, code: None, query_hash: None, object: None, sql, observed_at: None, history: None }
    }

    pub(super) fn from_activity<N, L>(row: &RequestPoint<N, L>, observed_at: &str) -> Self {
        Self {
            identity: row.statement_identity.clone().map(DerivedStatementIdentity::Native),
            code: row.code.clone(),
            query_hash: row.query_hash.clone(),
            observed_at: Some(observed_at.into()),
            ..Self::new(row.statement.clone())
        }
    }

    fn texts_mut(&mut self) -> impl Iterator<Item = &mut DefinitionPayload> {
        let batch = self.code.as_mut().and_then(|code| match &mut code.content {
            CodeContent::Batch { text } => Some(text),
            CodeContent::Unknown | CodeContent::Module { .. } => None,
        });
        std::iter::once(&mut self.sql).chain(batch)
    }

    fn is_valid(&self) -> bool {
        self.identity.as_ref().is_none_or(DerivedStatementIdentity::is_valid)
            && self.code.as_ref().is_none_or(|code| code.is_valid() && code.batch().is_none_or(valid_sql_payload))
            && [&self.query_hash, &self.object].into_iter().flatten().all(|value| bounded(value))
            && valid_sql_payload(&self.sql)
            && self.observed_at.as_deref().is_none_or(super::utc)
            && self.history.as_ref().is_none_or(DerivedHistoryMatch::is_valid)
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum DerivedStatementIdentity {
    /// The server's own name for a statement that ran, such as a handle and the place in its batch.
    Native(NativeIdentity),
    QueryHistory(NativeQueryIdentity),
    /// The row of its running totals.
    StatementCounters(NativeQueryIdentity),
}

impl DerivedStatementIdentity {
    fn is_valid(&self) -> bool {
        match self {
            Self::Native(identity) => identity.is_valid(),
            Self::QueryHistory(query) | Self::StatementCounters(query) => query.is_valid(),
        }
    }

    pub(super) fn label(&self) -> &str {
        match self {
            Self::Native(identity) => &identity.id,
            Self::QueryHistory(query) | Self::StatementCounters(query) => &query.query_id,
        }
    }
}

/// How a statement was found in the query history, from the weakest match to the strongest.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum DerivedHistoryMatch {
    /// All definitions of these captures were read, and none is this statement.
    NoMatch {
        captures: Vec<DiagnosticCaptureRef>,
    },
    /// Several queries fit, and nothing says which one ran.
    Ambiguous {
        queries: Vec<NativeQueryIdentity>,
        evidence: Vec<DiagnosticEvidenceRef>,
    },
    /// These queries have its hash. Which of them ran isn't known.
    Family {
        queries: Vec<NativeQueryIdentity>,
        evidence: Vec<DiagnosticEvidenceRef>,
    },
    Exact {
        query: NativeQueryIdentity,
        plans: Vec<DerivedHistoryPlan>,
        evidence: Vec<DiagnosticEvidenceRef>,
    },
}

impl DerivedHistoryMatch {
    fn evidence(&self) -> &[DiagnosticEvidenceRef] {
        match self {
            Self::NoMatch { .. } => &[],
            Self::Ambiguous { evidence, .. } | Self::Family { evidence, .. } | Self::Exact { evidence, .. } => evidence,
        }
    }

    fn is_valid(&self) -> bool {
        let receipts = self.evidence();
        match self {
            Self::NoMatch { captures } => !captures.is_empty() && captures.iter().all(DiagnosticCaptureRef::is_valid),
            Self::Ambiguous { queries, .. } => {
                queries.len() > 1 && queries.iter().all(NativeQueryIdentity::is_valid) && cited(receipts)
            }
            Self::Family { queries, .. } => {
                !queries.is_empty() && queries.iter().all(NativeQueryIdentity::is_valid) && cited(receipts)
            }
            Self::Exact { query, plans, .. } => {
                query.is_valid()
                    && plans.iter().all(|plan| plan.identity.is_valid() && plan.identity.query == *query)
                    && cited(receipts)
            }
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct DerivedHistoryPlan {
    pub identity: NativePlanIdentity,
    pub plan_hash: Option<String>,
    pub link: DerivedPlanLink,
}

/// Why a statement may be responsible. The list is closed: that a session ran it is no reason.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum DerivedStatementSupport {
    /// Others wait for its open transaction, and the plan it runs writes to the object they wait for.
    WritesBlockedObject,
    /// It is one of this many statements of the transaction that can have touched the object.
    OneOfSeveralOnObject { statements: u32 },
    /// The same transaction was seen with it on that object earlier.
    SeenOnObject { observed_at: String, evidence: Vec<DiagnosticEvidenceRef> },
    /// It held part of the memory or the workers that ran short.
    HeldScarceResource,
}

impl DerivedStatementSupport {
    fn is_valid(&self) -> bool {
        match self {
            Self::WritesBlockedObject | Self::HeldScarceResource => true,
            Self::OneOfSeveralOnObject { statements } => *statements > 1,
            Self::SeenOnObject { observed_at, evidence } => super::utc(observed_at) && cited(evidence),
        }
    }
}

/// How it is known that this statement, and not only its session, is responsible.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum DerivedStatementProof {
    /// The server measured this statement's own work.
    MeasuredWork,
    /// Its own request stood in the queue ahead of the others.
    QueuedRequest,
    /// The task that the server names as the holder was running it.
    RunningTask,
    /// The memory or the workers were reserved for it.
    StatementReservation,
    /// The transaction that holds the lock lives only as long as this one statement.
    StatementTransaction { basis: DerivedTransactionBasis },
    /// Of all statements of the transaction, only this one can have touched the locked object.
    OnlyStatementOnObject {
        resource: String,
        object: String,
        code: CodeIdentity,
        statements_checked: u32,
        basis: DerivedTransactionBasis,
    },
}

impl DerivedStatementProof {
    /// Only a statement that ran has a request, a task, a reservation or a transaction.
    fn fits_identity(&self, identity: &DerivedStatementIdentity) -> bool {
        matches!(self, Self::MeasuredWork) || matches!(identity, DerivedStatementIdentity::Native(_))
    }
}

/// How a server shows which statements a transaction ran. Each engine's owner adds its own way after it was measured on a
/// real server. There is none yet, so nobody can claim a proof that needs one.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum DerivedTransactionBasis {}

/// A statement that evidence links to the cause. Reading a stored one passes the same check as making one.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(try_from = "ResponsibleStatementWire")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct ResponsibleStatement {
    statement: DerivedStatement,
    proof: DerivedStatementProof,
    evidence: Vec<DiagnosticEvidenceRef>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResponsibleStatementWire {
    statement: DerivedStatement,
    proof: DerivedStatementProof,
    evidence: Vec<DiagnosticEvidenceRef>,
}

impl TryFrom<ResponsibleStatementWire> for ResponsibleStatement {
    type Error = culprit_model::Error;
    fn try_from(wire: ResponsibleStatementWire) -> Result<Self> {
        let ResponsibleStatementWire { statement, proof, evidence } = wire;
        Self { statement, proof, evidence }.checked()
    }
}

impl ResponsibleStatement {
    pub fn new(
        identity: DerivedStatementIdentity,
        statement: DerivedStatement,
        proof: DerivedStatementProof,
        evidence: Vec<DiagnosticEvidenceRef>,
    ) -> Result<Self> {
        let mut statement = DerivedStatement { identity: Some(identity), ..statement };
        statement.texts_mut().for_each(leave_long_sql_in_original);
        Self { statement, proof, evidence }.checked()
    }

    pub fn proof(&self) -> &DerivedStatementProof {
        &self.proof
    }

    fn is_valid(&self) -> bool {
        self.statement.is_valid()
            && self.statement.identity.as_ref().is_some_and(|identity| self.proof.fits_identity(identity))
            && cited(&self.evidence)
    }

    fn checked(self) -> Result<Self> {
        self.is_valid().then_some(self).ok_or_else(|| locate_error!(DeliveryProblem::InvalidContract.error()))
    }
}

pub(super) fn cited(evidence: &[DiagnosticEvidenceRef]) -> bool {
    !evidence.is_empty() && valid_receipts(evidence)
}

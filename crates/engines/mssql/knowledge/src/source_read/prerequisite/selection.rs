//! An episode can nominate only the native question justified by its signal and report.
//! The same borrowed evidence constrains a restored stage, before its rows are reopened.
use super::{CurrentExecutionPrerequisite, MssqlPrerequisite, MssqlQuestion, NamedStatement};
use crate::{
    diagnostic_report::MssqlDiagnosticReport,
    diagnostic_signal::{LogWriteLimit, MssqlDiagnosticSignal, original::MssqlOriginalCondition},
    operations::{
        compiler_receipts::CompilationAdmissionReport,
        transactions::{CleanupBoundary, MssqlCleanupTransaction},
    },
    query_store::{failure::QueryHistoryFailure, identity::same_query_incarnation},
    request_work::task_space::HeldTemporarySpace,
};
use culprit_model::{ActivityKey, NativeActivityIdentity, NativeIdentity, NativeQueryIdentity};
use culprit_protocol::{
    DiagnosticEvidenceRef, QueryIdGeneration,
    activity::{ActivityLock, ActivityRequestFocus, RequestPoint, RequestSession},
    own_followups::FollowupCause,
    source_read::FollowupOrigin,
};

#[derive(Clone)]
pub(crate) enum ReadTrigger<'a> {
    Admission(&'a CompilationAdmissionReport),
    /// A query of which many runs failed, far more than usual.
    History {
        query: &'a NativeQueryIdentity,
        query_ids: QueryIdGeneration,
    },
    Cleanup {
        session: &'a NativeActivityIdentity,
        transaction: &'a NativeActivityIdentity,
    },
    WorkerQueue,
    LogRate,
    ClientOutput {
        key: &'a ActivityKey,
        statement: &'a NativeIdentity,
    },
    CurrentWork(&'a DiagnosticEvidenceRef),
    /// A request has run for long, and nobody has seen yet what it's at work on.
    UnseenWork,
    /// Those that used up what others waited for, as this row of the answer and the others beside it say.
    Statements {
        observation: &'a DiagnosticEvidenceRef,
        statements: &'a [NamedStatement],
    },
    /// The one of a request that keeps too much of tempdb.
    Allocation {
        request: &'a ActivityKey,
        statement: &'a NativeIdentity,
    },
}

impl<'a> ReadTrigger<'a> {
    pub fn from_wait(wait: &MssqlDiagnosticSignal) -> Option<Self> {
        match wait {
            MssqlDiagnosticSignal::WorkerStarvation { .. } => Some(Self::WorkerQueue),
            // The components explain only what the database itself may write. A pool or a server has another limit.
            MssqlDiagnosticSignal::LogRateGovernance { limit: LogWriteLimit::Database, .. } => Some(Self::LogRate),
            _ => None,
        }
    }

    pub fn from_answer(answer: &'a MssqlDiagnosticReport) -> Option<Self> {
        match answer {
            MssqlDiagnosticReport::CompilationAdmission { report } => Some(Self::Admission(report)),
            MssqlDiagnosticReport::RequestMemory { observation, statements, .. } => {
                (!statements.is_empty()).then_some(Self::Statements { observation, statements })
            }
            MssqlDiagnosticReport::PageWait { .. }
            | MssqlDiagnosticReport::PageWaitWriters { .. }
            | MssqlDiagnosticReport::PageTaskHolders { .. } => None,
        }
    }

    pub fn from_cause(cause: FollowupCause<'a>) -> Option<Self> {
        match cause {
            FollowupCause::ClientOutput { key, statement } => Some(Self::ClientOutput { key, statement: statement? }),
            FollowupCause::CurrentWork(observation) => Some(Self::CurrentWork(observation)),
            FollowupCause::StatementHour { query, query_ids, .. } => Some(Self::History { query, query_ids }),
            FollowupCause::UnseenWork(_) => Some(Self::UnseenWork),
            FollowupCause::LockWait(_) => None,
        }
    }

    pub fn from_original(condition: &'a MssqlOriginalCondition) -> Option<Self> {
        match condition {
            MssqlOriginalCondition::CleanupBoundary(CleanupBoundary { session, transaction }) => {
                Some(Self::Cleanup { session, transaction })
            }
            MssqlOriginalCondition::WorkerQueue => Some(Self::WorkerQueue),
            MssqlOriginalCondition::TemporarySpace(HeldTemporarySpace { request, statement_identity }) => {
                Some(Self::Allocation { request, statement: statement_identity })
            }
            _ => None,
        }
    }

    /// The incident doesn't keep all that these questions need, so they take the rest from an authenticated row.
    pub fn followup(self, question: MssqlQuestion) -> Option<FollowupOrigin<'a>> {
        match (self, question) {
            (Self::ClientOutput { .. }, MssqlQuestion::OutputGrantRetention)
            | (Self::Allocation { .. }, MssqlQuestion::StatementDefinitions) => Some(FollowupOrigin::First),
            (
                Self::CurrentWork(observation),
                MssqlQuestion::RelationalInputContext | MssqlQuestion::CurrentExecutionProfile,
            ) => Some(FollowupOrigin::Report(observation)),
            _ => None,
        }
    }

    /// Clone the admitted receipt or identities only when their question was actually selected.
    pub fn nominate<Row>(self, question: MssqlQuestion) -> Option<MssqlPrerequisite<Row>> {
        Some(match (self, question) {
            (Self::Admission(report), MssqlQuestion::CompilationHistory) => {
                MssqlPrerequisite::CompilationAdmission { observation: Box::new(report.observation.clone()) }
            }
            (Self::History { query, query_ids }, MssqlQuestion::CompilationHistory) => {
                MssqlPrerequisite::ObservedQueryHistoryFailure { query: query.clone(), query_ids }
            }
            (Self::WorkerQueue, MssqlQuestion::WorkerStarvation) => MssqlPrerequisite::ObservedWorkerQueue,
            (Self::LogRate, MssqlQuestion::HyperscaleLogComponents) => MssqlPrerequisite::ObservedLogRateWait,
            (Self::Statements { observation, statements }, MssqlQuestion::StatementDefinitions) => {
                MssqlPrerequisite::AnsweredStatements {
                    observation: Box::new(observation.clone()),
                    statements: statements.to_vec(),
                }
            }
            (Self::Cleanup { session, transaction }, MssqlQuestion::TemporarySpaceContributors) => {
                MssqlPrerequisite::ObservedCleanupBoundary {
                    session: session.clone(),
                    transaction: transaction.clone(),
                }
            }
            _ => return None,
        })
    }

    pub fn accepts<N: RequestSession, L: ActivityLock>(self, proof: &MssqlPrerequisite<RequestPoint<N, L>>) -> bool {
        match (self, proof) {
            (Self::Admission(original), MssqlPrerequisite::CompilationAdmission { observation }) => {
                original.observation == **observation
            }
            (
                Self::History { query: original, query_ids: owner },
                MssqlPrerequisite::ObservedQueryHistoryFailure { query, query_ids },
            ) => query == original && owner == *query_ids,
            (
                Self::Cleanup { session: original_session, transaction: original_transaction },
                MssqlPrerequisite::ObservedCleanupBoundary { session, transaction },
            ) => original_session == session && original_transaction == transaction,
            (Self::WorkerQueue, MssqlPrerequisite::ObservedWorkerQueue)
            | (Self::LogRate, MssqlPrerequisite::ObservedLogRateWait) => true,
            (
                Self::Statements { observation: named_by, statements: original },
                MssqlPrerequisite::AnsweredStatements { observation, statements },
            ) => named_by == observation.as_ref() && original == statements,
            (Self::Allocation { request, statement: kept }, MssqlPrerequisite::ObservedAllocation { statement }) => {
                statement.is_kept_by(request, kept)
            }
            (Self::ClientOutput { key, statement }, MssqlPrerequisite::ObservedClientOutputWait { request }) => {
                request.original.key == *key && request.statement_identity.as_ref() == Some(statement)
            }
            (Self::CurrentWork(actual), MssqlPrerequisite::ObservedCurrentRequestPlan { observation, .. })
            | (
                Self::CurrentWork(actual),
                MssqlPrerequisite::ObservedCurrentExecutionRequest(CurrentExecutionPrerequisite {
                    observation, ..
                }),
            ) => observation.as_ref() == actual,
            // The question stays right if a later look finds another run at work. The host compares the request.
            (Self::UnseenWork | Self::CurrentWork(_), MssqlPrerequisite::ObservedEndedRequest { .. }) => true,
            _ => false,
        }
    }
}

impl<N: RequestSession, L: ActivityLock> MssqlPrerequisite<RequestPoint<N, L>> {
    /// The episode stores exact identities. A physical Query Store row may express the same compile time
    /// with a different UTC offset, so reopening a row uses native incarnation equality.
    pub fn matches_failure(&self, failure: &QueryHistoryFailure<'_>) -> bool {
        let Self::ObservedQueryHistoryFailure { query, .. } = self else { return false };
        let NativeIdentity { id, qualifiers, original: _ } = failure.query.clone();
        same_query_incarnation(query, &NativeQueryIdentity { query_id: id, qualifiers })
    }

    pub fn matches_original_condition(
        &self,
        condition: &MssqlOriginalCondition,
        boundary: Option<&MssqlCleanupTransaction>,
    ) -> bool {
        if let Self::ObservedCleanupBoundary { session, transaction } = self
            && !boundary.is_some_and(|oldest| {
                oldest.needs_cleanup_investigation() && oldest.session == *session && oldest.transaction == *transaction
            })
        {
            return false;
        }
        ReadTrigger::from_original(condition).is_some_and(|trigger| trigger.accepts(self))
    }
}

impl<Row> MssqlPrerequisite<Row> {
    pub fn matches_episode_basis(&self, basis: &DiagnosticEvidenceRef, first: &DiagnosticEvidenceRef) -> bool {
        match self {
            Self::ObservedCleanupBoundary { .. } | Self::ObservedCurrentRequestPlan { .. } => {
                basis.source_scope_id == first.source_scope_id && basis.native_key == first.native_key
            }
            // The poll that showed it can be a later one, with another run of the same work.
            Self::ObservedCurrentExecutionRequest(CurrentExecutionPrerequisite { request, .. })
            | Self::ObservedEndedRequest { request, .. } => basis == &request.parent,
            _ => basis == first,
        }
    }

    /// The request that has to be the one of the incident.
    pub fn recorded_execution_request(&self) -> Option<&ActivityRequestFocus<Row>> {
        match self {
            Self::ObservedCurrentExecutionRequest(CurrentExecutionPrerequisite { request, .. })
            | Self::ObservedEndedRequest { request, .. } => Some(request),
            _ => None,
        }
    }
}

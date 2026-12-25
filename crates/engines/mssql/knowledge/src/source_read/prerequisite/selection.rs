//! An episode can nominate only the native question justified by its signal and report.
//! The same borrowed evidence constrains a restored stage, before its rows are reopened.
use super::{CurrentExecutionPrerequisite, MssqlPrerequisite, MssqlQuestion};
use crate::{
    diagnostic_signal::{MssqlDiagnosticSignal, original::MssqlOriginalCondition},
    operations::{compiler_receipts::CompilationAdmissionReport, transactions::MssqlCleanupTransaction},
    query_store::identity::same_query_incarnation,
};
use culprit_model::{ActivityKey, NativeActivityIdentity, NativeIdentity, NativeQueryIdentity};
use culprit_protocol::{
    DiagnosticEvidenceRef, QueryIdGeneration,
    activity::{ActivityLock, ActivityRequestFocus, RequestPoint, RequestSession},
    source_read::FollowupOrigin,
};

#[derive(Clone)]
pub enum ReadTrigger<'a> {
    Admission(&'a CompilationAdmissionReport),
    History { query: &'a NativeIdentity, query_ids: QueryIdGeneration },
    Cleanup { session: &'a NativeActivityIdentity, transaction: &'a NativeActivityIdentity },
    WorkerQueue,
    LogRate,
    ClientOutput { key: &'a ActivityKey, statement: &'a NativeIdentity },
    CurrentWork(&'a DiagnosticEvidenceRef),
}

impl<'a> ReadTrigger<'a> {
    pub fn from_wait(wait: &MssqlDiagnosticSignal, admission: Option<&'a CompilationAdmissionReport>) -> Option<Self> {
        match (wait, admission) {
            (MssqlDiagnosticSignal::CompilationAdmission { .. }, Some(report)) => Some(Self::Admission(report)),
            (MssqlDiagnosticSignal::WorkerStarvation { .. }, None) => Some(Self::WorkerQueue),
            (MssqlDiagnosticSignal::LogRateGovernance { .. }, None) => Some(Self::LogRate),
            _ => None,
        }
    }

    /// `query_ids` belong to the original, and only a query from Query Store has an ID that needs them.
    pub fn from_original(condition: &'a MssqlOriginalCondition, query_ids: QueryIdGeneration) -> Option<Self> {
        match condition {
            MssqlOriginalCondition::QueryHistory { query, .. } => Some(Self::History { query, query_ids }),
            MssqlOriginalCondition::CleanupBoundary { session, transaction } => {
                Some(Self::Cleanup { session, transaction })
            }
            MssqlOriginalCondition::WorkerQueue => Some(Self::WorkerQueue),
            _ => None,
        }
    }

    /// The output and current-work questions require a separately authenticated activity or work row.
    pub fn followup(self, question: MssqlQuestion) -> Option<FollowupOrigin<'a>> {
        match (self, question) {
            (Self::ClientOutput { .. }, MssqlQuestion::OutputGrantRetention) => Some(FollowupOrigin::First),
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
                MssqlPrerequisite::ObservedQueryHistoryFailure {
                    query: NativeQueryIdentity { query_id: query.id.clone(), qualifiers: query.qualifiers.clone() },
                    query_ids,
                }
            }
            (Self::WorkerQueue, MssqlQuestion::WorkerStarvation) => MssqlPrerequisite::ObservedWorkerQueue,
            (Self::LogRate, MssqlQuestion::HyperscaleLogComponents) => MssqlPrerequisite::ObservedLogRateWait,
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
            ) => query.query_id == original.id && query.qualifiers == original.qualifiers && owner == *query_ids,
            (
                Self::Cleanup { session: original_session, transaction: original_transaction },
                MssqlPrerequisite::ObservedCleanupBoundary { session, transaction },
            ) => original_session == session && original_transaction == transaction,
            (Self::WorkerQueue, MssqlPrerequisite::ObservedWorkerQueue)
            | (Self::LogRate, MssqlPrerequisite::ObservedLogRateWait) => true,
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
            _ => false,
        }
    }
}

impl<N: RequestSession, L: ActivityLock> MssqlPrerequisite<RequestPoint<N, L>> {
    /// The episode stores exact identities. A physical Query Store row may express the same compile time
    /// with a different UTC offset, so reopening a row uses native incarnation equality.
    pub fn matches_original_condition(
        &self,
        condition: MssqlOriginalCondition,
        boundary: Option<&MssqlCleanupTransaction>,
    ) -> bool {
        if let Self::ObservedQueryHistoryFailure { query, .. } = self {
            let MssqlOriginalCondition::QueryHistory { query: original, .. } = condition else {
                return false;
            };
            return same_query_incarnation(
                query,
                &NativeQueryIdentity { query_id: original.id, qualifiers: original.qualifiers },
            );
        }
        if let Self::ObservedCleanupBoundary { session, transaction } = self
            && !boundary.is_some_and(|oldest| {
                oldest.needs_cleanup_investigation() && oldest.session == *session && oldest.transaction == *transaction
            })
        {
            return false;
        }
        // Only a failed run needs the IDs of a history, and it has returned above.
        ReadTrigger::from_original(&condition, QueryIdGeneration::InTarget).is_some_and(|trigger| trigger.accepts(self))
    }
}

impl<Row> MssqlPrerequisite<Row> {
    pub fn matches_episode_basis(&self, basis: &DiagnosticEvidenceRef, first: &DiagnosticEvidenceRef) -> bool {
        match self {
            Self::ObservedCleanupBoundary { .. } | Self::ObservedCurrentRequestPlan { .. } => {
                basis.source_scope_id == first.source_scope_id && basis.native_key == first.native_key
            }
            Self::ObservedCurrentExecutionRequest(proof) => basis == &proof.request.parent,
            _ => basis == first,
        }
    }

    pub fn recorded_execution_request(&self) -> Option<&ActivityRequestFocus<Row>> {
        if let Self::ObservedCurrentExecutionRequest(proof) = self { Some(&proof.request) } else { None }
    }
}

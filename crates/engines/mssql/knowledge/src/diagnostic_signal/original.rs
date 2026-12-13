//! SQL Server observations can identify a failure or a cleanup boundary without an Activity request.
//! Query Store identities describe historical execution populations, never individual current executions.
use crate::{dataset::IncidentFamily, query_store::failure::QueryHistoryFailure};
use culprit_model::{ActivityKey, NativeActivityIdentity, NativeIdentity, i18n::Message, message};
use culprit_protocol::NativeRecordIdentity;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(tag = "kind", deny_unknown_fields)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub enum MssqlOriginalCondition {
    #[serde(rename = "mssql-out-of-memory")]
    OutOfMemory,
    /// Positive native worker wait/work queue only. This establishes no actor or database ownership.
    #[serde(rename = "mssql-worker-queue")]
    WorkerQueue,
    /// Qualified failure, deadlock or client-attention event. A handled user error is insufficient.
    #[serde(rename = "mssql-extended-event")]
    ExtendedEvent,
    #[serde(rename = "mssql-cleanup-boundary")]
    CleanupBoundary { session: NativeActivityIdentity, transaction: NativeActivityIdentity },
    /// A checked request cannot identify the statement which allocated earlier retained pages.
    #[serde(rename = "mssql-temporary-space")]
    TemporarySpace { request: ActivityKey, statement_identity: NativeIdentity },
    #[serde(rename = "mssql-query-history")]
    QueryHistory { execution_type: u8, query: NativeIdentity, plan: NativeIdentity, cohort: NativeIdentity },
}

impl From<QueryHistoryFailure<'_>> for MssqlOriginalCondition {
    fn from(failure: QueryHistoryFailure<'_>) -> Self {
        Self::QueryHistory {
            execution_type: failure.execution_type,
            query: failure.query.clone(),
            plan: failure.plan.clone(),
            cohort: failure.cohort.clone(),
        }
    }
}

impl MssqlOriginalCondition {
    pub fn investigation_label(&self) -> Option<Message> {
        match self {
            Self::WorkerQueue => Some(message!("view.worker_starvation.question")),
            Self::CleanupBoundary { .. } => Some(message!("view.tempdb_question.question")),
            _ => None,
        }
    }

    pub fn is_valid(&self) -> bool {
        match self {
            Self::CleanupBoundary { session, transaction } => session.is_valid() && transaction.is_valid(),
            Self::TemporarySpace { request, statement_identity } => {
                request.is_valid() && request.request.is_some() && statement_identity.is_valid()
            }
            Self::QueryHistory { .. } => self.query_history().is_some_and(|failure| failure.is_valid()),
            Self::OutOfMemory | Self::WorkerQueue | Self::ExtendedEvent => true,
        }
    }

    pub fn accepts_identity(&self, key: &NativeRecordIdentity) -> bool {
        if !self.is_valid() || !key.is_valid() {
            return false;
        }
        match (self.query_history(), key) {
            (Some(failure), NativeRecordIdentity::Runtime(native)) => failure.matches_record(native),
            (None, NativeRecordIdentity::Operational { .. }) => true,
            _ => false,
        }
    }

    pub fn group_namespace(&self) -> Option<&'static str> {
        self.query_history().map(|_| "diagnostic-original-history-population-v1")
    }

    pub fn query_history(&self) -> Option<QueryHistoryFailure<'_>> {
        let Self::QueryHistory { execution_type, query, plan, cohort } = self else { return None };
        Some(QueryHistoryFailure { execution_type: *execution_type, query, plan, cohort })
    }

    pub fn temporary_allocation_session(&self) -> Option<&NativeActivityIdentity> {
        let Self::TemporarySpace { request, .. } = self else { return None };
        Some(&request.session)
    }

    pub fn resource_family(&self) -> Option<IncidentFamily> {
        match self {
            Self::OutOfMemory => Some(IncidentFamily::MemoryFailures),
            Self::WorkerQueue => Some(IncidentFamily::WorkerQueues),
            Self::CleanupBoundary { .. } => Some(IncidentFamily::Cleanup),
            Self::TemporarySpace { .. } => Some(IncidentFamily::TaskSpace),
            Self::ExtendedEvent | Self::QueryHistory { .. } => None,
        }
    }

    pub fn has_current_lifecycle(&self) -> bool {
        matches!(self, Self::CleanupBoundary { .. })
    }
}

impl<Request, Source, Row, Session> crate::facts::MssqlFact<Request, Source, Row, Session> {
    pub fn failure_point(&self) -> Option<&culprit_mssql_portable::plan::MssqlExtendedEventObservation> {
        let Self::MssqlExtendedEvent(event) = self else { return None };
        Some(event)
    }

    pub fn original_failure_condition(&self) -> Option<MssqlOriginalCondition> {
        crate::native_failures::extended_events::is_incident_event(self.failure_point()?)
            .then_some(MssqlOriginalCondition::ExtendedEvent)
    }

    pub fn original_resource_condition(&self) -> Option<MssqlOriginalCondition> {
        match self {
            Self::MssqlOutOfMemory(_) => Some(MssqlOriginalCondition::OutOfMemory),
            Self::MssqlCleanupHorizon(row) => {
                let boundary = row.oldest_confirmed.as_deref()?;
                Some(MssqlOriginalCondition::CleanupBoundary {
                    session: boundary.session.clone(),
                    transaction: boundary.transaction.clone(),
                })
            }
            _ => None,
        }
    }
}

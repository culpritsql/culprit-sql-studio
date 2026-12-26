//! SQL Server observations can identify a failure or a cleanup boundary without an Activity request.
//! Query Store identities describe historical execution populations, never individual current executions.
use crate::{
    dataset::IncidentFamily, query_store::failure::QueryHistoryFailure, request_work::participant::RequestObservation,
    who,
};
use culprit_check_kit::incident_limit::{
    Extent, FailureLimit, FailureWeight, IncidentLimit, RecordedTrouble, WaitLimit,
};
use culprit_model::{ActivityKey, NativeActivityIdentity, NativeIdentity, i18n::Message, message};
use culprit_protocol::{NativeRecordIdentity, recipes::Trigger};
use serde::{Deserialize, Serialize};
use std::time::Duration;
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
    /// An event that is a trouble even once. One that has to repeat is grouped by its error and its statement.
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
    #[deny(clippy::wildcard_enum_match_arm)]
    pub fn declared(&self) -> RecordedTrouble {
        let (limit, responsible) = match self {
            Self::OutOfMemory => (IncidentLimit::Once("the server ran out of memory"), who::OUT_OF_MEMORY),
            Self::WorkerQueue => (IncidentLimit::Wait(WaitLimit::WAIT), culprit_check_kit::who::WORKERS),
            Self::ExtendedEvent => {
                (IncidentLimit::Once("only events that count once become this condition"), who::RECORDED_EVENT)
            }
            Self::CleanupBoundary { .. } => (IncidentLimit::HOLDS_CLEANUP_BACK, who::VERSIONS),
            Self::TemporarySpace { .. } => (IncidentLimit::TEMPORARY_SPACE, who::TEMPORARY_SPACE),
            Self::QueryHistory { .. } => (IncidentLimit::Failures(FailureLimit::STATEMENT), who::STOPPED_EXECUTIONS),
        };
        RecordedTrouble { limit, responsible, trigger: Trigger::Own(self.asks()) }
    }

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

impl<Request: RequestObservation, Source, Row> crate::facts::MssqlFact<Request, Source, Row> {
    pub fn failure_point(&self) -> Option<&culprit_mssql_portable::plan::MssqlExtendedEventObservation> {
        let Self::MssqlExtendedEvent(event) = self else { return None };
        Some(event)
    }

    pub fn failure_weight(&self) -> Option<FailureWeight> {
        crate::native_failures::extended_events::incident_weight(self.failure_point()?)
    }

    /// What this row adds to its trouble. A row that measures nothing of it gives nothing, and that reaches no limit.
    pub fn incident_extent(&self) -> Extent {
        match self {
            Self::MssqlExtendedEvent(_) => Extent::times(1),
            Self::MssqlCleanupHorizon(row) => Extent::lasting(
                row.oldest_confirmed
                    .as_ref()
                    .and_then(|oldest| oldest.age_seconds)
                    .map(|age| Duration::from_secs(age.get())),
            ),
            Self::TaskSpace(task) => Extent::of_bytes(task.retained_bytes()),
            Self::Queue(queue) => {
                let longest = queue.longest_of_everybody_ms();
                let lasts = longest.map(|longest| Duration::from_millis(longest.get()));
                Extent { count: Some(queue.everybody()), ..Extent::lasting(lasts) }
            }
            _ => Extent::default(),
        }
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

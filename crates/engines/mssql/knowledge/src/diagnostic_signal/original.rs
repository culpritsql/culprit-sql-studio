//! SQL Server observations can identify a failure or a cleanup boundary without an Activity request.
use crate::{dataset::IncidentFamily, request_work::participant::RequestObservation, who};
use culprit_check_kit::{
    incident_limit::{Extent, FailureWeight, IncidentLimit, RecordedTrouble, WaitLimit},
    sections::failures::RecordedFailure,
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
            Self::OutOfMemory | Self::WorkerQueue | Self::ExtendedEvent => true,
        }
    }

    pub fn accepts_identity(&self, key: &NativeRecordIdentity) -> bool {
        self.is_valid() && key.is_valid() && matches!(key, NativeRecordIdentity::Operational { .. })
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
            Self::ExtendedEvent => None,
        }
    }

    /// The rows of one read that show the same trouble together. A scheduler has only a part of the server's queue.
    pub fn group_namespace(&self) -> Option<&'static str> {
        matches!(self, Self::WorkerQueue).then_some("mssql-worker-queue-v1")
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

    pub fn recorded_failure(&self) -> Option<RecordedFailure<'_>> {
        self.failure_point().map(crate::native_failures::extended_events::recorded_failure)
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

//! SQL Server observations can identify a failure or a cleanup boundary without an Activity request.
use crate::{dataset::IncidentFamily, request_work::participant::RequestObservation, who};
use culprit_check_kit::{
    incident_limit::{Extent, FailureWeight, IncidentLimit, RecordedTrouble, WaitLimit},
    own_conditions::{ConditionTitle, KnownCondition, OwnCondition},
    sections::failures::RecordedFailure,
};
use culprit_model::{
    ActivityKey, MeasurementScope, NativeActivityIdentity, NativeIdentity, ids::valid_evidence_key, message,
};
use culprit_protocol::{
    diagnostic_revision::{AfterRestart, IncidentRecovery, OldMoment},
    own_failures::OwnFailures,
    recipes::Trigger,
};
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
    ExtendedEvent {
        /// The number of the error.
        error: String,
        /// The mark of its moment, only if each one is a trouble of its own, as a deadlock is.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        only_at: Option<String>,
    },
    #[serde(rename = "mssql-cleanup-boundary")]
    CleanupBoundary { session: NativeActivityIdentity, transaction: NativeActivityIdentity },
    /// A checked request cannot identify the statement which allocated earlier retained pages.
    #[serde(rename = "mssql-temporary-space")]
    TemporarySpace { request: ActivityKey, statement_identity: NativeIdentity },
}

impl KnownCondition for MssqlOriginalCondition {
    #[deny(clippy::wildcard_enum_match_arm)]
    fn declared(&self) -> RecordedTrouble {
        let (limit, responsible) = match self {
            Self::OutOfMemory => (IncidentLimit::Once("the server ran out of memory"), who::OUT_OF_MEMORY),
            Self::WorkerQueue => (IncidentLimit::Wait(WaitLimit::WAIT), culprit_check_kit::who::WORKERS),
            Self::ExtendedEvent { .. } => {
                (IncidentLimit::Once("only events that count once become this condition"), who::RECORDED_EVENT)
            }
            Self::CleanupBoundary { .. } => (IncidentLimit::HOLDS_CLEANUP_BACK, who::VERSIONS),
            Self::TemporarySpace { .. } => (IncidentLimit::TEMPORARY_SPACE, who::TEMPORARY_SPACE),
        };
        RecordedTrouble { limit, responsible, trigger: Trigger::Own(self.own_trigger()) }
    }

    fn title(&self) -> ConditionTitle {
        match self {
            Self::WorkerQueue => ConditionTitle::Own(message!("view.worker_starvation.question")),
            Self::CleanupBoundary { .. } => ConditionTitle::Own(message!("view.tempdb_question.question")),
            _ => ConditionTitle::Other,
        }
    }

    fn is_valid(&self) -> bool {
        match self {
            Self::CleanupBoundary { session, transaction } => session.is_valid() && transaction.is_valid(),
            Self::TemporarySpace { request, statement_identity } => {
                request.is_valid() && request.request.is_some() && statement_identity.is_valid()
            }
            Self::ExtendedEvent { error, only_at } => {
                valid_evidence_key(error) && only_at.as_deref().is_none_or(valid_evidence_key)
            }
            Self::OutOfMemory | Self::WorkerQueue => true,
        }
    }

    /// A scheduler has only a part of the server's queue.
    fn group_namespace(&self) -> Option<&'static str> {
        matches!(self, Self::WorkerQueue).then_some("mssql-worker-queue-v1")
    }

    #[deny(clippy::wildcard_enum_match_arm)]
    fn happens_to(&self) -> Option<Vec<&str>> {
        match self {
            Self::OutOfMemory => Some(Vec::new()),
            Self::ExtendedEvent { error, only_at } => {
                Some([error.as_str()].into_iter().chain(only_at.as_deref()).collect())
            }
            Self::WorkerQueue | Self::CleanupBoundary { .. } | Self::TemporarySpace { .. } => None,
        }
    }

    #[deny(clippy::wildcard_enum_match_arm)]
    fn recovery_policy(&self) -> IncidentRecovery {
        match self {
            // The server keeps a record of the event alone, and the report lists what it keeps.
            Self::OutOfMemory | Self::ExtendedEvent { .. } => IncidentRecovery::Moment(OldMoment::ShownElsewhere),
            // The transaction, the queue and the request's pages in tempdb end with the process.
            Self::CleanupBoundary { .. } | Self::WorkerQueue => IncidentRecovery::CompleteScope(AfterRestart::Over),
            Self::TemporarySpace { .. } => IncidentRecovery::Listed(AfterRestart::Over),
        }
    }

    /// Its family already says what is measured.
    fn fits_measurement(&self, _: MeasurementScope) -> bool {
        true
    }

    fn has_execution_record(&self) -> bool {
        false
    }
}

impl OwnCondition for MssqlOriginalCondition {
    type Family = IncidentFamily;

    fn family(&self) -> Option<IncidentFamily> {
        match self {
            Self::OutOfMemory => Some(IncidentFamily::MemoryFailures),
            Self::WorkerQueue => Some(IncidentFamily::WorkerQueues),
            Self::CleanupBoundary { .. } => Some(IncidentFamily::Cleanup),
            Self::TemporarySpace { .. } => Some(IncidentFamily::TaskSpace),
            Self::ExtendedEvent { .. } => None,
        }
    }
}

impl<Request: RequestObservation, Source, Row> crate::facts::MssqlFact<Request, Source, Row> {
    pub fn failure_weight(&self) -> Option<FailureWeight> {
        crate::native_failures::extended_events::incident_weight(self.event()?)
    }

    pub fn recorded_failure(&self) -> Option<RecordedFailure<'_>> {
        self.event().map(crate::native_failures::extended_events::recorded_failure)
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

//! The troubles that SQL Server's own rows show, without a request of a poll. Each line names the type beside the rule that
//! declares it.
use crate::{
    dataset::IncidentFamily,
    facts::MssqlFact,
    memory_failures::OutOfMemory,
    native_failures::extended_events::{LoggedEvent, incident_weight, recorded_failure},
    operations::transactions::CleanupBoundary,
    recorded_troubles::recorded_troubles,
    request_work::{participant::RequestObservation, task_space::HeldTemporarySpace},
    resources::schedulers::WorkerQueue,
};
use culprit_check_kit::{
    incident_limit::{Extent, FailureWeight, RecordedTrouble},
    own_conditions::{ConditionTitle, KnownCondition, OwnCondition, RecordedMeaning},
    sections::failures::RecordedFailure,
};
use culprit_model::MeasurementScope;
use culprit_protocol::{diagnostic_revision::IncidentRecovery, own_failures::OwnFailures, recipes::Trigger};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

recorded_troubles! {
    #[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
    #[serde(tag = "kind", deny_unknown_fields)]
    #[engine_owners(api = culprit_model, fixed = crate::ID)]
    pub enum MssqlOriginalCondition {
        // `OwnConditions::condition` finds these, because it takes more than a row.
        #[serde(rename = "mssql-worker-queue")]
        WorkerQueue as WorkerQueue,
        #[serde(rename = "mssql-extended-event")]
        ExtendedEvent(LoggedEvent),
        #[serde(rename = "mssql-temporary-space")]
        TemporarySpace(HeldTemporarySpace),
    }
    shown by one row {
        #[serde(rename = "mssql-out-of-memory")]
        OutOfMemory as OutOfMemory,
        #[serde(rename = "mssql-cleanup-boundary")]
        CleanupBoundary(CleanupBoundary),
    }
}

impl MssqlOriginalCondition {
    /// What it says in the history of its case. `None` if a report explains it.
    pub fn meaning(&self) -> Option<RecordedMeaning> {
        self.known().1.meaning()
    }
}

impl KnownCondition for MssqlOriginalCondition {
    fn declared(&self) -> RecordedTrouble {
        let (trigger, case) = self.known();
        RecordedTrouble { limit: case.limit(), responsible: case.responsible(), trigger: Trigger::Own(trigger) }
    }

    fn title(&self) -> ConditionTitle {
        self.known().1.title()
    }

    fn is_valid(&self) -> bool {
        self.known().1.is_valid()
    }

    fn group_namespace(&self) -> Option<&'static str> {
        self.known().1.group_namespace()
    }

    fn happens_to(&self) -> Option<Vec<&str>> {
        self.known().1.happens_to()
    }

    fn recovery_policy(&self) -> IncidentRecovery {
        self.known().1.over()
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
        self.known().1.family()
    }
}

impl<Request: RequestObservation, Source, Row> MssqlFact<Request, Source, Row> {
    pub fn failure_weight(&self) -> Option<FailureWeight> {
        incident_weight(self.event()?)
    }

    pub fn recorded_failure(&self) -> Option<RecordedFailure<'_>> {
        self.event().map(recorded_failure)
    }

    /// What this row adds to its trouble. A row that measures nothing of it gives nothing, and that reaches no limit.
    pub fn incident_extent(&self) -> Extent {
        match self {
            // Also the events of which it takes several.
            Self::MssqlExtendedEvent(_) => Extent::times(1),
            Self::TaskSpace(task) => HeldTemporarySpace::extent(task.retained_bytes()),
            _ => MssqlOriginalCondition::shown_by(self).map(|(_, extent)| extent).unwrap_or_default(),
        }
    }
}

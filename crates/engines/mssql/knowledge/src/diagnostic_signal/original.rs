//! The troubles that SQL Server's own rows show, without a request of a poll. Each line names the type beside the rule that
//! declares it.
use crate::{
    damaged_pages::incident::DamagedData,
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
    incident_limit::{DeclaredTrouble, Extent, FailureWeight},
    own_conditions::{KnownCondition, OwnCondition, RecordedMeaning},
    sections::failures::RecordedFailure,
};
use culprit_model::{MeasurementScope, i18n::Message};
use culprit_protocol::own_failures::OwnFailures;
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
        #[serde(rename = "mssql-damaged-pages")]
        DamagedPages(DamagedData),
    }
}

impl MssqlOriginalCondition {
    /// What it says in the history of its case. `None` if a report explains it.
    pub fn meaning(&self) -> Option<RecordedMeaning> {
        self.known().1.meaning()
    }
}

impl KnownCondition for MssqlOriginalCondition {
    fn declared(&self) -> DeclaredTrouble {
        let (name, case) = self.known();
        case.declared(name)
    }

    fn title(&self) -> Message {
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

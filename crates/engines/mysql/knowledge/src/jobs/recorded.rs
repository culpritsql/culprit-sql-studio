//! Interpret recorded scheduler evidence and its clock before attaching host acquisition coordinates.
use culprit_model::reports::jobs::{
    JobExecutionKind, JobExecutionPlacement, JobSubject, JobTimeline, NativeExecution, NativeJobIdentity, OwnRunTime,
    valid_job_label as label,
};
use serde::{Deserialize, Serialize};
use std::convert::Infallible;
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct EventStartIdentity {
    pub schema: String,
    pub name: String,
    pub created_without_offset: Option<String>,
    pub altered_without_offset: Option<String>,
    pub started_without_offset: String,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct EventLocalTime {
    pub started_without_offset: String,
    pub event_time_zone: Option<String>,
    pub catalog_time_zone: Option<String>,
}

/// Which run the event scheduler's record stands for: MySQL keeps only the last start. The name is stored.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(tag = "kind", deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub enum EventRunIdentity {
    #[serde(rename = "mysql-last-start")]
    LastStart(EventStartIdentity),
}

/// The clock of the event scheduler, which records local times. The name is stored.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(tag = "kind", deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub enum EventRunTime {
    #[serde(rename = "event-local")]
    Local(EventLocalTime),
}

use super::{MysqlEventsMetadata, MysqlScheduledEvent, SOURCE};
use culprit_model::{JobExecutionLabel, JobExecutionLabelOrigin, JobExecutionStatus, Result};

impl NativeJobIdentity for EventRunIdentity {
    fn subject(&self) -> Option<JobSubject<'_>> {
        let Self::LastStart(run) = self;
        run.subject()
    }
}

impl OwnRunTime for EventRunTime {
    /// MySQL doesn't say whether an event is running, so nobody saw it active.
    fn active_window(&self) -> Option<(&str, &str)> {
        None
    }
}

impl EventStartIdentity {
    fn subject(&self) -> Option<JobSubject<'_>> {
        let clocks = [
            self.created_without_offset.as_deref(),
            self.altered_without_offset.as_deref(),
            Some(self.started_without_offset.as_str()),
        ];
        (label(&self.schema) && label(&self.name) && clocks.into_iter().flatten().all(label)).then(|| JobSubject {
            id: format!("{}.{}", self.schema, self.name).into(),
            kind: JobExecutionKind::LastStart,
            timeline: JobTimeline::Unplaced,
        })
    }
}

pub type EventExecution = NativeExecution<EventRunIdentity, EventRunTime, Infallible>;

impl MysqlScheduledEvent {
    pub fn recorded_execution(&self, catalog_time_zone: Option<&str>) -> Option<EventExecution> {
        let start = self.last_start()?;
        Some(NativeExecution {
            identity: EventRunIdentity::LastStart(EventStartIdentity {
                schema: start.schema.to_owned(),
                name: start.name.to_owned(),
                created_without_offset: start.created_without_offset.map(str::to_owned),
                altered_without_offset: start.altered_without_offset.map(str::to_owned),
                started_without_offset: start.started_without_offset.to_owned(),
            }),
            status: JobExecutionStatus::Unknown,
            label: Some(JobExecutionLabel { text: start.label, origin: JobExecutionLabelOrigin::CurrentDefinition }),
            time: EventRunTime::Local(EventLocalTime {
                started_without_offset: start.started_without_offset.to_owned(),
                event_time_zone: start.event_time_zone.map(str::to_owned),
                catalog_time_zone: catalog_time_zone.map(str::to_owned),
            }),
            diagnostics: None,
            placement: JobExecutionPlacement::NativeLocal,
        })
    }
}

impl MysqlEventsMetadata {
    pub fn execution_namespace(&self) -> Result<Vec<u8>> {
        serde_json::to_vec(&(SOURCE, self.layout)).map_err(|_| super::invalid())
    }
}

#[cfg(test)]
mod tests;

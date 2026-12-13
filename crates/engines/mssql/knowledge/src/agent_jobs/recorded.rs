//! Interpret recorded scheduler evidence and its clock before attaching host acquisition coordinates.
use culprit_model::reports::jobs::{
    JobExecutionKind, JobExecutionPlacement, JobSubject, JobTimeline, NativeExecution, valid_job_label as label,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct AgentHistoryIdentity {
    pub job_id: String,
    pub history_id: String,
    pub step_id: String,
    pub run_date: String,
    pub run_time: String,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct AgentActiveIdentity {
    pub job_id: String,
    pub agent_session_id: String,
    pub started_without_offset: String,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct AgentActiveTime {
    pub observed_from: Option<String>,
    pub observed_at: String,
    pub observed_until: Option<String>,
    pub started_without_offset: String,
    pub last_executed_step_id: Option<String>,
    pub last_executed_step_without_offset: Option<String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct AgentHistoryTime {
    pub run_date: String,
    pub run_time: String,
    pub run_duration: String,
    pub started_without_offset: Option<String>,
    pub duration_seconds: Option<String>,
    pub history_written_time: bool,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct AgentExecutionDiagnostics {
    pub sql_message_id: String,
    pub sql_severity: String,
    pub retries_attempted: String,
    pub native_status: i32,
}

const _: () = assert!(culprit_model::reports::jobs::MAX_JOB_EXECUTION_RECORDS == super::MAX_ROWS as usize);

use super::{
    AgentObservation, AgentRowRef, JOBS, MssqlAgentHistory, MssqlAgentJob, MssqlAgentJobsSnapshot, MssqlAgentObject,
    report::{self, QualifiedAgentWindow},
};
use culprit_model::{JobExecutionLabel, JobExecutionLabelOrigin, JobExecutionStatus, Result};

impl AgentHistoryIdentity {
    pub fn subject(&self) -> Option<JobSubject<'_>> {
        [&self.job_id, &self.history_id, &self.step_id, &self.run_date, &self.run_time]
            .into_iter()
            .all(|value| label(value))
            .then(|| JobSubject {
                id: self.job_id.as_str().into(),
                kind: if self.step_id == "0" { JobExecutionKind::Summary } else { JobExecutionKind::Step },
                timeline: JobTimeline::Unplaced,
            })
    }
}

impl AgentActiveIdentity {
    pub fn subject(&self) -> Option<JobSubject<'_>> {
        let local =
            [&self.job_id, &self.agent_session_id, &self.started_without_offset].into_iter().all(|value| label(value))
                && chrono::DateTime::parse_from_rfc3339(&self.started_without_offset).is_err();
        local.then(|| JobSubject {
            id: self.job_id.as_str().into(),
            kind: JobExecutionKind::ActiveWindow,
            timeline: JobTimeline::ObservedActive,
        })
    }
}

pub type AgentHistoryExecution = NativeExecution<AgentHistoryIdentity, AgentHistoryTime, AgentExecutionDiagnostics>;
pub type AgentActiveExecution = NativeExecution<AgentActiveIdentity, AgentActiveTime, ()>;

impl MssqlAgentHistory {
    pub fn recorded_execution(&self) -> AgentHistoryExecution {
        let status = self.execution_status();
        NativeExecution {
            identity: AgentHistoryIdentity {
                job_id: self.job_id.clone(),
                history_id: self.instance_id.clone(),
                step_id: self.step_id.clone(),
                run_date: self.run_date.clone(),
                run_time: self.run_time.clone(),
            },
            status,
            label: self.execution_label(),
            time: AgentHistoryTime {
                run_date: self.run_date.clone(),
                run_time: self.run_time.clone(),
                run_duration: self.run_duration.clone(),
                started_without_offset: self.local_start(),
                duration_seconds: self.duration_seconds(),
                history_written_time: status == JobExecutionStatus::InProgress,
            },
            diagnostics: AgentExecutionDiagnostics {
                sql_message_id: self.sql_message_id.clone(),
                sql_severity: self.sql_severity.clone(),
                retries_attempted: self.retries_attempted.clone(),
                native_status: self.run_status,
            },
            placement: JobExecutionPlacement::NativeLocal,
        }
    }
}

impl MssqlAgentJob {
    pub fn active_execution(&self, window: Option<&QualifiedAgentWindow>) -> Result<Option<AgentActiveExecution>> {
        let Some((activity, active)) = self.activity.as_ref().zip(report::qualify_active_job(self, window)?) else {
            return Ok(None);
        };
        Ok(Some(NativeExecution {
            identity: AgentActiveIdentity {
                job_id: self.job_id.clone(),
                agent_session_id: activity.agent_session_id.clone(),
                started_without_offset: active.started_without_offset.clone(),
            },
            status: JobExecutionStatus::InProgress,
            label: Some(JobExecutionLabel {
                text: self.name.clone(),
                origin: JobExecutionLabelOrigin::CurrentDefinition,
            }),
            time: AgentActiveTime {
                observed_from: active.observed_from,
                observed_at: active.observed_at,
                observed_until: active.observed_until,
                started_without_offset: active.started_without_offset,
                last_executed_step_id: activity.last_executed_step_id.clone(),
                last_executed_step_without_offset: activity.last_executed_step_without_offset.clone(),
            },
            diagnostics: (),
            placement: if active.qualified {
                JobExecutionPlacement::SourceQualifiedWindow
            } else {
                JobExecutionPlacement::NativeLocal
            },
        }))
    }
}

pub fn qualified_active_bounds<Row: AgentObservation>(
    snapshot: &MssqlAgentJobsSnapshot<Row>,
    read_complete: bool,
) -> Option<QualifiedAgentWindow> {
    let contexts = snapshot.observations.iter().filter_map(|row| match row.agent_sample()?.row {
        AgentRowRef::Context(context) => Some(context),
        _ => None,
    });
    report::qualified_active_bounds(&snapshot.metadata, contexts, read_complete)
}

impl super::MssqlAgentJobsMetadata {
    pub fn execution_namespace(&self) -> Result<Vec<u8>> {
        serde_json::to_vec(&(JOBS, self.capability(MssqlAgentObject::History))).map_err(|_| report::invalid())
    }
}

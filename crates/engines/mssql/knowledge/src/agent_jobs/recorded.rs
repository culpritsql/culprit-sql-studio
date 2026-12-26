//! Interpret recorded scheduler evidence and its clock before attaching host acquisition coordinates.
use culprit_model::reports::jobs::{
    JobExecutionKind, JobExecutionPlacement, JobSubject, JobTimeline, NativeExecution, NativeJobIdentity, OwnRunTime,
    valid_job_label as label,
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

/// Which run a record of SQL Server Agent stands for. The names are stored.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(tag = "kind", deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub enum AgentRunIdentity {
    #[serde(rename = "mssql-agent-history")]
    History(AgentHistoryIdentity),
    #[serde(rename = "mssql-agent-active")]
    Active(AgentActiveIdentity),
}

/// The clock of SQL Server Agent, which records local times. The names are stored.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(tag = "kind", deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub enum AgentRunTime {
    #[serde(rename = "mssql-agent-active")]
    Active(AgentActiveTime),
    #[serde(rename = "mssql-local")]
    History(AgentHistoryTime),
}

/// What SQL Server said when the run ended. The name is stored.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(tag = "kind", deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub enum AgentRunDiagnostics {
    #[serde(rename = "mssql")]
    Message(AgentExecutionDiagnostics),
}

const _: () = assert!(culprit_model::reports::jobs::MAX_JOB_EXECUTION_RECORDS == super::MAX_ROWS as usize);

use super::{
    AgentObservation, AgentRowRef, JOBS, MssqlAgentHistory, MssqlAgentJob, MssqlAgentJobsSnapshot, MssqlAgentObject,
    report::{self, QualifiedAgentWindow},
};
use culprit_model::{JobExecutionLabel, JobExecutionLabelOrigin, JobExecutionStatus, Result};

impl NativeJobIdentity for AgentRunIdentity {
    fn subject(&self) -> Option<JobSubject<'_>> {
        match self {
            Self::History(run) => run.subject(),
            Self::Active(run) => run.subject(),
        }
    }
}

impl OwnRunTime for AgentRunTime {
    fn active_window(&self) -> Option<(&str, &str)> {
        match self {
            Self::Active(run) => run.observed_from.as_deref().zip(run.observed_until.as_deref()),
            Self::History(_) => None,
        }
    }
}

impl AgentHistoryIdentity {
    fn subject(&self) -> Option<JobSubject<'_>> {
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
    fn subject(&self) -> Option<JobSubject<'_>> {
        let local =
            [&self.job_id, &self.agent_session_id, &self.started_without_offset].into_iter().all(|value| label(value))
                && culprit_model::time::valid_local_time(&self.started_without_offset);
        local.then(|| JobSubject {
            id: self.job_id.as_str().into(),
            kind: JobExecutionKind::ActiveWindow,
            timeline: JobTimeline::ObservedActive,
        })
    }
}

pub type AgentHistoryExecution = NativeExecution<AgentRunIdentity, AgentRunTime, AgentRunDiagnostics>;
pub type AgentActiveExecution = NativeExecution<AgentRunIdentity, AgentRunTime, ()>;

impl MssqlAgentHistory {
    pub fn recorded_execution(&self) -> AgentHistoryExecution {
        let status = self.execution_status();
        NativeExecution {
            identity: AgentRunIdentity::History(AgentHistoryIdentity {
                job_id: self.job_id.clone(),
                history_id: self.instance_id.clone(),
                step_id: self.step_id.clone(),
                run_date: self.run_date.clone(),
                run_time: self.run_time.clone(),
            }),
            status,
            label: self.execution_label(),
            time: AgentRunTime::History(AgentHistoryTime {
                run_date: self.run_date.clone(),
                run_time: self.run_time.clone(),
                run_duration: self.run_duration.clone(),
                started_without_offset: self.local_start(),
                duration_seconds: self.duration_seconds(),
                history_written_time: status == JobExecutionStatus::InProgress,
            }),
            diagnostics: AgentRunDiagnostics::Message(AgentExecutionDiagnostics {
                sql_message_id: self.sql_message_id.clone(),
                sql_severity: self.sql_severity.clone(),
                retries_attempted: self.retries_attempted.clone(),
                native_status: self.run_status,
            }),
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
            identity: AgentRunIdentity::Active(AgentActiveIdentity {
                job_id: self.job_id.clone(),
                agent_session_id: activity.agent_session_id.clone(),
                started_without_offset: active.started_without_offset.clone(),
            }),
            status: JobExecutionStatus::InProgress,
            label: Some(JobExecutionLabel {
                text: self.name.clone(),
                origin: JobExecutionLabelOrigin::CurrentDefinition,
            }),
            time: AgentRunTime::Active(AgentActiveTime {
                observed_from: active.observed_from,
                observed_at: active.observed_at,
                observed_until: active.observed_until,
                started_without_offset: active.started_without_offset,
                last_executed_step_id: activity.last_executed_step_id.clone(),
                last_executed_step_without_offset: activity.last_executed_step_without_offset.clone(),
            }),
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

#[cfg(test)]
mod tests;

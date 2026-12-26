//! Interpret recorded scheduler evidence and its clock before attaching host acquisition coordinates.
use culprit_model::reports::jobs::{
    JobExecutionKind, JobExecutionPlacement, JobSubject, JobTimeline, NativeExecution, NativeJobIdentity, UtcRun,
    valid_job_label as label,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct TimescaleHistoryIdentity {
    pub job_id: String,
    pub run_id: String,
    pub started_at: String,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct TimescaleErrorIdentity {
    pub job_id: String,
    pub position: u32,
    pub started_at: String,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct TimescaleExecutionDiagnostics {
    pub sql_state: Option<String>,
}

/// Which run a record of TimescaleDB's scheduler stands for. The names are stored.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(tag = "kind", deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub enum TimescaleRunIdentity {
    #[serde(rename = "timescale-history")]
    History(TimescaleHistoryIdentity),
    #[serde(rename = "timescale-error")]
    Error(TimescaleErrorIdentity),
}

/// What the server said when the run ended. The name is stored.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(tag = "kind", deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub enum TimescaleRunDiagnostics {
    #[serde(rename = "postgres")]
    State(TimescaleExecutionDiagnostics),
}

use super::evidence::{TIMESCALE_JOBS_SOURCE, TimescaleJobRun, TimescaleJobsMetadata};
use culprit_model::{Result, time::canonical_time};

impl NativeJobIdentity for TimescaleRunIdentity {
    fn subject(&self) -> Option<JobSubject<'_>> {
        match self {
            Self::History(run) => run.subject(),
            Self::Error(run) => run.subject(),
        }
    }
}

impl TimescaleHistoryIdentity {
    fn subject(&self) -> Option<JobSubject<'_>> {
        (label(&self.job_id) && label(&self.run_id) && canonical_time(&self.started_at).is_ok()).then(|| JobSubject {
            id: self.job_id.as_str().into(),
            kind: JobExecutionKind::Run,
            timeline: JobTimeline::RecordedStart(&self.started_at),
        })
    }
}

impl TimescaleErrorIdentity {
    fn subject(&self) -> Option<JobSubject<'_>> {
        (label(&self.job_id) && self.position > 0 && canonical_time(&self.started_at).is_ok()).then(|| JobSubject {
            id: self.job_id.as_str().into(),
            kind: JobExecutionKind::ErrorRecord,
            timeline: JobTimeline::Unplaced,
        })
    }
}

pub type RunExecution = NativeExecution<TimescaleRunIdentity, UtcRun, TimescaleRunDiagnostics>;

impl TimescaleJobRun {
    pub fn recorded_execution(&self) -> Result<RunExecution> {
        let started_at = canonical_time(&self.started_at)?;
        let job_id = self.job_id.clone();
        let (identity, placement) = match &self.native_run_id {
            Some(run_id) => (
                TimescaleRunIdentity::History(TimescaleHistoryIdentity { job_id, run_id: run_id.clone(), started_at }),
                JobExecutionPlacement::Utc,
            ),
            None => (
                TimescaleRunIdentity::Error(TimescaleErrorIdentity { job_id, position: self.position, started_at }),
                JobExecutionPlacement::NoNativeRunIdentity,
            ),
        };
        Ok(NativeExecution {
            identity,
            status: self.execution_status(),
            label: self.execution_label(),
            time: UtcRun { started_at: self.started_at.clone(), reported_until: self.finished_at.clone() },
            diagnostics: Some(TimescaleRunDiagnostics::State(TimescaleExecutionDiagnostics {
                sql_state: self.sql_state.clone(),
            })),
            placement,
        })
    }
}

impl TimescaleJobsMetadata {
    pub fn execution_namespace(&self) -> Result<Vec<u8>> {
        serde_json::to_vec(&(
            TIMESCALE_JOBS_SOURCE,
            &self.extension,
            self.run_view,
            self.run_view.and_then(|view| self.view(view)),
        ))
        .map_err(|_| culprit_model::Error::invalid(culprit_model::t!("view.jobs.invalid")))
    }
}

#[cfg(test)]
mod tests;

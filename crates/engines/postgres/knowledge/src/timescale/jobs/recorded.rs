//! Interpret recorded scheduler evidence and its clock before attaching host acquisition coordinates.
use culprit_model::reports::jobs::{
    JobExecutionKind, JobExecutionPlacement, JobSubject, JobTimeline, NativeExecution, valid_job_label as label,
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

use super::evidence::{TIMESCALE_JOBS_SOURCE, TimescaleJobRun, TimescaleJobsSnapshot};
use culprit_model::{Result, time::canonical_time};

impl TimescaleHistoryIdentity {
    pub fn subject(&self) -> Option<JobSubject<'_>> {
        (label(&self.job_id) && label(&self.run_id) && canonical_time(&self.started_at).is_ok()).then(|| JobSubject {
            id: self.job_id.as_str().into(),
            kind: JobExecutionKind::Run,
            timeline: JobTimeline::RecordedStart(&self.started_at),
        })
    }
}

impl TimescaleErrorIdentity {
    pub fn subject(&self) -> Option<JobSubject<'_>> {
        (label(&self.job_id) && self.position > 0 && canonical_time(&self.started_at).is_ok()).then(|| JobSubject {
            id: self.job_id.as_str().into(),
            kind: JobExecutionKind::ErrorRecord,
            timeline: JobTimeline::Unplaced,
        })
    }
}

pub enum RunIdentity {
    History(TimescaleHistoryIdentity),
    Error(TimescaleErrorIdentity),
}
pub struct RunTime {
    pub started_at: String,
    pub reported_until: Option<String>,
}

pub type RunExecution = NativeExecution<RunIdentity, RunTime, TimescaleExecutionDiagnostics>;

impl TimescaleJobRun {
    pub fn recorded_execution(&self) -> Result<RunExecution> {
        let started_at = canonical_time(&self.started_at)?;
        let job_id = self.job_id.clone();
        let (identity, placement) = match &self.native_run_id {
            Some(run_id) => (
                RunIdentity::History(TimescaleHistoryIdentity { job_id, run_id: run_id.clone(), started_at }),
                JobExecutionPlacement::Utc,
            ),
            None => (
                RunIdentity::Error(TimescaleErrorIdentity { job_id, position: self.position, started_at }),
                JobExecutionPlacement::NoNativeRunIdentity,
            ),
        };
        Ok(NativeExecution {
            identity,
            status: self.execution_status(),
            label: self.execution_label(),
            time: RunTime { started_at: self.started_at.clone(), reported_until: self.finished_at.clone() },
            diagnostics: TimescaleExecutionDiagnostics { sql_state: self.sql_state.clone() },
            placement,
        })
    }
}

impl<Row> TimescaleJobsSnapshot<Row> {
    pub fn execution_namespace(&self) -> Result<Vec<u8>> {
        serde_json::to_vec(&(
            TIMESCALE_JOBS_SOURCE,
            &self.metadata.extension,
            self.metadata.run_view,
            self.metadata.run_view.and_then(|view| self.metadata.view(view)),
        ))
        .map_err(|_| culprit_model::Error::invalid(culprit_model::t!("view.jobs.invalid")))
    }
}

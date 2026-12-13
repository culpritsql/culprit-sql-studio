//! Selected native records, not a complete execution count or a binding to today's job definition/SQL worker.

use crate::telemetry::MAX_MSSQL_AGENT_JOB_OBSERVATIONS;
use culprit_model::reports::jobs::valid_job_label as label;
use culprit_model::reports::jobs::{
    self as jobs, JobExecutionKind, JobTimeline, MAX_JOB_EXECUTION_RECORDS, NativeJobIdentity,
};
use culprit_model::time::canonical_time;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub type JobExecution = jobs::JobExecution<JobExecutionIdentity, JobExecutionTime, JobExecutionDiagnostics>;
pub type JobExecutionProjection =
    jobs::JobExecutionProjection<JobExecutionIdentity, JobExecutionTime, JobExecutionDiagnostics>;
pub type JobExecutionReference = jobs::JobExecutionReference<JobExecutionIdentity>;
pub type JobExecutionEvent = jobs::JobExecutionEvent<JobExecutionIdentity>;

const _: () = assert!(MAX_JOB_EXECUTION_RECORDS == MAX_MSSQL_AGENT_JOB_OBSERVATIONS);

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(owner = Self::admission_owner)]
pub enum JobExecutionIdentity {
    MssqlAgentHistory {
        job_id: String,
        history_id: String,
        step_id: String,
        run_date: String,
        run_time: String,
    },
    MssqlAgentActive {
        job_id: String,
        agent_session_id: String,
        started_without_offset: String,
    },
    TimescaleHistory {
        job_id: String,
        run_id: String,
        started_at: String,
    },
    TimescaleError {
        job_id: String,
        position: u32,
        started_at: String,
    },
    MysqlLastStart {
        schema: String,
        name: String,
        created_without_offset: Option<String>,
        altered_without_offset: Option<String>,
        started_without_offset: String,
    },
}
impl JobExecutionIdentity {
    fn admission_owner(&self) -> Option<culprit_model::EngineId> {
        match self {
            Self::MssqlAgentHistory { .. } | Self::MssqlAgentActive { .. } => {
                Some(crate::engines::admission_ids::MSSQL)
            }
            Self::TimescaleHistory { .. } | Self::TimescaleError { .. } => {
                Some(crate::engines::admission_ids::POSTGRES)
            }
            Self::MysqlLastStart { .. } => Some(crate::engines::admission_ids::MYSQL),
        }
    }
}

impl NativeJobIdentity for JobExecutionIdentity {
    fn timeline(&self) -> JobTimeline<'_> {
        match self {
            Self::TimescaleHistory { started_at, .. } => JobTimeline::RecordedStart(started_at),
            Self::MssqlAgentActive { .. } => JobTimeline::ObservedActive,
            Self::TimescaleError { .. } | Self::MssqlAgentHistory { .. } | Self::MysqlLastStart { .. } => {
                JobTimeline::Unplaced
            }
        }
    }

    fn kind(&self) -> JobExecutionKind {
        match self {
            Self::MssqlAgentHistory { step_id, .. } if step_id == "0" => JobExecutionKind::Summary,
            Self::MssqlAgentHistory { .. } => JobExecutionKind::Step,
            Self::MssqlAgentActive { .. } => JobExecutionKind::ActiveWindow,
            Self::TimescaleHistory { .. } => JobExecutionKind::Run,
            Self::TimescaleError { .. } => JobExecutionKind::ErrorRecord,
            Self::MysqlLastStart { .. } => JobExecutionKind::LastStart,
        }
    }
    fn job_id(&self) -> String {
        match self {
            Self::MssqlAgentHistory { job_id, .. }
            | Self::MssqlAgentActive { job_id, .. }
            | Self::TimescaleHistory { job_id, .. }
            | Self::TimescaleError { job_id, .. } => job_id.clone(),
            Self::MysqlLastStart { schema, name, .. } => format!("{schema}.{name}"),
        }
    }
    fn is_valid(&self) -> bool {
        let text = label;
        match self {
            Self::MssqlAgentHistory { job_id, history_id, step_id, run_date, run_time } => {
                [job_id, history_id, step_id, run_date, run_time].into_iter().all(|value| text(value))
            }
            Self::MssqlAgentActive { job_id, agent_session_id, started_without_offset } => {
                [job_id, agent_session_id, started_without_offset].into_iter().all(|value| text(value))
                    && chrono::DateTime::parse_from_rfc3339(started_without_offset).is_err()
            }
            Self::TimescaleHistory { job_id, run_id, started_at } => {
                text(job_id) && text(run_id) && canonical_time(started_at).is_ok()
            }
            Self::TimescaleError { job_id, position, started_at } => {
                text(job_id) && *position > 0 && canonical_time(started_at).is_ok()
            }
            Self::MysqlLastStart {
                schema,
                name,
                created_without_offset,
                altered_without_offset,
                started_without_offset,
            } => {
                text(schema)
                    && text(name)
                    && [
                        created_without_offset.as_deref(),
                        altered_without_offset.as_deref(),
                        Some(started_without_offset.as_str()),
                    ]
                    .into_iter()
                    .flatten()
                    .all(text)
            }
        }
    }
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(owner = Self::admission_owner)]
pub enum JobExecutionTime {
    Utc {
        started_at: String,
        reported_until: Option<String>,
    },
    MssqlAgentActive {
        observed_from: Option<String>,
        observed_at: String,
        observed_until: Option<String>,
        started_without_offset: String,
        last_executed_step_id: Option<String>,
        last_executed_step_without_offset: Option<String>,
    },
    MssqlLocal {
        run_date: String,
        run_time: String,
        run_duration: String,
        started_without_offset: Option<String>,
        duration_seconds: Option<String>,
        history_written_time: bool,
    },
    EventLocal {
        started_without_offset: String,
        event_time_zone: Option<String>,
        catalog_time_zone: Option<String>,
    },
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(owner = Self::admission_owner)]
pub enum JobExecutionDiagnostics {
    Mssql { sql_message_id: String, sql_severity: String, retries_attempted: String, native_status: i32 },
    Postgres { sql_state: Option<String> },
    Unavailable,
}
impl JobExecutionTime {
    pub(crate) fn active_window_bounds(&self) -> Option<(&str, &str)> {
        match self {
            Self::MssqlAgentActive { observed_from: Some(from), observed_until: Some(until), .. } => {
                Some((from, until))
            }
            _ => None,
        }
    }

    fn admission_owner(&self) -> Option<culprit_model::EngineId> {
        match self {
            Self::MssqlAgentActive { .. } | Self::MssqlLocal { .. } => Some(crate::engines::admission_ids::MSSQL),
            Self::EventLocal { .. } => Some(crate::engines::admission_ids::MYSQL),
            Self::Utc { .. } => None,
        }
    }
}

impl JobExecutionDiagnostics {
    fn admission_owner(&self) -> Option<culprit_model::EngineId> {
        match self {
            Self::Mssql { .. } => Some(crate::engines::admission_ids::MSSQL),
            Self::Postgres { .. } => Some(crate::engines::admission_ids::POSTGRES),
            Self::Unavailable => None,
        }
    }
}

//! Selected native records, not a complete execution count or a binding to today's job definition/SQL worker.

use culprit_model::reports::jobs::{self as jobs, JobSubject, NativeJobIdentity};
use culprit_mssql::agent_jobs::recorded::{
    AgentActiveIdentity, AgentActiveTime, AgentExecutionDiagnostics, AgentHistoryIdentity, AgentHistoryTime,
};
use culprit_mysql_knowledge::jobs::recorded::{EventLocalTime, EventStartIdentity};
use culprit_postgres_knowledge::timescale::jobs::recorded::{
    TimescaleErrorIdentity, TimescaleExecutionDiagnostics, TimescaleHistoryIdentity,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub type JobExecution = jobs::JobExecution<JobExecutionIdentity, JobExecutionTime, JobExecutionDiagnostics>;
pub type JobExecutionProjection =
    jobs::JobExecutionProjection<JobExecutionIdentity, JobExecutionTime, JobExecutionDiagnostics>;
pub type JobExecutionReference = jobs::JobExecutionReference<JobExecutionIdentity>;
pub type JobExecutionEvent = jobs::JobExecutionEvent<JobExecutionIdentity>;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub enum JobExecutionIdentity {
    MssqlAgentHistory(AgentHistoryIdentity),
    MssqlAgentActive(AgentActiveIdentity),
    TimescaleHistory(TimescaleHistoryIdentity),
    TimescaleError(TimescaleErrorIdentity),
    MysqlLastStart(EventStartIdentity),
}
impl NativeJobIdentity for JobExecutionIdentity {
    fn subject(&self) -> Option<JobSubject<'_>> {
        match self {
            Self::MssqlAgentHistory(point) => point.subject(),
            Self::MssqlAgentActive(point) => point.subject(),
            Self::TimescaleHistory(point) => point.subject(),
            Self::TimescaleError(point) => point.subject(),
            Self::MysqlLastStart(point) => point.subject(),
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub enum JobExecutionTime {
    Utc { started_at: String, reported_until: Option<String> },
    MssqlAgentActive(AgentActiveTime),
    MssqlLocal(AgentHistoryTime),
    EventLocal(EventLocalTime),
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub enum JobExecutionDiagnostics {
    Mssql(AgentExecutionDiagnostics),
    Postgres(TimescaleExecutionDiagnostics),
    Unavailable,
}

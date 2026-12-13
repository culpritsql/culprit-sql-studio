//! Incidents, their original evidence and operator guidance belong to the same native owner.
use crate::agent_jobs::{MssqlAgentHistory, incidents::FailedAgentRun};
use culprit_model::{i18n::Message, message};
use culprit_protocol::NativeRecordIdentity;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub enum MssqlDiagnosticIncident {
    AgentJobFailed { job: String, run: String },
}

impl MssqlDiagnosticIncident {
    pub fn from_run(run: FailedAgentRun<'_>) -> Self {
        Self::AgentJobFailed { job: run.job.into(), run: run.run.into() }
    }

    pub fn is_valid(&self) -> bool {
        match self {
            Self::AgentJobFailed { job, run } => MssqlAgentHistory::valid_run(job, run),
        }
    }

    pub fn accepts_identity(&self, identity: &NativeRecordIdentity) -> bool {
        match self {
            Self::AgentJobFailed { run, .. } => MssqlAgentHistory::matches_run(run, identity),
        }
    }

    pub fn title(&self) -> Message {
        match self {
            Self::AgentJobFailed { job, run } => message!("incident.native.agent.failure", job = job, run = run),
        }
    }

    pub fn guidance(&self) -> Message {
        match self {
            Self::AgentJobFailed { .. } => message!("incident.native.agent.next"),
        }
    }

    pub fn verification(&self) -> Message {
        match self {
            Self::AgentJobFailed { .. } => message!("incident.native.job.verify"),
        }
    }
}

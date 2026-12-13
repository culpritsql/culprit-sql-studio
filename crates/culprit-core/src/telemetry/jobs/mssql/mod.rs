//! SQL Server Agent definitions, recorded activity and retained history are distinct instance-scoped facts.
use culprit_mssql::agent_jobs::{AgentObservation, AgentSampleRef};

pub const MAX_MSSQL_AGENT_JOB_OBSERVATIONS: usize = culprit_mssql::agent_jobs::MAX_ROWS as usize;

mod metadata;
pub(crate) use metadata::{agent_accepts_row, agent_metadata_matches_snapshot, agent_metadata_matches_source};
pub type MssqlAgentJobsSnapshot = culprit_mssql::agent_jobs::MssqlAgentJobsSnapshot<crate::Observation>;

impl AgentObservation for crate::Observation {
    fn agent_sample(&self) -> Option<AgentSampleRef<'_>> {
        if !self.is_valid() {
            return None;
        }
        Some(AgentSampleRef { source: &self.source, key: &self.key, row: self.body.mssql_agent_row()? })
    }
}

#[cfg(test)]
mod tests;

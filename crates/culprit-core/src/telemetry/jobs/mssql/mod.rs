//! SQL Server Agent definitions, recorded activity and retained history are distinct instance-scoped facts.
pub type MssqlAgentJobsSnapshot = culprit_mssql::agent_jobs::MssqlAgentJobsSnapshot<crate::Observation>;

#[cfg(test)]
mod tests;

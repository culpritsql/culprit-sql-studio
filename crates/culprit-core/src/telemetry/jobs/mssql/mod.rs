//! SQL Server Agent definitions, recorded activity and retained history are distinct instance-scoped facts.
use super::{CollectionStop, Error};
use std::collections::{BTreeMap, BTreeSet};

pub use culprit_mssql::agent_jobs::{
    CONTEXT as MSSQL_AGENT_CONTEXT_SOURCE, HISTORY as MSSQL_AGENT_HISTORY_SOURCE, JOBS as MSSQL_AGENT_JOBS_SOURCE,
    MAX_LABEL_BYTES as MAX_MSSQL_AGENT_LABEL_BYTES, MAX_SERVICES as MAX_MSSQL_AGENT_SERVICES, MssqlAgentAccess,
    MssqlAgentAvailability, MssqlAgentCapability, MssqlAgentContext, MssqlAgentContextBound, MssqlAgentHistory,
    MssqlAgentJob, MssqlAgentJobActivity, MssqlAgentJobsMetadata, MssqlAgentMetadataRecheck, MssqlAgentObject,
    MssqlAgentService, MssqlAgentSession, MssqlAgentStep, MssqlAgentVisibility, SOURCES as MSSQL_AGENT_SOURCES,
    STEPS as MSSQL_AGENT_STEPS_SOURCE,
};
pub const MAX_MSSQL_AGENT_JOB_OBSERVATIONS: usize = culprit_mssql::agent_jobs::MAX_ROWS as usize;

mod failures;
pub use failures::failed_agent_run_steps;
mod metadata;
mod read;
pub(crate) use metadata::{agent_accepts_row, agent_metadata_matches_snapshot, agent_metadata_matches_source};
pub use read::MssqlAgentJobsSnapshot;

fn invalid() -> crate::Error {
    CollectionStop::InvalidPage.error()
}
#[cfg(test)]
mod tests;

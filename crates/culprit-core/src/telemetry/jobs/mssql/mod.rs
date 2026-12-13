//! SQL Server Agent definitions, recorded activity and retained history are distinct instance-scoped facts.
use super::CollectionStop;

pub const MAX_MSSQL_AGENT_JOB_OBSERVATIONS: usize = culprit_mssql::agent_jobs::MAX_ROWS as usize;

mod metadata;
mod read;
pub(crate) use metadata::{agent_accepts_row, agent_metadata_matches_snapshot, agent_metadata_matches_source};
pub use read::MssqlAgentJobsSnapshot;

fn invalid() -> culprit_model::error::Error {
    CollectionStop::InvalidPage.error()
}
#[cfg(test)]
mod tests;

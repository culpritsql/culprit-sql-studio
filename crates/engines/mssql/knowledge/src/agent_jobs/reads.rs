//! Bounded SQL Server Agent capability, admission and metadata reads.
mod decode;
pub mod inventory;
pub mod layout;
mod native;
pub use inventory::AgentJobs;
pub use native::{ReadSubject, capture};
#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;
pub mod sql;
use crate::{
    row::{NativeRow, integer, invalid_data, optional_integer, optional_text, text},
    session::{ReadError, SqlServerSession, stops_remaining_reads},
    sql_parameter::SqlParameter,
};
use culprit_model::{Error, ErrorCode, Result};
use culprit_protocol::CollectionBudget;
const MAX_JOB_ROWS: u32 = 128;
const MAX_STEP_ROWS: u32 = 256;
const MAX_HISTORY_ROWS: u32 = 256;
pub const MAX_SOURCE_QUERIES: u32 = 13;

pub fn bounded_budget(caller: &CollectionBudget) -> CollectionBudget {
    caller.intersection(&CollectionBudget {
        page_rows: 64,
        max_snapshot_rows: crate::agent_jobs::MAX_ROWS,
        // After a statement that ran out of time, the driver asks for the state of its session.
        max_queries: MAX_SOURCE_QUERIES + 1,
        max_pages: 32,
        page_bytes: 256 * 1024,
        total_bytes: 2 * 1024 * 1024,
        statement_timeout_ms: 1000,
        total_timeout_ms: 5000,
        ..Default::default()
    })
}
pub fn unsupported() -> Error {
    Error::new(ErrorCode::Unsupported, culprit_model::t!("view.mssql_agent_jobs.unavailable"))
}

#[cfg(test)]
mod tests;

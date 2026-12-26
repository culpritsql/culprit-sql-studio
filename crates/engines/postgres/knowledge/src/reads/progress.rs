//! Bounds and native progress observation for a selected PostgreSQL backend.
use super::recipes::TELEMETRY;
use culprit_protocol::{CollectionBudget, request_work::MAX_CURRENT_REQUEST_WORK_SQL_BYTES};
pub(crate) mod analyze;
pub(crate) mod cluster;
pub(crate) mod copy;
pub(crate) mod index;
pub(crate) use index::{can_be_maintenance, read_wait};
pub(crate) mod maintenance;
pub mod reader;
#[cfg(test)]
pub(crate) mod test_support;
pub(crate) mod vacuum;

#[cfg(feature = "native-test-support")]
pub use {copy::read as read_copy, maintenance::read as read_maintenance};

/// The session's own setup, two database and member bounds, two actor points and up to four maintenance views.
pub const LIMIT: CollectionBudget =
    CollectionBudget { max_snapshot_rows: 1, page_rows: 1, max_queries: 11, ..TELEMETRY };

/// The same bounds and actor points around one selected COPY read.
pub(super) const CURRENT_WORK_LIMIT: CollectionBudget =
    CollectionBudget { max_queries: 8, max_sql_bytes: MAX_CURRENT_REQUEST_WORK_SQL_BYTES as u32, ..LIMIT };

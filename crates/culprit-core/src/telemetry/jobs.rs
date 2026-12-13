//! Shared job validation helpers and engine-specific scheduler observations.
use super::Error;
use culprit_model::error_detail::CollectionStop;

mod mssql;
mod mysql;
mod postgres;

pub use mssql::{MAX_MSSQL_AGENT_JOB_OBSERVATIONS, MssqlAgentJobsSnapshot};
pub(crate) use mssql::{agent_accepts_row, agent_metadata_matches_snapshot, agent_metadata_matches_source};
pub(crate) use mysql::event_metadata_matches_snapshot;
pub use mysql::{
    MAX_MYSQL_SCHEDULED_EVENTS, MysqlEventsSnapshot, bind_event_acquisition, check_mysql_event_wire_size,
    event_fits_source, event_metadata_matches_source, reopen_mysql_events,
};
pub use postgres::{TimescaleJobsSnapshot, timescale_jobs_from_source};
pub(crate) use postgres::{
    timescale_metadata_accepts, timescale_metadata_matches_snapshot, timescale_metadata_matches_source,
};

pub(in crate::telemetry::jobs) fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}

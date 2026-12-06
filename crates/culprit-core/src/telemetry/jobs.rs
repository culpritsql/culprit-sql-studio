//! Shared job validation helpers and engine-specific scheduler observations.
use super::{CollectionStop, Error};

mod mssql;
mod mysql;
mod postgres;

pub use mssql::{
    MAX_MSSQL_AGENT_JOB_OBSERVATIONS, MAX_MSSQL_AGENT_LABEL_BYTES, MAX_MSSQL_AGENT_SERVICES,
    MSSQL_AGENT_CONTEXT_SOURCE, MSSQL_AGENT_HISTORY_SOURCE, MSSQL_AGENT_JOBS_SOURCE, MSSQL_AGENT_SOURCES,
    MSSQL_AGENT_STEPS_SOURCE, MssqlAgentAccess, MssqlAgentAvailability, MssqlAgentCapability, MssqlAgentContext,
    MssqlAgentContextBound, MssqlAgentHistory, MssqlAgentJob, MssqlAgentJobActivity, MssqlAgentJobsMetadata,
    MssqlAgentJobsSnapshot, MssqlAgentMetadataRecheck, MssqlAgentObject, MssqlAgentService, MssqlAgentSession,
    MssqlAgentStep, MssqlAgentVisibility, failed_agent_run_steps,
};
pub(crate) use mssql::{agent_accepts_row, agent_metadata_matches_snapshot, agent_metadata_matches_source};
pub(crate) use mysql::event_metadata_matches_snapshot;
pub use mysql::{
    MAX_MYSQL_SCHEDULED_EVENTS, MYSQL_SCHEDULED_EVENTS_SOURCE, MysqlEventCatalogLayout, MysqlEventSchedulerSetting,
    MysqlEventStatus, MysqlEventType, MysqlEventsMetadata, MysqlEventsSnapshot, MysqlScheduledEvent,
    bind_event_acquisition, check_mysql_event_wire_size, declared_event_budget, event_fits_source,
    event_metadata_matches_source, reopen_mysql_events,
};
pub use postgres::{
    MAX_TIMESCALE_CONTINUOUS_AGGREGATE_ROWS, MAX_TIMESCALE_JOB_LABEL_BYTES, MAX_TIMESCALE_JOB_OBSERVATIONS,
    TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE, TIMESCALE_JOB_HISTORY_HOURS, TIMESCALE_JOB_RUNS_SOURCE,
    TIMESCALE_JOBS_SOURCE, TimescaleContinuousAggregate, TimescaleInvalidation, TimescaleJobLastRun, TimescaleJobPoint,
    TimescaleJobProcedure, TimescaleJobProcedureOrigin, TimescaleJobRun, TimescaleJobRunVisibility,
    TimescaleJobRunWindow, TimescaleJobState, TimescaleJobStatistics, TimescaleJobTimestamp,
    TimescaleJobViewCapability, TimescaleJobViewKind, TimescaleJobViewState, TimescaleJobsMetadata,
    TimescaleJobsSnapshot, TimescaleMaterialization, TimescaleMaterializationObjective, TimescaleRelationLabel,
    TimescaleReportedJobProcedure, TimescaleReportedJobState, timescale_jobs_from_source,
};
pub(crate) use postgres::{
    timescale_metadata_accepts, timescale_metadata_matches_snapshot, timescale_metadata_matches_source,
};

pub(in crate::telemetry::jobs) fn label(value: &str, max: usize) -> bool {
    !value.is_empty() && value.len() <= max && !value.contains('\0')
}
pub(in crate::telemetry::jobs) fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}

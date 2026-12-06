//! Native error records retain their source vocabulary. A captured row is neither a current pressure assessment
//! nor a globally unique incident; connection numbers without a generation never establish a query owner.
#[cfg(test)]
use super::{};

mod mssql;
pub use culprit_mysql_knowledge::native_failures::error_log::{MysqlErrorLogObservation, MysqlErrorLogSnapshot};
pub use culprit_postgres_knowledge::native_failures::log::{
    PostgresFailureKind, PostgresLogDeadlock, PostgresLogDeadlockProcess, PostgresLogDeadlockResource,
    PostgresLogFailureObservation, PostgresLogFailuresSnapshot, PostgresLogFormat,
};
pub use mssql::{
    MSSQL_DATABASE_EVENTS_SOURCE, MSSQL_SYSTEM_HEALTH_EVENTS_SOURCE, MssqlExtendedEventKind,
    MssqlExtendedEventObservation, MssqlExtendedEventsSnapshot, is_incident_event, owns_database_events,
    permits_unidentified_member,
};

#[cfg(test)]
mod tests;

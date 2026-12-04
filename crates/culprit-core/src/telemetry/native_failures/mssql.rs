//! Extended Events fields describe the supplied native event, never current request or database authority.
#[cfg(feature = "telemetry")]
use super::*;

pub const MSSQL_SYSTEM_HEALTH_EVENTS_SOURCE: &str = "mssql-system-health-events";
pub const MSSQL_DATABASE_EVENTS_SOURCE: &str = "mssql-database-events";

pub use culprit_mssql_portable::plan::{MssqlExtendedEventKind, MssqlExtendedEventObservation};

#[cfg(feature = "telemetry")]
native_failure_snapshot!(MssqlExtendedEventsSnapshot, MssqlExtendedEventObservation, crate::engine_ids::MSSQL, |row| {
    row.client = None;
});

#[cfg(all(test, feature = "telemetry"))]
mod tests;

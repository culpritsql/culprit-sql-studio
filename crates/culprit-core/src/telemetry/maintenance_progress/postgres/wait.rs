//! Native concurrent-index waiting phases establish the maintenance request as the waiter.
use super::PostgresMaintenanceProgressObservation;
use crate::telemetry::{ActivityRequestFocus, PostgresSessionContext};

pub use culprit_postgres_knowledge::maintenance_progress::{PostgresIndexBuildWait, PostgresIndexWaitPhase};

pub(crate) fn maintenance_matches_waiter(
    point: &PostgresMaintenanceProgressObservation,
    focus: &ActivityRequestFocus,
) -> bool {
    focus.target.engine() == culprit_portable_roster::engine_ids::POSTGRES
        && point.actor == focus.original.key
        && point.statement.as_ref() == Some(&focus.statement_identity)
        && PostgresSessionContext::client_database_oid(&focus.original) == Some(&point.database_oid)
        && point.postgres_index_wait().is_some()
}

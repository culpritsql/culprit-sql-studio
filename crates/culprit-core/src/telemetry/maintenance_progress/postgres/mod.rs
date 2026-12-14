//! Native PostgreSQL maintenance progress populations retain their own units and command semantics.
use culprit_model::error::Result;

mod wait;
pub(crate) use wait::maintenance_matches_waiter;

pub(super) const ENGINE: culprit_model::EngineId = culprit_portable_roster::engine_ids::POSTGRES;

use culprit_postgres_knowledge::maintenance_progress::PostgresMaintenanceProgressObservation;

pub fn bind_postgres_maintenance(
    point: PostgresMaintenanceProgressObservation,
    source: impl Into<culprit_protocol::ObservedSourceId>,
) -> Result<crate::Observation> {
    crate::Observation::checked_engine_sample(source, point.key()?, point)
}

//! Native YugabyteDB YSQL index-backfill progress counters.
use culprit_model::error::Result;

pub(super) const ENGINE: culprit_model::EngineId = culprit_portable_roster::engine_ids::YUGABYTE;

use culprit_yugabyte_knowledge::maintenance_progress::YsqlMaintenanceProgressObservation;

pub fn bind_yugabyte_maintenance(
    point: YsqlMaintenanceProgressObservation,
    source: impl Into<culprit_protocol::ObservedSourceId>,
) -> Result<crate::Observation> {
    crate::Observation::checked_engine_sample(
        source,
        point.key()?,
        culprit_yugabyte_knowledge::evidence::YugabyteFact::MaintenanceProgress(Box::new(point)),
    )
}

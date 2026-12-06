//! Native YugabyteDB YSQL index-backfill progress counters.
use super::{FocusedRequestResult, NativeReadContext, Observation, maintenance_matches_result};
use crate::{Result, SourceId};
use culprit_protocol::CollectionStop;

pub(super) const ENGINE: crate::EngineId = crate::engine_ids::YUGABYTE;

pub use culprit_yugabyte_knowledge::maintenance_progress::YsqlIndexBuildProgress;

pub use culprit_yugabyte_knowledge::maintenance_progress::YsqlMaintenanceProgressObservation;

pub(crate) fn yugabyte_maintenance_matches(
    point: &YsqlMaintenanceProgressObservation,
    context: &NativeReadContext,
    result: &FocusedRequestResult,
) -> bool {
    maintenance_matches_result(
        point.is_valid(),
        ENGINE,
        &point.actor,
        point.statement.as_ref(),
        &point.observed_at,
        context,
        result,
    )
}

pub fn bind_yugabyte_maintenance(
    point: YsqlMaintenanceProgressObservation,
    source: impl Into<crate::SourceId>,
) -> Result<crate::Observation> {
    let key = point.key()?;
    let obs = crate::Observation::engine_sample(
        source,
        key,
        crate::facts::EngineFact::Yugabyte(crate::facts::YugabyteFact::MaintenanceProgress(Box::new(point))),
    );
    if !obs.is_valid() {
        return Err(crate::locate_error!(CollectionStop::InvalidPage.error()));
    }
    Ok(obs)
}

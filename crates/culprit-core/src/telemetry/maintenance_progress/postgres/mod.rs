//! Native PostgreSQL maintenance progress populations retain their own units and command semantics.
use super::{FocusedRequestResult, NativeReadContext, Observation, maintenance_matches_result};
use crate::{Result, SourceId};
use culprit_protocol::CollectionStop;

mod wait;
pub(crate) use wait::maintenance_matches_waiter;
pub use wait::{PostgresIndexBuildWait, PostgresIndexWaitPhase};

pub(super) const ENGINE: crate::EngineId = crate::engine_ids::POSTGRES;

pub use culprit_postgres_knowledge::maintenance_progress::{
    PostgresAnalyzeProgress, PostgresClusterProgress, PostgresIndexBuildProgress, PostgresMaintenanceWork,
    PostgresVacuumProgress,
};

pub use culprit_postgres_knowledge::maintenance_progress::PostgresMaintenanceProgressObservation;

pub(crate) fn postgres_maintenance_matches(
    point: &PostgresMaintenanceProgressObservation,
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

pub fn bind_postgres_maintenance(
    point: PostgresMaintenanceProgressObservation,
    source: impl Into<crate::SourceId>,
) -> Result<crate::Observation> {
    let key = point.key()?;
    let obs = crate::Observation::engine_sample(
        source,
        key,
        crate::facts::EngineFact::Postgres(crate::facts::PostgresFact::MaintenanceProgress(Box::new(point))),
    );
    if !obs.is_valid() {
        return Err(crate::locate_error!(CollectionStop::InvalidPage.error()));
    }
    Ok(obs)
}

//! Native PostgreSQL maintenance progress populations retain their own units and command semantics.
use super::{FocusedRequestResult, NativeReadContext, maintenance_matches_result};
use culprit_model::error::Result;

mod wait;
pub(crate) use wait::maintenance_matches_waiter;
pub use wait::{PostgresIndexBuildWait, PostgresIndexWaitPhase};

pub(super) const ENGINE: culprit_model::EngineId = culprit_portable_roster::engine_ids::POSTGRES;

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
    source: impl Into<culprit_protocol::ObservedSourceId>,
) -> Result<crate::Observation> {
    crate::Observation::checked_engine_sample(source, point.key()?, point)
}

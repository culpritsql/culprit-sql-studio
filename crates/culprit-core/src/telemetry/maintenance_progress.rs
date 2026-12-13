//! Native maintenance progress is a bounded point, not completion history, lock acquisition or resource ownership.
use super::{CollectionDescription, FocusedRequestResult, SnapshotDataset, StateSnapshotDescription};
use culprit_model::{ActivityKey, coverage::StateSourceCoverage, identity::NativeIdentity};
use culprit_protocol::NativeReadContext;

mod postgres;
pub use culprit_postgres_knowledge::family::{
    maintenance_command::MaintenanceCommand, maintenance_progress::MAX_MAINTENANCE_PROGRESS_PHASE_BYTES,
};
pub use postgres::{
    PostgresAnalyzeProgress, PostgresClusterProgress, PostgresIndexBuildProgress, PostgresIndexBuildWait,
    PostgresIndexWaitPhase, PostgresMaintenanceProgressObservation, PostgresMaintenanceWork, PostgresVacuumProgress,
    bind_postgres_maintenance,
};
pub(crate) use postgres::{maintenance_matches_waiter, postgres_maintenance_matches};
mod yugabyte;
pub(crate) use yugabyte::yugabyte_maintenance_matches;
pub use yugabyte::{YsqlIndexBuildProgress, YsqlMaintenanceProgressObservation, bind_yugabyte_maintenance};

pub(crate) fn maintenance_fits_source(
    source: &CollectionDescription,
    matches_result: impl FnOnce(&NativeReadContext, &FocusedRequestResult) -> bool,
) -> bool {
    let Some((snapshot, result)) = source.observation.maintenance_progress_result() else { return false };
    result.is_valid_source(source, snapshot) && matches_result(&result.read_context(source, snapshot), result)
}

pub(super) fn maintenance_matches_result(
    valid: bool,
    engine: culprit_model::EngineId,
    actor: &ActivityKey,
    statement: Option<&NativeIdentity>,
    observed_at: &str,
    context: &NativeReadContext,
    result: &FocusedRequestResult,
) -> bool {
    valid && engine == context.target.engine() && result.matches_point(context, actor, statement, observed_at)
}

pub type MaintenanceProgressSnapshot =
    culprit_postgres_knowledge::family::maintenance_progress::MaintenanceProgressSnapshot<
        FocusedRequestResult,
        crate::Observation,
    >;

impl culprit_postgres_knowledge::family::maintenance_progress::ProgressCapture<crate::Observation>
    for FocusedRequestResult
{
    fn accepts_header(&self, context: &NativeReadContext, coverage: &StateSourceCoverage) -> bool {
        let header = StateSnapshotDescription {
            dataset: SnapshotDataset::MaintenanceProgress,
            observed_from: context.observed_from.clone(),
            observed_until: context.observed_until.clone(),
            records: coverage.records,
            sources: vec![coverage.clone()],
        };
        self.is_valid_header(&header) && self.is_valid_for(context)
    }

    fn accepts_point(&self, context: &NativeReadContext, source: &str, row: &crate::Observation) -> bool {
        row.is_valid()
            && row.source == source
            && row.scope == culprit_model::MeasurementScope::Database
            && row.body.engine_fact().is_some_and(|fact| fact.matches_maintenance_progress_snapshot(context, self))
    }
}

#[cfg(test)]
mod tests;

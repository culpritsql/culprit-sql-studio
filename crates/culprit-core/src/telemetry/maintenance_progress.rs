//! Native maintenance progress is a bounded point, not completion history, lock acquisition or resource ownership.
use super::FocusedRequestResult;
use culprit_model::{ActivityKey, coverage::StateSourceCoverage, identity::NativeIdentity};
use culprit_protocol::NativeReadContext;

mod postgres;
pub use postgres::bind_postgres_maintenance;
pub(crate) use postgres::{maintenance_matches_waiter, postgres_maintenance_matches};
mod yugabyte;
pub use yugabyte::bind_yugabyte_maintenance;
pub(crate) use yugabyte::yugabyte_maintenance_matches;

/// An empty native result and a missing warehouse body carry no row that can identify the owner.
pub(super) fn supports_target(target: &culprit_protocol::CollectionTarget) -> bool {
    [postgres::ENGINE, yugabyte::ENGINE].contains(&target.engine())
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
    fn accepts_readback(
        &self,
        context: &NativeReadContext,
        coverage: &StateSourceCoverage,
        observed: usize,
        read_complete: bool,
    ) -> bool {
        supports_target(&context.target)
            && FocusedRequestResult::accepts_readback(self, context, coverage, observed, read_complete)
    }

    fn accepts_point(&self, context: &NativeReadContext, source: &str, row: &crate::Observation) -> bool {
        row.matches_request_point(context, source, None, self)
    }
}

#[cfg(test)]
mod tests;

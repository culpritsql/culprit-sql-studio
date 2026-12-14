//! Native maintenance progress is a bounded point, not completion history, lock acquisition or resource ownership.
use super::FocusedRequestResult;
use culprit_model::coverage::StateSourceCoverage;
use culprit_protocol::NativeReadContext;

mod postgres;
pub use postgres::bind_postgres_maintenance;
pub(crate) use postgres::maintenance_matches_waiter;
mod yugabyte;
pub use yugabyte::bind_yugabyte_maintenance;

use culprit_postgres_knowledge::family::maintenance_progress::ProgressSources;
const SOURCES: &[ProgressSources] = &[
    culprit_postgres_knowledge::maintenance_progress::SOURCES,
    culprit_yugabyte_knowledge::maintenance_progress::SOURCES,
];

fn profile(target: &culprit_protocol::CollectionTarget) -> Option<&'static ProgressSources> {
    let owner = target.engine();
    SOURCES.iter().find(|sources| sources.owner == owner)
}

/// A captured route carries a source claim even when it returned no row.
pub(super) fn accepts_header(
    target: &culprit_protocol::CollectionTarget,
    route: &str,
    sources: &[StateSourceCoverage],
) -> bool {
    let [coverage] = sources else {
        return false;
    };
    profile(target).is_some_and(|owner| owner.matches_header(route, coverage))
}

/// Standalone snapshots can have opaque provider labels, including masked
/// names. Recognized native views still have to agree with their owner.
fn accepts_coverage(target: &culprit_protocol::CollectionTarget, coverage: &StateSourceCoverage) -> bool {
    let Some(owner) = profile(target) else {
        return false;
    };
    if SOURCES.iter().any(|sources| sources.recognizes(&coverage.source)) {
        return owner.admits(coverage);
    }
    !super::CurrentRequestWorkProfile::ALL.into_iter().any(|request| request.source() == coverage.source)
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
        accepts_coverage(&context.target, coverage)
            && FocusedRequestResult::accepts_readback(self, context, coverage, observed, read_complete)
    }

    fn accepts_point(&self, context: &NativeReadContext, source: &str, row: &crate::Observation) -> bool {
        row.matches_request_point(context, source, None, self)
    }
}

#[cfg(test)]
mod tests;

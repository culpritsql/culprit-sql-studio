//! Publish the cache aggregate only after the original session is closed.

use crate::plan_cache::PlanCacheUse;
use crate::plan_cache::reads::summary::read;
use crate::plan_cache::summary::PlanCacheSummary;
use culprit_model::Coverage;
use culprit_protocol::CollectionBudget;
pub async fn collect(
    sessions: &impl crate::scan::ScanSessions,
    probe: &crate::probe::Probe,
    coverage: &mut Coverage,
) -> Option<PlanCacheUse> {
    let mut reader = sessions.open(CollectionBudget::default());
    let result = read(&mut reader).await;
    let result = crate::session::finish(&mut reader, result).await;
    let result = result.map_err(|error| {
        if error.code == culprit_model::ErrorCode::PermissionDenied {
            error.with_hint(probe.grant_hint())
        } else {
            error
        }
    });
    coverage.read(&crate::sources::PLAN_CACHE_USE, result).as_ref().map(PlanCacheSummary::application)
}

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
    crate::sources::read(coverage, &crate::sources::PLAN_CACHE_USE, result, || probe.grant_hint())
        .as_ref()
        .map(PlanCacheSummary::application)
}

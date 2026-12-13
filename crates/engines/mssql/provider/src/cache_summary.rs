//! Publish the cache aggregate only after the original session is closed.
#[cfg(test)]
use crate::read::ReadError;
use crate::read::ReadSession;
use culprit_model::Coverage;
use culprit_mssql_knowledge::plan_cache::{PlanCacheUse, reads::summary::read, summary::PlanCacheSummary};
use culprit_protocol::{CollectionBudget, CollectionStop, SourceShutdown};
pub(crate) async fn collect(
    pool: std::sync::Arc<crate::conn::Pool>,
    probe: &crate::probe::Probe,
    coverage: &mut Coverage,
) -> Option<PlanCacheUse> {
    let mut reader = ReadSession::new(pool, CollectionBudget::default());
    let result = read(&mut reader).await;
    let result = if reader.close().await == SourceShutdown::Unconfirmed {
        Err(CollectionStop::CancellationUnconfirmed.error())
    } else {
        result
    };
    let result = result.map_err(|error| {
        if error.code == culprit_model::ErrorCode::PermissionDenied {
            error.with_hint(probe.grant_hint())
        } else {
            error
        }
    });
    coverage.read(&crate::sources::PLAN_CACHE_USE, result).as_ref().map(PlanCacheSummary::application)
}

#[cfg(test)]
pub(crate) mod tests;

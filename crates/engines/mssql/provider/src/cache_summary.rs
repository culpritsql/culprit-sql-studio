//! A database-scoped cache aggregate. Cache lookups, memory footprint and query executions have distinct meanings.
use crate::read::{NativeRead, ReadError, ReadSession, integer, invalid_data, optional_integer};
use culprit_model::{Coverage, Result};
use culprit_mssql_knowledge::plan_cache::{PlanCacheUse, summary::PlanCacheSummary};
use culprit_protocol::{CollectionBudget, CollectionStop, SourceShutdown};

fn summary_sql() -> String {
    culprit_mssql_knowledge::query_store::sql::cache_summary(crate::cached_statements::DATABASE_PREDICATE)
}

pub(crate) async fn read<R: NativeRead>(reader: &mut R) -> Result<PlanCacheSummary> {
    let rows = reader.query(&summary_sql(), vec![], 2).await.map_err(ReadError::into_error)?;
    let [row] = rows.as_slice() else { return Err(invalid_data()) };
    let total = integer(row, "total_plans")?;
    if integer(row, "known_sizes")? != total {
        return Err(invalid_data());
    }
    let aggregate = |name| -> Result<u64> {
        match (total, optional_integer(row, name)?) {
            (0, None) => Ok(0),
            (1.., Some(value)) => Ok(value as u64),
            _ => Err(invalid_data()),
        }
    };
    let summary = PlanCacheSummary {
        total_plans: total as u64,
        total_bytes: aggregate("total_bytes")?,
        adhoc_lookup_one_entries: aggregate("adhoc_lookup_one_entries")?,
        adhoc_lookup_one_bytes: aggregate("adhoc_lookup_one_bytes")?,
        prepared_lookup_one_entries: aggregate("prepared_lookup_one_entries")?,
        prepared_lookup_one_bytes: aggregate("prepared_lookup_one_bytes")?,
    };
    if summary.adhoc_lookup_one_entries.saturating_add(summary.prepared_lookup_one_entries) > summary.total_plans
        || summary.adhoc_lookup_one_bytes.saturating_add(summary.prepared_lookup_one_bytes) > summary.total_bytes
    {
        return Err(invalid_data());
    }
    Ok(summary)
}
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

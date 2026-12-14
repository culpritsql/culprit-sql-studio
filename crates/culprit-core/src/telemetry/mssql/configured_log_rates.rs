//! Project the authenticated union observation into the SQL Server read contract.
use crate::telemetry::CollectionDescription;
use culprit_model::error::Result;

use culprit_mssql::resources::log_rates::{ConfiguredLogRateLimits, ConfiguredLogRateRead};

pub fn configured_log_rate_read<'a>(
    source: &CollectionDescription,
    rows: impl IntoIterator<Item = &'a crate::Observation>,
    read_complete: bool,
) -> Result<ConfiguredLogRateRead> {
    let (coverage, point) = source.operational_mssql_point::<ConfiguredLogRateLimits>(rows)?;
    ConfiguredLogRateRead::from_original(
        source.snapshot_read_context()?,
        coverage.clone(),
        point.cloned(),
        read_complete,
    )
}

#[cfg(test)]
mod tests;

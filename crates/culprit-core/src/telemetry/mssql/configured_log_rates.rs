//! Project the authenticated union observation into the SQL Server read contract.
use crate::{facts::MssqlFact, telemetry::CollectionDescription};
use culprit_model::error::Result;
use culprit_model::error_detail::CollectionStop;
use culprit_model::locate_error;

use culprit_mssql::resources::log_rates::{CONFIGURED_LOG_RATES_SOURCE, ConfiguredLogRateRead};

pub fn configured_log_rate_read<'a>(
    source: &CollectionDescription,
    rows: impl IntoIterator<Item = &'a crate::Observation>,
    read_complete: bool,
) -> Result<ConfiguredLogRateRead> {
    let (coverage, point) = source.operational_mssql_point(CONFIGURED_LOG_RATES_SOURCE, rows)?;
    let observation = match point {
        Some(MssqlFact::ConfiguredLogRateLimits(point)) => Some(point.as_ref().clone()),
        None => None,
        _ => return Err(locate_error!(CollectionStop::InvalidPage.error())),
    };
    ConfiguredLogRateRead::from_original(source.snapshot_read_context()?, coverage.clone(), observation, read_complete)
}

#[cfg(test)]
mod tests;

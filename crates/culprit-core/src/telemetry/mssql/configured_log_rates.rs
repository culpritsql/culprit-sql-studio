//! Project the authenticated union observation into the SQL Server read contract.
use crate::telemetry::{CollectionDescription, SnapshotDataset};
use culprit_model::error::Result;
use culprit_model::error_detail::CollectionStop;
use culprit_model::locate_error;

pub use culprit_mssql::resources::log_rates::{
    CONFIGURED_LOG_RATES_SOURCE, ConfiguredLogRateLimits, ConfiguredLogRateRead,
};

pub fn configured_log_rate_read(
    source: &CollectionDescription,
    observation: Option<ConfiguredLogRateLimits>,
) -> Result<ConfiguredLogRateRead> {
    let invalid = || CollectionStop::InvalidPage.error();
    let snapshot = source
        .observation
        .snapshot()
        .filter(|header| header.dataset == SnapshotDataset::Operational)
        .ok_or_else(|| locate_error!(invalid()))?;
    let coverage = snapshot
        .sources
        .iter()
        .find(|coverage| coverage.source == CONFIGURED_LOG_RATES_SOURCE)
        .ok_or_else(|| locate_error!(invalid()))?;
    ConfiguredLogRateRead::from_original(source.snapshot_read_context()?, coverage.clone(), observation, false)
}

#[cfg(test)]
mod tests;

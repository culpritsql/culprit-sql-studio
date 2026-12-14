//! Saved settings keep their native membership and their original stream positions.
use super::mssql_pool_settings_membership;
use crate::telemetry::{CollectionDescription, TelemetryRecord};
use culprit_model::error::{Error, Result};
use culprit_mssql::resources::pool::settings::PoolSettingsRows;
use culprit_protocol::{
    CollectionStop,
    captured_snapshot::{CapturedPopulation, CapturedSnapshotRead},
    settings::SettingObservation,
};

pub fn validate_mssql_pool_settings_read<'a>(
    source: &'a CollectionDescription,
    rows: impl IntoIterator<Item = &'a SettingObservation>,
    read_complete: bool,
) -> Result<PoolSettingsRows<'a>> {
    let membership = mssql_pool_settings_membership(source)?.ok_or_else(|| culprit_model::locate_error!(invalid()))?;
    if !source.partition_is_consistent() || !source.observation.covers_request() {
        return Err(culprit_model::locate_error!(invalid()));
    }
    membership.checked_rows(rows, read_complete).ok_or_else(|| culprit_model::locate_error!(invalid()))
}

pub type CapturedPoolSettingsRead = CapturedSnapshotRead<CollectionDescription, SettingObservation>;

impl From<SettingObservation> for TelemetryRecord {
    fn from(row: SettingObservation) -> Self {
        Self::Setting(row)
    }
}

impl CapturedPopulation<SettingObservation> for CollectionDescription {
    type Members<'a> = PoolSettingsRows<'a>;

    fn validate_population<'a>(
        &'a self,
        rows: impl IntoIterator<Item = &'a SettingObservation>,
        complete: bool,
    ) -> Result<PoolSettingsRows<'a>>
    where
        SettingObservation: 'a,
    {
        validate_mssql_pool_settings_read(self, rows, complete)
    }
}

/// One explicitly selected original, or its withdrawal. The original remains independently retained in Outbox.
pub type RecordedPoolSettingsRead = culprit_protocol::capture_history::RecordedRead<CapturedPoolSettingsRead>;

fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}

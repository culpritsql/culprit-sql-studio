//! The settings of an elastic pool, saved with the database that the pool was found from.
use crate::telemetry::{CollectionDescription, TelemetryRecord};
use culprit_model::Result;
use culprit_mssql::resources::pool::settings::{PoolSettingsRows, recorded_rows};
use culprit_protocol::{
    captured_snapshot::{CapturedPopulation, CapturedSnapshotRead},
    settings::SettingObservation,
};

impl CollectionDescription {
    pub fn accepts_setting(&self, row: &SettingObservation) -> bool {
        <dyn crate::NativeSettings>::accepts_setting(self, row)
    }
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
        recorded_rows(self, rows, complete)
    }
}

pub type RecordedPoolSettingsRead = culprit_protocol::capture_history::RecordedRead<CapturedPoolSettingsRead>;

#[cfg(test)]
mod tests;

//! Settings from a source of their own, saved whole with what their read recorded about itself.
use crate::{
    engines::settings,
    telemetry::{CollectionDescription, TelemetryRecord},
};
use culprit_model::Result;
use culprit_protocol::{
    captured_snapshot::{CapturedPopulation, CapturedSnapshotRead},
    settings::SettingObservation,
};

impl CollectionDescription {
    pub fn accepts_setting(&self, row: &SettingObservation) -> bool {
        settings::accepts_setting(self, row)
    }
}

pub type CapturedPoolSettingsRead = CapturedSnapshotRead<CollectionDescription, SettingObservation>;

impl From<SettingObservation> for TelemetryRecord {
    fn from(row: SettingObservation) -> Self {
        Self::Setting(row)
    }
}

impl CapturedPopulation<SettingObservation> for CollectionDescription {
    type Members<'a> = ();

    fn validate_population<'a>(
        &'a self,
        rows: impl IntoIterator<Item = &'a SettingObservation>,
        complete: bool,
    ) -> Result<()>
    where
        SettingObservation: 'a,
    {
        settings::admit_settings(self, &rows.into_iter().collect::<Vec<_>>(), complete)
    }
}

pub type RecordedPoolSettingsRead = culprit_protocol::capture_history::RecordedRead<CapturedPoolSettingsRead>;

#[cfg(test)]
mod tests;

//! Bind an admitted snapshot's settings cohort to its recorded database.
use crate::SnapshotDraft as Snapshot;

pub use culprit_postgres_knowledge::settings::cohort::{
    PostgresConfigurationAdvice, PostgresSettingsAcquisition, PostgresSettingsAcquisitionGap,
    PostgresSettingsAdviceLimit, PostgresSettingsContext,
};

pub type PostgresSettingsRead =
    culprit_postgres_knowledge::settings::cohort::PostgresSettingsRead<super::SettingObservation>;

impl Snapshot {
    /// Only this provider's explicit cohort can qualify primary-maintenance settings. The display list,
    /// the probe's standby setting and the collector's read-only session are independent observations.
    pub fn postgres_configuration(&self) -> Option<PostgresConfigurationAdvice> {
        if self.server.engine != culprit_portable_roster::engine_ids::POSTGRES {
            return None;
        }
        Some(match crate::facts::postgres::settings_read(self) {
            Some(read) => read.configuration(self.identity.as_ref()),
            None => PostgresConfigurationAdvice {
                settings: vec![],
                limitations: vec![PostgresSettingsAdviceLimit::MissingAcquisition],
            },
        })
    }
}

#[cfg(test)]
mod tests;

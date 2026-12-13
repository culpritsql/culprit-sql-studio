//! Native resource-pool settings keep selected database ownership and optional elastic membership separate.

use crate::telemetry::{
    CollectionDescription, SettingDefaultSource, SettingNature, SettingObservation, SnapshotDataset, SourceObservation,
    StateSnapshotDescription,
};
use culprit_model::error::Result;
use culprit_mssql::resources::pool::settings::valid_pool_setting_value;
pub use culprit_mssql::resources::pool::settings::{
    MSSQL_POOL_SETTING_NAMES, MSSQL_POOL_SETTINGS_NAMESPACE, MSSQL_POOL_SETTINGS_SOURCE, MssqlPoolSettingsMembership,
    MssqlPoolSettingsPoint, mssql_pool_setting_unit,
};
use culprit_protocol::{CollectionStop, SourcePartition};

pub fn pool_settings_match_snapshot(
    membership: &MssqlPoolSettingsMembership,
    snapshot: &StateSnapshotDescription,
) -> bool {
    let [source] = snapshot.sources.as_slice() else { return false };
    snapshot.is_valid()
        && snapshot.dataset == SnapshotDataset::Settings
        && membership.matches_read(source, snapshot.records, &snapshot.observed_from, &snapshot.observed_until)
}

pub fn mssql_pool_settings_membership(source: &CollectionDescription) -> Result<Option<&MssqlPoolSettingsMembership>> {
    let SourceObservation::Snapshot {
        snapshot,
        header: None,
        scope: Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlPoolSettingsScope { membership })),
    } = &source.observation
    else {
        return Ok(None);
    };
    if source.partition != SourcePartition::Target
        || !membership.matches_target(&source.target)
        || !pool_settings_match_snapshot(membership, snapshot)
    {
        return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
    }
    Ok(Some(membership))
}

impl SettingObservation {
    pub fn fits_source(&self, source: &CollectionDescription) -> bool {
        if !self.is_valid() {
            return false;
        }
        let membership = match mssql_pool_settings_membership(source) {
            Ok(Some(membership)) => membership,
            Ok(None) => return self.source != MSSQL_POOL_SETTINGS_SOURCE,
            Err(_) => return false,
        };
        membership.point.is_some()
            && self.source == MSSQL_POOL_SETTINGS_SOURCE
            && self.namespace == MSSQL_POOL_SETTINGS_NAMESPACE
            && self.scope == culprit_model::MeasurementScope::Pool
            && self.nature == SettingNature::Configuration
            && mssql_pool_setting_unit(&self.name).is_some_and(|unit| self.unit.as_deref() == Some(unit))
            && self.value.as_deref().is_none_or(|value| valid_pool_setting_value(&self.name, value))
            && self.value_in_use.is_none()
            && self.value_for_secondary.is_none()
            && self.native_source.as_deref() == Some(MSSQL_POOL_SETTINGS_NAMESPACE)
            && self.native_context.is_none()
            && self.pending_restart.is_none()
            && self.native_is_default.is_none()
            && self.default_value.is_none()
            && self.default_source == SettingDefaultSource::Unknown
    }
}

mod read;
pub use read::{CapturedPoolSettingsRead, RecordedPoolSettingsRead, validate_mssql_pool_settings_read};

#[cfg(test)]
mod tests;

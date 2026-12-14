//! Native resource-pool settings keep selected database ownership and optional elastic membership separate.

use crate::telemetry::{CollectionDescription, SourceObservation};
use culprit_model::error::Result;
use culprit_mssql::resources::pool::settings::{MssqlPoolSettingsMembership, setting_fits_membership};
use culprit_protocol::settings::SettingObservation;
use culprit_protocol::{CollectionStop, SourcePartition};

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
        || !membership.matches_snapshot(snapshot)
    {
        return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
    }
    Ok(Some(membership))
}

impl CollectionDescription {
    pub fn accepts_setting(&self, row: &SettingObservation) -> bool {
        crate::engines::native_spec_for_id(&self.target.engine()).accepts_setting(self, row)
    }

    pub(crate) fn mssql_accepts_setting(&self, row: &SettingObservation) -> bool {
        self.target.engine() == culprit_mssql::ID
            && mssql_pool_settings_membership(self).is_ok_and(|membership| setting_fits_membership(row, membership))
    }
}

mod read;
pub use read::{CapturedPoolSettingsRead, RecordedPoolSettingsRead, validate_mssql_pool_settings_read};

#[cfg(test)]
mod tests;

//! Bind an eligible native setting to its registered format without interpreting its display value.
use super::CollectionDescription;
use crate::telemetry::check_read;
use culprit_check_kit::own_policies::SavedSetting;
use culprit_evidence::original_projection::settings::projection::{SettingSource, SettingUse};
use culprit_model::catalog::Setting;
use culprit_model::derived_diagnosis::DerivedContextIssue as Issue;
use culprit_protocol::settings::SettingObservation;

impl SettingSource for CollectionDescription {
    fn has_settings_acquisition(&self) -> bool {
        self.observation.snapshot_acquisition_context().is_some()
            && self
                .observation
                .snapshot_settings_context()
                .is_some_and(|metadata| metadata.is_valid_for(self.target.engine()))
    }

    fn project_setting(&self, value: &SettingObservation, purpose: SettingUse) -> Result<Option<Setting>, Issue> {
        let owner = self.target.engine();
        if let Some(context) = self.observation.snapshot_settings_context() {
            if !context.is_valid_for(owner.clone()) {
                return Err(Issue::PartialCatalog);
            }
            if purpose == SettingUse::Advice {
                let role = self.observation.snapshot_acquisition_context().and_then(|ctx| ctx.database_writable);
                let settings = crate::engines::native_spec_for_id(&owner).retained_settings();
                return settings.catalog_advice(context, value, role);
            }
            return context.project(value).map(Some).ok_or(Issue::PartialCatalog);
        }
        let read = crate::own_policies(&owner).settings.plain.ok_or(Issue::UnqualifiedCatalogScope)?;
        check_read(self).map_err(|_| Issue::PartialCatalog)?;
        Ok(match read(value).ok_or(Issue::PartialCatalog)? {
            SavedSetting::Configured(setting) => Some(setting),
            SavedSetting::Measured => None,
        })
    }
}

//! Bind an eligible native setting to its registered format without interpreting its display value.
use super::{CollectionDescription, NativeSettingsFormat};
use culprit_evidence::original_projection::settings::projection::{SettingSource, SettingUse};
use culprit_model::catalog::Setting;
use culprit_model::derived_diagnosis::DerivedContextIssue as Issue;
use culprit_postgres_knowledge::settings::cohort::{PostgresSettingsAdviceLimit, configuration_for_role};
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
            if !context.is_valid_for(owner) {
                return Err(Issue::PartialCatalog);
            }
            if purpose == SettingUse::Advice && context.format == NativeSettingsFormat::PostgresSettings {
                let role = self.observation.snapshot_acquisition_context().and_then(|ctx| ctx.database_writable);
                return match configuration_for_role(value, role) {
                    Ok(setting) => Ok(Some(setting)),
                    Err(
                        PostgresSettingsAdviceLimit::RecoveryMaintenanceInactive
                        | PostgresSettingsAdviceLimit::UnqualifiedAcquisition,
                    ) => Ok(None),
                    Err(_) => Err(Issue::PartialCatalog),
                };
            }
            return context.project(value).map(Some).ok_or(Issue::PartialCatalog);
        }
        if let Some(setting) =
            super::super::native_operations::project_declared_setting(self, value, purpose == SettingUse::Advice)
                .map_err(|_| Issue::PartialCatalog)?
        {
            return Ok(setting);
        }
        let project = crate::engines::native_spec_for_id(&owner)
            .plain_setting_projection()
            .ok_or(Issue::UnqualifiedCatalogScope)?;
        project(value).map(Some).ok_or(Issue::PartialCatalog)
    }
}

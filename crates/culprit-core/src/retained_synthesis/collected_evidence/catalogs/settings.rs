//! Bind an eligible native setting to its registered format without interpreting its display value.
use super::CollectionDescription;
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
        let spec = crate::engines::native_spec_for_id(&owner);
        if let Some(context) = self.observation.snapshot_settings_context() {
            if !context.is_valid_for(owner) {
                return Err(Issue::PartialCatalog);
            }
            if purpose == SettingUse::Advice {
                let role = self.observation.snapshot_acquisition_context().and_then(|ctx| ctx.database_writable);
                let mut projected = None;
                spec.project_catalog_advice_setting(context, value, role, &mut projected);
                if let Some(projected) = projected {
                    return projected;
                }
            }
            return context.project(value).map(Some).ok_or(Issue::PartialCatalog);
        }
        if let Some(setting) =
            super::super::native_operations::project_declared_setting(self, value, purpose == SettingUse::Advice)
                .map_err(|_| Issue::PartialCatalog)?
        {
            return Ok(setting);
        }
        let project = spec.plain_setting_projection().ok_or(Issue::UnqualifiedCatalogScope)?;
        project(value).map(Some).ok_or(Issue::PartialCatalog)
    }
}

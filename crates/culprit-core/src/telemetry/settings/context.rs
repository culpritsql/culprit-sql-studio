//! Source-declared native Settings interpretation; public labels never establish its private read owner.
use super::{Deserialize, Serialize, TS};
use culprit_check_kit::own_settings::{OwnSettings, describe_server, product_version};
use culprit_model::{EngineId, ServerInfo, catalog::Setting, derived_diagnosis::DerivedContextIssue};
use culprit_protocol::settings::SettingObservation;

culprit_knowledge_roster::engine_settings! {
    /// Only one engine saves its settings under each of these names.
    #[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
    #[serde(untagged)]
    #[ts(export)]
    #[derive(culprit_model::EngineOwners)]
    #[engine_owners(owner = Self::owner)]
    pub enum NativeSettingsFormat
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub struct NativeSettingsContext {
    pub format: NativeSettingsFormat,
    /// PostgreSQL server_version_num, SQL Server major version, or original MySQL/MariaDB VERSION() value.
    pub version: String,
}
impl NativeSettingsContext {
    pub fn is_valid(&self) -> bool {
        product_version(self.format, &self.version).is_some()
    }
    pub fn is_valid_for(&self, engine: EngineId) -> bool {
        self.is_valid() && self.format.engine() == engine
    }
    /// Project observed values without applying a role policy. PostgreSQL applicability remains on its
    /// original raw cohort; missing values are never converted into empty strings or native defaults.
    pub fn project(&self, observation: &SettingObservation) -> Option<Setting> {
        self.is_valid().then(|| self.format.project(observation))?
    }

    /// The setting that advice may rest on. `Ok(None)` if the server doesn't work by it in its present role.
    pub fn advises(
        &self,
        observation: &SettingObservation,
        database_writable: Option<bool>,
    ) -> Result<Option<Setting>, DerivedContextIssue> {
        let setting = self.project(observation).ok_or(DerivedContextIssue::PartialCatalog)?;
        let governs =
            self.format.governs(observation, database_writable).ok_or(DerivedContextIssue::PartialCatalog)?;
        Ok(governs.then_some(setting))
    }

    pub fn apply_server_metadata_in(&self, server: &mut ServerInfo, engine: culprit_model::Engine) -> bool {
        engine.id() == server.engine
            && self.format.engine() == server.engine
            && describe_server(self.format, &self.version, server, engine)
    }
}

#[cfg(test)]
mod tests;

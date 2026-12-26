//! Source-declared native Settings interpretation; public labels never establish its private read owner.
use super::{Deserialize, Serialize, TS};
use culprit_model::{EngineId, ServerInfo, catalog::Setting};
use culprit_protocol::settings::SettingObservation;

const MAX_NATIVE_VERSION_BYTES: usize = 128;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(owner = Self::admission_owner)]
pub enum NativeSettingsFormat {
    PostgresSettings,
    MysqlGlobalVariables,
    MariaDbGlobalVariables,
    MssqlSettings,
    AzureSqlManagedInstanceSettings,
    AzureSqlDatabaseSettings,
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
        <dyn crate::NativeSettings>::for_format(self.format)
            .is_some_and(|settings| self.product_version(settings).is_some())
    }
    pub fn is_valid_for(&self, engine: EngineId) -> bool {
        self.is_valid() && self.format.engine() == engine
    }
    /// Project observed values without applying a role policy. PostgreSQL applicability remains on its
    /// original raw cohort; missing values are never converted into empty strings or native defaults.
    pub fn project(&self, observation: &SettingObservation) -> Option<Setting> {
        let settings = <dyn crate::NativeSettings>::for_format(self.format)?;
        self.product_version(settings)?;
        settings.project(self.format, observation)
    }

    pub fn apply_server_metadata_in(&self, server: &mut ServerInfo, engine: culprit_model::Engine) -> bool {
        if engine.id() != server.engine || self.format.engine() != server.engine {
            return false;
        }
        let Some(settings) = crate::native_spec(engine).settings() else { return false };
        let Some((id, version)) = self.product_version(settings) else { return false };
        let Some(product) = engine.spec().products().iter().find(|product| product.id == id) else {
            return false;
        };
        server.product = settings.product_label(self.format, product, &version);
        server.version = version;
        true
    }

    /// The decoder and product identity must come from the same native acquisition format.
    fn product_version(&self, settings: &dyn crate::NativeSettings) -> Option<(&'static str, String)> {
        if self.version.is_empty() || self.version.len() > MAX_NATIVE_VERSION_BYTES || !self.version.is_ascii() {
            return None;
        }
        settings.product_version(self.format, &self.version)
    }
}

impl NativeSettingsFormat {
    pub(crate) fn recorded_platform(self) -> Option<culprit_model::Platform> {
        self.mssql_format()?.deployment()?.display_platform()
    }

    fn admission_owner(&self) -> Option<culprit_model::EngineId> {
        Some(self.engine())
    }

    pub fn engine(self) -> EngineId {
        match self {
            Self::PostgresSettings => super::postgres::SETTINGS_ENGINE,
            Self::MysqlGlobalVariables | Self::MariaDbGlobalVariables => culprit_mysql_knowledge::ID,
            Self::MssqlSettings | Self::AzureSqlManagedInstanceSettings | Self::AzureSqlDatabaseSettings => {
                super::mssql::SETTINGS_ENGINE
            }
        }
    }
}

#[cfg(test)]
mod tests;

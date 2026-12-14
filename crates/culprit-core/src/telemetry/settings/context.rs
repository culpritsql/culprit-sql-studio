//! Source-declared native Settings interpretation; public labels never establish its private read owner.
use super::{Deserialize, Serialize, TS};
use culprit_model::{EngineId, ServerInfo, catalog::Setting};
use culprit_mssql::catalog::settings::LocalSettingsFormat;
use culprit_postgres_knowledge::settings::cohort;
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
        self.product_version().is_some()
    }
    pub fn is_valid_for(&self, engine: EngineId) -> bool {
        self.is_valid() && self.format.engine() == engine
    }
    /// Project observed values without applying a role policy. PostgreSQL applicability remains on its
    /// original raw cohort; missing values are never converted into empty strings or native defaults.
    pub fn project(&self, observation: &SettingObservation) -> Option<Setting> {
        if !self.is_valid() {
            return None;
        }
        match self.format {
            NativeSettingsFormat::PostgresSettings => cohort::project(observation),
            NativeSettingsFormat::MysqlGlobalVariables | NativeSettingsFormat::MariaDbGlobalVariables => {
                culprit_mysql_knowledge::settings::project(self.format.mysql_flavor()?, observation)
            }
            NativeSettingsFormat::MssqlSettings | NativeSettingsFormat::AzureSqlManagedInstanceSettings => {
                culprit_mssql::catalog::settings::project_observation(observation)
            }
        }
    }

    pub fn apply_server_metadata_in(&self, server: &mut ServerInfo, engine: culprit_model::ResolvedEngine) -> bool {
        if engine.id() != server.engine || self.format.engine() != server.engine {
            return false;
        }
        let Some((id, version)) = self.product_version() else { return false };
        let Some(product) = engine.spec().products().iter().find(|product| product.id == id) else {
            return false;
        };
        server.product = match self.format.deployment().and_then(|host| host.hosted_product()) {
            Some(label) => label.into(),
            None => format!("{} {}", product.label, version.split('-').next().unwrap_or(&version)),
        };
        server.version = version;
        true
    }

    /// The decoder and product identity must come from the same native acquisition format.
    fn product_version(&self) -> Option<(&'static str, String)> {
        if self.version.is_empty() || self.version.len() > MAX_NATIVE_VERSION_BYTES || !self.version.is_ascii() {
            return None;
        }
        Some(match self.format {
            NativeSettingsFormat::PostgresSettings => (
                culprit_postgres_portable::PRIMARY_PRODUCT.id,
                culprit_postgres_knowledge::settings::normalize_version(&self.version)?,
            ),
            NativeSettingsFormat::MysqlGlobalVariables | NativeSettingsFormat::MariaDbGlobalVariables => {
                let flavor = self.format.mysql_flavor()?;
                (
                    culprit_mysql_knowledge::settings::product_id(flavor),
                    culprit_mysql_knowledge::settings::normalize_version(flavor, &self.version)?,
                )
            }
            NativeSettingsFormat::MssqlSettings | NativeSettingsFormat::AzureSqlManagedInstanceSettings => (
                culprit_mssql_portable::PRIMARY_PRODUCT.id,
                self.format.mssql_format()?.normalize_version(&self.version)?,
            ),
        })
    }
}

impl NativeSettingsFormat {
    fn mssql_format(self) -> Option<LocalSettingsFormat> {
        match self {
            Self::MssqlSettings => Some(LocalSettingsFormat::Server),
            Self::AzureSqlManagedInstanceSettings => Some(LocalSettingsFormat::ManagedInstance),
            Self::PostgresSettings | Self::MysqlGlobalVariables | Self::MariaDbGlobalVariables => None,
        }
    }

    fn deployment(self) -> Option<culprit_mssql::platform::Deployment> {
        self.mssql_format()?.deployment()
    }

    pub(crate) fn recorded_platform(self) -> Option<culprit_model::Platform> {
        self.deployment()?.display_platform()
    }

    fn admission_owner(&self) -> Option<culprit_model::EngineId> {
        Some(self.engine())
    }

    pub fn engine(self) -> EngineId {
        match self {
            Self::PostgresSettings => super::postgres::SETTINGS_ENGINE,
            Self::MysqlGlobalVariables | Self::MariaDbGlobalVariables => culprit_mysql_knowledge::ID,
            Self::MssqlSettings | Self::AzureSqlManagedInstanceSettings => super::mssql::SETTINGS_ENGINE,
        }
    }
}

#[cfg(test)]
mod tests;

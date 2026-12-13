//! Source-declared native Settings interpretation; public labels never establish its private read owner.
use super::{Deserialize, Serialize, SettingNature, SettingObservation, TS};
use crate::engines::retained_settings_product_id;
use culprit_model::{EngineId, ServerInfo, catalog::Setting};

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
        if self.version.is_empty() || self.version.len() > MAX_NATIVE_VERSION_BYTES || !self.version.is_ascii() {
            return false;
        }
        self.normalized_version().is_some()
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
            NativeSettingsFormat::PostgresSettings => observation.to_postgres_setting(),
            NativeSettingsFormat::MysqlGlobalVariables | NativeSettingsFormat::MariaDbGlobalVariables => {
                observation.mysql_global_setting(self.format.mysql_flavor()?)
            }
            NativeSettingsFormat::MssqlSettings | NativeSettingsFormat::AzureSqlManagedInstanceSettings => {
                if !observation.is_valid()
                    || observation.nature == SettingNature::Unknown
                    || !matches!(
                        observation.namespace.as_str(),
                        "sys.databases"
                            | "sys.database_scoped_configurations"
                            | "sys.configurations"
                            | "sys.database_query_store_options"
                    )
                {
                    return None;
                }
                observation.to_mssql_setting()
            }
        }
    }

    pub fn apply_server_metadata_in(&self, server: &mut ServerInfo, engine: culprit_model::ResolvedEngine) -> bool {
        engine.id() == server.engine && self.apply_server_metadata_with(server, || engine.spec())
    }

    fn apply_server_metadata_with(
        &self,
        server: &mut ServerInfo,
        profile: impl FnOnce() -> &'static culprit_model::Profile,
    ) -> bool {
        if !self.is_valid_for(server.engine.clone()) {
            return false;
        }
        let Some(version) = self.normalized_version() else { return false };
        let product_id = retained_settings_product_id(self.format);
        let Some(product) = profile().products().iter().find(|product| product.id == product_id) else {
            return false;
        };
        server.product = match self.format {
            NativeSettingsFormat::AzureSqlManagedInstanceSettings => "Azure SQL Managed Instance".into(),
            _ => format!("{} {}", product.label, version.split('-').next().unwrap_or(&version)),
        };
        server.version = version;
        true
    }
    fn normalized_version(&self) -> Option<String> {
        if let Some(flavor) = self.format.mysql_flavor() {
            return culprit_mysql_knowledge::settings::normalize_version(flavor, &self.version);
        }
        crate::engines::native_spec_for_id(&self.format.engine())
            .normalize_native_settings_version(self.format, &self.version)
    }
}
impl NativeSettingsFormat {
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

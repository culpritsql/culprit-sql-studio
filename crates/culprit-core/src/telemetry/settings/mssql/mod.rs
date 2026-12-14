use super::NativeSettingsFormat;
use culprit_mssql::catalog::settings::LocalSettingsFormat;

pub(in crate::telemetry::settings) const SETTINGS_ENGINE: culprit_model::EngineId =
    culprit_portable_roster::engine_ids::MSSQL;

impl NativeSettingsFormat {
    pub(crate) fn mssql_format(self) -> Option<LocalSettingsFormat> {
        match self {
            Self::MssqlSettings => Some(LocalSettingsFormat::Server),
            Self::AzureSqlManagedInstanceSettings => Some(LocalSettingsFormat::ManagedInstance),
            Self::PostgresSettings | Self::MysqlGlobalVariables | Self::MariaDbGlobalVariables => None,
        }
    }
}

mod pool;
pub use pool::{
    CapturedPoolSettingsRead, RecordedPoolSettingsRead, mssql_pool_settings_membership,
    validate_mssql_pool_settings_read,
};

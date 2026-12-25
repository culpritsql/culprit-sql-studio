use super::NativeSettingsFormat;
use culprit_mssql::catalog::settings::LocalSettingsFormat;

pub(in crate::telemetry::settings) const SETTINGS_ENGINE: culprit_model::EngineId =
    culprit_portable_roster::engine_ids::MSSQL;

impl From<LocalSettingsFormat> for NativeSettingsFormat {
    fn from(format: LocalSettingsFormat) -> Self {
        match format {
            LocalSettingsFormat::Server => Self::MssqlSettings,
            LocalSettingsFormat::ManagedInstance => Self::AzureSqlManagedInstanceSettings,
            LocalSettingsFormat::AzureSqlDatabase => Self::AzureSqlDatabaseSettings,
        }
    }
}

impl NativeSettingsFormat {
    pub(crate) fn mssql_format(self) -> Option<LocalSettingsFormat> {
        LocalSettingsFormat::ALL.into_iter().find(|&format| Self::from(format) == self)
    }
}

mod pool;
pub use pool::{
    CapturedPoolSettingsRead, RecordedPoolSettingsRead, mssql_pool_settings_membership,
    validate_mssql_pool_settings_read,
};

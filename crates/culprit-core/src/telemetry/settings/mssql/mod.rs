pub(in crate::telemetry::settings) const SETTINGS_ENGINE: crate::EngineId = crate::engine_ids::MSSQL;

mod pool;
pub use pool::{
    CapturedPoolSettingsRead, MSSQL_POOL_SETTING_NAMES, MSSQL_POOL_SETTINGS_NAMESPACE, MSSQL_POOL_SETTINGS_SOURCE,
    MssqlPoolSettingsMembership, MssqlPoolSettingsPoint, RecordedPoolSettingsRead, mssql_pool_setting_unit,
    mssql_pool_settings_membership, pool_settings_match_snapshot, validate_mssql_pool_settings_read,
};

impl From<culprit_mssql::query_store::options::OptionNature> for super::SettingNature {
    fn from(nature: culprit_mssql::query_store::options::OptionNature) -> Self {
        use culprit_mssql::query_store::options::OptionNature;
        match nature {
            OptionNature::Configuration => Self::Configuration,
            OptionNature::State => Self::State,
            OptionNature::Measurement => Self::Measurement,
        }
    }
}

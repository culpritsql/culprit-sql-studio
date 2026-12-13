pub(in crate::telemetry::settings) const SETTINGS_ENGINE: culprit_model::EngineId =
    culprit_portable_roster::engine_ids::MSSQL;

mod pool;
pub use pool::{
    CapturedPoolSettingsRead, RecordedPoolSettingsRead, mssql_pool_settings_membership,
    validate_mssql_pool_settings_read,
};

mod read;
pub use read::PostgresSettingsRead;

pub(in crate::telemetry::settings) const SETTINGS_ENGINE: culprit_model::EngineId =
    culprit_portable_roster::engine_ids::POSTGRES;

pub(in crate::telemetry::settings) const SETTINGS_ENGINE: culprit_model::EngineId =
    culprit_portable_roster::engine_ids::MSSQL;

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

impl From<culprit_mssql::catalog::settings::SettingRow> for super::SettingObservation {
    fn from(row: culprit_mssql::catalog::settings::SettingRow) -> Self {
        use culprit_mssql::catalog::settings::SettingsCatalog;
        let default_value = row.default_value().map(str::to_owned);
        let default_source = match (&default_value, row.native_is_default) {
            (None, _) => super::SettingDefaultSource::Unknown,
            (Some(_), Some(true)) => super::SettingDefaultSource::NativeFlag,
            (Some(_), _) => super::SettingDefaultSource::EngineSpec,
        };
        let pool = row.catalog == SettingsCatalog::Pool;
        Self {
            source: row.catalog.source().into(),
            namespace: row.catalog.namespace().into(),
            scope: row.catalog.scope(),
            nature: row.nature.into(),
            unit: if pool { mssql_pool_setting_unit(&row.name).map(str::to_owned) } else { None },
            native_source: pool.then(|| row.catalog.namespace().to_owned()),
            name: row.name,
            value: row.value,
            value_in_use: row.value_in_use,
            value_for_secondary: row.value_for_secondary,
            native_context: None,
            pending_restart: None,
            native_is_default: row.native_is_default,
            default_value,
            default_source,
        }
    }
}

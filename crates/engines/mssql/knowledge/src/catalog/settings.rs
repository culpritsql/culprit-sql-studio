//! SQL Server's configured, effective and secondary values retain their own origin.
use crate::{query_store::options::OptionNature, read_sources, resources::pool::settings};
use culprit_model::{
    MeasurementScope,
    catalog::{MAX_NATIVE_SETTING_VALUE_BYTES, Setting},
    ids::valid_evidence_key,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingsCatalog {
    Database,
    Scoped,
    Server,
    QueryStore,
    Pool,
}

impl SettingsCatalog {
    pub fn source(self) -> &'static str {
        match self {
            Self::Database => read_sources::catalog::DATABASE_SETTINGS.id,
            Self::Scoped => read_sources::catalog::SCOPED_SETTINGS.id,
            Self::Server => read_sources::catalog::SERVER_SETTINGS.id,
            Self::QueryStore => read_sources::query_store::QUERY_STORE_SETTINGS.id,
            Self::Pool => settings::MSSQL_POOL_SETTINGS_SOURCE,
        }
    }

    pub fn namespace(self) -> &'static str {
        match self {
            Self::Database => "sys.databases",
            Self::Scoped => "sys.database_scoped_configurations",
            Self::Server => "sys.configurations",
            Self::QueryStore => "sys.database_query_store_options",
            Self::Pool => settings::MSSQL_POOL_SETTINGS_NAMESPACE,
        }
    }

    pub fn scope(self) -> MeasurementScope {
        match self {
            Self::Server => MeasurementScope::Server,
            Self::Pool => MeasurementScope::Pool,
            Self::Database | Self::Scoped | Self::QueryStore => MeasurementScope::Database,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettingRow {
    pub catalog: SettingsCatalog,
    pub name: String,
    pub nature: OptionNature,
    pub value: Option<String>,
    pub value_in_use: Option<String>,
    pub value_for_secondary: Option<String>,
    pub native_is_default: Option<bool>,
    pub engine_default: Option<String>,
}

impl SettingRow {
    pub fn new(catalog: SettingsCatalog, name: String, nature: OptionNature, value: Option<String>) -> Self {
        Self {
            catalog,
            name,
            nature,
            value,
            value_in_use: None,
            value_for_secondary: None,
            native_is_default: None,
            engine_default: None,
        }
    }

    pub fn is_valid(&self) -> bool {
        valid_evidence_key(&self.name)
            && [&self.value, &self.value_in_use, &self.value_for_secondary, &self.engine_default]
                .into_iter()
                .flatten()
                .all(|value| value.len() <= MAX_NATIVE_SETTING_VALUE_BYTES)
    }

    pub fn default_value(&self) -> Option<&str> {
        if self.native_is_default == Some(true) { self.value.as_deref() } else { self.engine_default.as_deref() }
    }

    pub fn application(&self) -> Option<Setting> {
        application(
            self.catalog.namespace(),
            self.catalog.scope(),
            &self.name,
            self.value.as_deref(),
            self.value_in_use.as_deref(),
            self.default_value(),
        )
    }
}

/// Apply the same effective-value rule to live native rows and retained settings.
pub fn application(
    namespace: &str,
    scope: MeasurementScope,
    name: &str,
    configured: Option<&str>,
    effective: Option<&str>,
    default_value: Option<&str>,
) -> Option<Setting> {
    let value = if namespace == SettingsCatalog::Server.namespace() { effective? } else { configured? };
    let scope = match scope {
        MeasurementScope::Server => "server",
        MeasurementScope::Database => "database",
        _ => return None,
    };
    Some(Setting {
        name: if namespace == SettingsCatalog::QueryStore.namespace() {
            format!("query_store_options.{name}")
        } else {
            name.to_owned()
        },
        value: value.to_owned(),
        default_value: default_value.map(str::to_owned),
        scope: scope.into(),
    })
}

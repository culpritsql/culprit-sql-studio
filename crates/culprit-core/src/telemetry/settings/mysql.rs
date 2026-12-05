//! Pure native SHOW GLOBAL VARIABLES projection shared by ordinary scans and retained Settings.
use super::*;
use crate::{MeasurementScope, Setting};

pub(in crate::telemetry::settings) const SETTINGS_ENGINE: crate::EngineId = crate::engine_ids::MYSQL;

use culprit_mysql_knowledge::{operations, reads::Flavor};

impl From<Flavor> for NativeSettingsFormat {
    fn from(flavor: Flavor) -> Self {
        match flavor {
            Flavor::Mysql => Self::MysqlGlobalVariables,
            Flavor::Mariadb => Self::MariaDbGlobalVariables,
        }
    }
}

impl NativeSettingsFormat {
    fn mysql_flavor(self) -> Option<Flavor> {
        match self {
            Self::MysqlGlobalVariables => Some(Flavor::Mysql),
            Self::MariaDbGlobalVariables => Some(Flavor::Mariadb),
            Self::PostgresSettings | Self::MssqlSettings | Self::AzureSqlManagedInstanceSettings => None,
        }
    }

    pub fn global_variable_names(self) -> Option<Vec<&'static str>> {
        Some(operations::setting_names(self.mysql_flavor()?).collect())
    }

    /// Native SHOW returns a global effective value, no saved value or native default verdict.
    pub fn global_variable(self, name: &str, value: Option<String>) -> Option<SettingObservation> {
        let field = operations::global_variables(self.mysql_flavor()?).find(|field| field.name == name)?;
        let default = field.compiled_default.map(str::to_owned);
        let observation = SettingObservation {
            source: "global-variables".into(),
            namespace: "global".into(),
            name: name.into(),
            scope: MeasurementScope::Server,
            nature: SettingNature::Configuration,
            value: None,
            value_in_use: value,
            value_for_secondary: None,
            unit: field.unit.map(str::to_owned),
            native_context: Some("global".into()),
            native_source: None,
            pending_restart: None,
            native_is_default: None,
            default_source: if default.is_some() {
                SettingDefaultSource::EngineSpec
            } else {
                SettingDefaultSource::Unknown
            },
            default_value: default,
        };
        observation.is_valid().then_some(observation)
    }
    pub fn project_global_variable(self, observation: &SettingObservation) -> Option<Setting> {
        if !observation.is_valid()
            || observation.source != "global-variables"
            || observation.namespace != "global"
            || observation.scope != MeasurementScope::Server
            || observation.nature != SettingNature::Configuration
            || observation.native_context.as_deref() != Some("global")
            || observation.value.is_some()
            || observation.value_for_secondary.is_some()
        {
            return None;
        }
        let expected = self.global_variable(&observation.name, observation.value_in_use.clone())?;
        if expected.unit != observation.unit
            || expected.default_source != observation.default_source
            || expected.default_value != observation.default_value
            || observation.native_is_default.is_some()
            || observation.pending_restart.is_some()
        {
            return None;
        }
        Some(Setting {
            name: observation.name.clone(),
            value: observation.value_in_use.clone()?,
            default_value: observation.default_value.clone(),
            scope: "server".into(),
        })
    }
}
#[cfg(test)]
mod tests;

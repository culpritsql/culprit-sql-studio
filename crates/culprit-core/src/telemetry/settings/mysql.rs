//! Bind the owner's configuration reading to the common Settings envelope.
use super::{NativeSettingsFormat, SettingDefaultSource, SettingNature, SettingObservation};
use culprit_model::{MeasurementScope, catalog::Setting};
use culprit_mysql_knowledge::{
    reads::Flavor,
    settings::{self, DefaultProvenance, GlobalVariableFields, GlobalVariableReading},
};

impl From<Flavor> for NativeSettingsFormat {
    fn from(flavor: Flavor) -> Self {
        match flavor {
            Flavor::Mysql => Self::MysqlGlobalVariables,
            Flavor::Mariadb => Self::MariaDbGlobalVariables,
        }
    }
}

impl NativeSettingsFormat {
    pub(crate) fn mysql_flavor(self) -> Option<Flavor> {
        match self {
            Self::MysqlGlobalVariables => Some(Flavor::Mysql),
            Self::MariaDbGlobalVariables => Some(Flavor::Mariadb),
            Self::PostgresSettings | Self::MssqlSettings | Self::AzureSqlManagedInstanceSettings => None,
        }
    }
}

impl SettingObservation {
    pub fn from_mysql_global_variable(reading: GlobalVariableReading) -> Option<Self> {
        let (field, effective) = reading.into_parts();
        let observation = Self {
            source: settings::SOURCE.into(),
            namespace: settings::NAMESPACE.into(),
            name: field.name.into(),
            scope: MeasurementScope::Server,
            nature: SettingNature::Configuration,
            value: None,
            value_in_use: effective,
            value_for_secondary: None,
            unit: field.unit.map(str::to_owned),
            native_context: Some(settings::NAMESPACE.into()),
            native_source: None,
            pending_restart: None,
            native_is_default: None,
            default_source: if field.compiled_default.is_some() {
                SettingDefaultSource::EngineSpec
            } else {
                SettingDefaultSource::Unknown
            },
            default_value: field.compiled_default.map(str::to_owned),
        };
        observation.is_valid().then_some(observation)
    }

    pub fn mysql_global_setting(&self, flavor: Flavor) -> Option<Setting> {
        if !self.is_valid() {
            return None;
        }
        settings::project(
            flavor,
            GlobalVariableFields {
                source: &self.source,
                namespace: &self.namespace,
                name: &self.name,
                scope: self.scope,
                configuration: self.nature == SettingNature::Configuration,
                effective: self.value_in_use.as_deref(),
                unit: self.unit.as_deref(),
                context: self.native_context.as_deref(),
                separate_values: self.value.is_some() || self.value_for_secondary.is_some(),
                native_verdict: self.pending_restart.is_some() || self.native_is_default.is_some(),
                default_value: self.default_value.as_deref(),
                default_provenance: match self.default_source {
                    SettingDefaultSource::EngineSpec => DefaultProvenance::Compiled,
                    SettingDefaultSource::Unknown => DefaultProvenance::Unknown,
                    SettingDefaultSource::NativeFlag | SettingDefaultSource::NativeValue => DefaultProvenance::Native,
                },
            },
        )
    }
}
#[cfg(test)]
mod tests;

//! Native PostgreSQL configuration values share one checked scan/retained projection.
use super::{SettingDefaultSource, SettingNature, SettingObservation};
use crate::Result;
use crate::{MeasurementScope, Setting};
use culprit_protocol::CollectionStop;

mod read;
pub use read::{
    PostgresConfigurationAdvice, PostgresSettingsAcquisition, PostgresSettingsAcquisitionGap,
    PostgresSettingsAdviceLimit, PostgresSettingsContext, PostgresSettingsRead,
};

pub(in crate::telemetry::settings) const SETTINGS_ENGINE: crate::EngineId = crate::engine_ids::POSTGRES;

use culprit_postgres_knowledge::{family::settings, settings::applies_to_role};

impl culprit_postgres_knowledge::settings::cohort::PostgresSettingRow for SettingObservation {
    fn postgres_setting_fields(&self) -> culprit_postgres_knowledge::settings::cohort::SettingsFields<'_> {
        use culprit_postgres_knowledge::settings::cohort::SettingsFields;
        SettingsFields {
            valid: self.is_valid(),
            configuration: self.nature == SettingNature::Configuration,
            source: &self.source,
            namespace: &self.namespace,
            name: &self.name,
            scope: self.scope,
            current: self.value_in_use.as_deref().or(self.value.as_deref()),
            unit: self.unit.as_deref(),
            default: self.default_value.as_deref(),
        }
    }
}

impl SettingObservation {
    /// Native recovery role is separate from session write permission. Maintenance settings remain
    /// raw facts on a standby, but do not establish an active primary-maintenance problem there.
    pub fn to_postgres_setting_for_role(&self, database_writable: Option<bool>) -> Option<Setting> {
        if !applies_to_role(&self.name, database_writable) {
            return None;
        }
        self.to_postgres_setting()
    }

    /// Project the observed native value. Missing values and unsupported scopes remain unavailable.
    /// This conversion does not establish a source owner, a complete catalog or action authority.
    pub fn to_postgres_setting(&self) -> Option<Setting> {
        use culprit_postgres_knowledge::settings::cohort::{PostgresSettingRow as _, project};
        project(self.postgres_setting_fields())
    }

    /// Project a node-qualified YugabyteDB observation from its original setting.
    pub fn to_yugabyte_setting(&self) -> Option<Setting> {
        self.project_family_setting().filter(|_| self.scope == MeasurementScope::Node)
    }

    fn project_family_setting(&self) -> Option<Setting> {
        if !self.is_valid() || self.nature != SettingNature::Configuration {
            return None;
        }
        settings::project(
            &self.namespace,
            self.scope,
            &self.name,
            self.value_in_use.as_deref().or(self.value.as_deref()),
            self.unit.as_deref(),
            self.default_value.as_deref(),
        )
    }

    /// Bind an owner-decoded row to the shared settings observation envelope.
    pub fn from_family_setting(row: settings::SettingRow, node: Option<&str>) -> crate::Result<Self> {
        let scope = row.scope(if node.is_some() { MeasurementScope::Node } else { MeasurementScope::Server });
        let observation = Self {
            source: settings::SOURCE.into(),
            namespace: settings::namespace(node),
            name: row.name,
            scope,
            nature: SettingNature::Configuration,
            value: None,
            value_in_use: row.setting,
            value_for_secondary: None,
            unit: row.unit,
            native_context: Some(row.context),
            pending_restart: Some(row.pending_restart),
            native_is_default: Some(row.source == "default"),
            native_source: Some(row.source),
            default_source: if row.boot_value.is_some() {
                SettingDefaultSource::NativeValue
            } else {
                SettingDefaultSource::Unknown
            },
            default_value: row.boot_value,
        };
        observation.is_valid().then_some(observation).ok_or_else(|| CollectionStop::InvalidPage.error())
    }
}

#[cfg(test)]
mod tests {
    use super::{
        CollectionStop, MeasurementScope, Result, Setting, SettingDefaultSource, SettingNature, SettingObservation,
        applies_to_role, read, settings,
    };
    fn native(value: Option<&str>, unit: Option<&str>) -> SettingObservation {
        SettingObservation {
            source: "pg_settings".into(),
            namespace: "pg_catalog.pg_settings".into(),
            name: "work_mem".into(),
            scope: MeasurementScope::Server,
            nature: SettingNature::Configuration,
            value: None,
            value_in_use: value.map(str::to_owned),
            value_for_secondary: None,
            unit: unit.map(str::to_owned),
            native_context: Some("sighup".into()),
            native_source: Some("configuration file".into()),
            pending_restart: Some(false),
            native_is_default: None,
            default_value: None,
            default_source: SettingDefaultSource::Unknown,
        }
    }
    #[test]
    fn reviewed_native_units_and_negative_sentinels_keep_their_original_strings() {
        for (value, unit, expected) in [
            ("16384", Some("8kB"), "128MB"),
            ("4096", Some("kB"), "4MB"),
            ("200", Some("ms"), "200ms"),
            ("60", Some("s"), "1min"),
            ("4", None, "4"),
            ("-1", Some("kB"), "-1"),
            ("0", Some("kB"), "0B"),
            ("off", None, "off"),
        ] {
            assert_eq!(native(Some(value), unit).to_postgres_setting().unwrap().value, expected);
        }
    }
    #[test]
    fn missing_values_native_scopes_and_defaults_do_not_become_empty_or_global_configuration() {
        assert!(native(None, None).to_postgres_setting().is_none());
        let mut value = native(Some("4096"), Some("kB"));
        value.scope = MeasurementScope::Session;
        assert_eq!(value.to_postgres_setting().unwrap().scope, "session");
        value.scope = MeasurementScope::Database;
        assert!(value.to_postgres_setting().is_none());
        value.scope = MeasurementScope::Server;
        value.namespace = "foreign.settings".into();
        assert!(value.to_postgres_setting().is_none());
        value.namespace = "pg_catalog.pg_settings".into();
        value.value_in_use = None;
        value.value = Some("4096".into());
        assert_eq!(value.to_postgres_setting().unwrap().value, "4MB");
        value.default_source = SettingDefaultSource::NativeValue;
        value.default_value = Some("8192".into());
        assert_eq!(value.to_postgres_setting().unwrap().default_value.as_deref(), Some("8MB"));
    }
    #[test]
    fn native_recovery_or_unknown_role_withholds_primary_maintenance_advice_without_erasing_values() {
        let mut setting = native(Some("off"), None);
        setting.name = "autovacuum".into();
        assert_eq!(setting.to_postgres_setting().unwrap().value, "off");
        assert!(setting.to_postgres_setting_for_role(Some(true)).is_some());
        assert!(setting.to_postgres_setting_for_role(Some(false)).is_none());
        assert!(setting.to_postgres_setting_for_role(None).is_none());
        setting.name = "shared_buffers".into();
        setting.value_in_use = Some("128".into());
        setting.unit = Some("MB".into());
        assert_eq!(setting.to_postgres_setting_for_role(Some(false)).unwrap().value, "128MB");
    }

    #[test]
    fn native_number_scaling_refuses_overflow_without_wrapping_or_saturating() {
        let largest = i64::MAX / 1024;
        assert!(native(Some(&largest.to_string()), Some("kB")).to_postgres_setting().is_some());
        assert!(native(Some(&(largest + 1).to_string()), Some("kB")).to_postgres_setting().is_none());
        assert!(native(Some(&i64::MAX.to_string()), Some("MB")).to_postgres_setting().is_none());
        assert!(native(Some("9223372036854775808"), Some("kB")).to_postgres_setting().is_none());
        assert!(native(Some(&i64::MIN.to_string()), Some("kB")).to_postgres_setting().is_some());
    }
}

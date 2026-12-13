use super::{PostgresSettingRow, PostgresSettingsAdviceLimit};
use culprit_model::MeasurementScope;
use culprit_protocol::settings::{SettingDefaultSource, SettingNature, SettingObservation};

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
    assert_eq!(value.configuration_for_role(Some(true)).unwrap_err(), PostgresSettingsAdviceLimit::SessionValue);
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
    assert_eq!(setting.configuration_for_role(Some(true)).unwrap().value, "off");
    assert_eq!(
        setting.configuration_for_role(Some(false)).unwrap_err(),
        PostgresSettingsAdviceLimit::RecoveryMaintenanceInactive
    );
    assert_eq!(setting.configuration_for_role(None).unwrap_err(), PostgresSettingsAdviceLimit::UnqualifiedAcquisition);
    setting.value_in_use = None;
    assert_eq!(setting.configuration_for_role(Some(false)).unwrap_err(), PostgresSettingsAdviceLimit::UnavailableValue);
    setting.name = "shared_buffers".into();
    setting.value_in_use = Some("128".into());
    setting.unit = Some("MB".into());
    assert_eq!(setting.configuration_for_role(Some(false)).unwrap().value, "128MB");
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

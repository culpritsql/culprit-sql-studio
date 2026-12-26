use super::{PostgresSettingsAdviceLimit, catalog_advice_setting, configuration_for_role, project};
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
        assert_eq!(project(&native(Some(value), unit)).unwrap().value, expected);
    }
}
#[test]
fn missing_values_native_scopes_and_defaults_do_not_become_empty_or_global_configuration() {
    assert!(project(&native(None, None)).is_none());
    let mut value = native(Some("4096"), Some("kB"));
    value.scope = MeasurementScope::Session;
    assert_eq!(project(&value).unwrap().scope, "session");
    assert_eq!(configuration_for_role(&value, Some(true)).unwrap_err(), PostgresSettingsAdviceLimit::SessionValue);
    value.nature = SettingNature::State;
    assert_eq!(project(&value).unwrap().scope, "session", "a report shows what the session chose too");
    value.scope = MeasurementScope::Server;
    assert!(project(&value).is_none(), "a server chooses nothing itself");
    value.nature = SettingNature::Configuration;
    value.scope = MeasurementScope::Database;
    assert!(project(&value).is_none());
    value.scope = MeasurementScope::Server;
    value.namespace = "foreign.settings".into();
    assert!(project(&value).is_none());
    value.namespace = "pg_catalog.pg_settings".into();
    value.value_in_use = None;
    value.value = Some("4096".into());
    assert_eq!(project(&value).unwrap().value, "4MB");
    value.default_source = SettingDefaultSource::NativeValue;
    value.default_value = Some("8192".into());
    assert_eq!(project(&value).unwrap().default_value.as_deref(), Some("8MB"));
}
#[test]
fn native_recovery_or_unknown_role_withholds_primary_maintenance_advice_without_erasing_values() {
    let mut setting = native(Some("off"), None);
    setting.name = "autovacuum".into();
    assert_eq!(project(&setting).unwrap().value, "off");
    assert_eq!(configuration_for_role(&setting, Some(true)).unwrap().value, "off");
    assert_eq!(
        configuration_for_role(&setting, Some(false)).unwrap_err(),
        PostgresSettingsAdviceLimit::RecoveryMaintenanceInactive
    );
    assert_eq!(
        configuration_for_role(&setting, None).unwrap_err(),
        PostgresSettingsAdviceLimit::UnqualifiedAcquisition
    );
    setting.value_in_use = None;
    assert_eq!(
        configuration_for_role(&setting, Some(false)).unwrap_err(),
        PostgresSettingsAdviceLimit::UnavailableValue
    );
    setting.name = "shared_buffers".into();
    setting.value_in_use = Some("128".into());
    setting.unit = Some("MB".into());
    assert_eq!(configuration_for_role(&setting, Some(false)).unwrap().value, "128MB");
}

#[test]
fn catalog_advice_omits_inapplicable_settings_without_hiding_invalid_evidence() {
    let mut setting = native(Some("off"), None);
    setting.name = "autovacuum".into();
    assert_eq!(catalog_advice_setting(&setting, Some(true)).unwrap().unwrap().value, "off");
    for role in [Some(false), None] {
        assert!(catalog_advice_setting(&setting, role).unwrap().is_none());
        let mut missing = setting.clone();
        missing.value_in_use = None;
        assert_eq!(catalog_advice_setting(&missing, role).unwrap_err(), PostgresSettingsAdviceLimit::UnavailableValue);
        let mut session = setting.clone();
        session.scope = MeasurementScope::Session;
        assert_eq!(catalog_advice_setting(&session, role).unwrap_err(), PostgresSettingsAdviceLimit::SessionValue);
    }
    let work_mem = native(Some("4096"), Some("kB"));
    assert_eq!(catalog_advice_setting(&work_mem, Some(false)).unwrap().unwrap().value, "4MB");
}

#[test]
fn native_number_scaling_refuses_overflow_without_wrapping_or_saturating() {
    let largest = i64::MAX / 1024;
    assert!(project(&native(Some(&largest.to_string()), Some("kB"))).is_some());
    assert!(project(&native(Some(&(largest + 1).to_string()), Some("kB"))).is_none());
    assert!(project(&native(Some(&i64::MAX.to_string()), Some("MB"))).is_none());
    assert!(project(&native(Some("9223372036854775808"), Some("kB"))).is_none());
    assert!(project(&native(Some(&i64::MIN.to_string()), Some("kB"))).is_some());
}

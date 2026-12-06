use super::{
    Flavor, GlobalVariableReading, MeasurementScope, NativeSettingsFormat, SettingDefaultSource, SettingNature,
    SettingObservation,
};

fn reading(flavor: Flavor, name: &str, value: Option<String>) -> Option<SettingObservation> {
    SettingObservation::from_mysql_global_variable(GlobalVariableReading::new(flavor, name, value)?)
}

#[test]
fn shared_native_global_projection_keeps_units_defaults_product_variants_and_original_numeric_text() {
    for (flavor, expected) in [(Flavor::Mysql, "262144"), (Flavor::Mariadb, "2097152")] {
        let observed = reading(flavor, "sort_buffer_size", Some("9007199254740993".into())).unwrap();
        assert_eq!(observed.unit.as_deref(), Some("B"));
        assert_eq!(observed.default_source, SettingDefaultSource::EngineSpec);
        assert_eq!(observed.default_value.as_deref(), Some(expected));
        assert_eq!(observed.native_is_default, None, "compiled defaults are not native default verdicts");
        let projected = observed.mysql_global_setting(flavor).unwrap();
        assert_eq!(projected.value, "9007199254740993");
        assert_eq!(projected.default_value.as_deref(), Some(expected));
        assert_eq!(projected.scope, "server");
    }
    assert_eq!(reading(Flavor::Mysql, "max_execution_time", Some("0".into())).unwrap().unit.as_deref(), Some("ms"));
    let dynamic = reading(Flavor::Mysql, "temptable_max_ram", Some("1073741824".into())).unwrap();
    assert_eq!(dynamic.default_source, SettingDefaultSource::Unknown);
    assert!(dynamic.default_value.is_none());
    assert!(reading(Flavor::Mariadb, "max_execution_time", Some("0".into())).is_none());
    assert!(NativeSettingsFormat::PostgresSettings.mysql_flavor().is_none());
}
#[test]
fn missing_values_and_foreign_scope_units_nature_or_default_claims_never_become_configuration() {
    let flavor = Flavor::Mysql;
    let missing = reading(flavor, "slow_query_log", None).unwrap();
    assert!(missing.is_valid());
    assert!(missing.mysql_global_setting(flavor).is_none(), "no fallback to compiled default or empty string");
    let original = reading(flavor, "innodb_buffer_pool_size", Some("134217728".into())).unwrap();
    for case in [
        "scope",
        "unit",
        "nature",
        "namespace",
        "source",
        "default",
        "native-default",
        "provenance",
        "restart",
        "configured-value",
    ] {
        let mut changed = original.clone();
        match case {
            "scope" => changed.scope = MeasurementScope::Session,
            "unit" => changed.unit = Some("ms".into()),
            "nature" => changed.nature = SettingNature::Unknown,
            "namespace" => changed.namespace = "foreign".into(),
            "source" => changed.source = "foreign".into(),
            "default" => changed.default_value = Some("1".into()),
            "native-default" => changed.native_is_default = Some(true),
            "provenance" => changed.default_source = SettingDefaultSource::NativeValue,
            "restart" => changed.pending_restart = Some(false),
            "configured-value" => changed.value = changed.value_in_use.clone(),
            _ => unreachable!(),
        }
        assert!(changed.mysql_global_setting(flavor).is_none(), "{case}");
    }
    for private in ["password", "primary_conninfo", "init_connect"] {
        assert!(reading(flavor, private, Some("private".into())).is_none());
    }
}

#[test]
fn native_and_retained_values_share_the_exact_size_limit() {
    let limit = culprit_model::catalog::MAX_NATIVE_SETTING_VALUE_BYTES;
    for (size, accepted) in [(limit, true), (limit + 1, false)] {
        let reading = GlobalVariableReading::new(Flavor::Mysql, "sort_buffer_size", Some("x".repeat(size)));
        assert_eq!(reading.is_some(), accepted);
        if let Some(reading) = reading {
            let setting = reading.project();
            let retained = SettingObservation::from_mysql_global_variable(reading).unwrap();
            assert_eq!(retained.mysql_global_setting(Flavor::Mysql), setting);
        }
    }
}

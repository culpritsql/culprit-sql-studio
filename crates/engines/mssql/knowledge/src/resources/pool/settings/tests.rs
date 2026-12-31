use super::{report::tests::membership, *};
use crate::{
    catalog::settings::{SettingRow, SettingsCatalog},
    query_store::options::OptionNature,
    row::Val,
};
use culprit_model::MeasurementScope;

const AT: &str = "2020-01-01T00:00:02Z";

fn read() -> MssqlPoolSettingsMembership {
    membership(None, Some(MssqlPoolSettingsPoint { database_id: 5, observed_at: AT.into() }))
}

fn setting(name: &str, value: Option<&str>) -> SettingObservation {
    let row = SettingRow::new(SettingsCatalog::Pool, name.into(), OptionNature::Configuration, value.map(Into::into));
    SettingObservation::from(row)
}

fn fits(row: &SettingObservation) -> bool {
    setting_fits_membership(row, Some(&read()))
}

#[test]
fn pool_configuration_distinguishes_native_null_zero_and_out_of_range_values() {
    let decode = |name, value| decode_pool_setting_value(&NativeRow::new([(name, value)]), name);
    assert_eq!(decode("max_cpu", Val::Null).unwrap(), None);
    assert_eq!(decode("max_cpu", Val::Int(0)).unwrap().as_deref(), Some("0"));
    assert!(decode("max_cpu", Val::Int(101)).is_err());
    assert!(decode("max_cpu", Val::Text("100".into())).is_err());
    assert!(decode("pool_max_io", Val::Int(i64::from(i32::MAX))).is_ok());
    assert!(decode("pool_max_io", Val::Int(i64::from(i32::MAX) + 1)).is_err());
    assert!(decode("group_max_io", Val::Int(100)).is_err());
}

#[test]
fn pool_layout_rejects_missing_duplicate_and_wrong_native_columns() {
    let mut rows = MSSQL_POOL_SETTING_NAMES.map(|name| {
        let code = if matches!(name, "min_cpu" | "max_cpu" | "cap_cpu") { 48 } else { 56 };
        NativeRow::new([("name", Val::Text(name.into())), ("system_type_id", Val::Int(code))])
    });
    assert!(supports_pool_settings_layout(rows.iter()).unwrap());
    assert!(!supports_pool_settings_layout(rows.iter().skip(1)).unwrap());
    let first = rows[0].clone();
    rows[0].column_mut(1).unwrap().1 = Val::Int(56);
    assert!(!supports_pool_settings_layout(rows.iter()).unwrap());
    rows[0] = first.clone();
    rows[1] = first;
    assert!(!supports_pool_settings_layout(rows.iter()).unwrap());
}

#[test]
fn database_group_fields_foreign_units_and_inferred_active_default_or_reset_values_are_refused() {
    for field in ["cpu_limit", "dtu_limit", "max_memory_grant", "max_dop", "primary_group_max_io", "min_cpu"] {
        let mut value = setting(field, Some("20"));
        if field == "min_cpu" {
            value.scope = MeasurementScope::Database;
        }
        assert!(!fits(&value), "{field}");
    }
    for mutation in ["unit", "in-use", "default", "context", "restart", "namespace", "source", "measurement"] {
        let mut value = setting("max_memory", Some("75"));
        match mutation {
            "unit" => value.unit = Some("KiB".into()),
            "in-use" => value.value_in_use = Some("75".into()),
            "default" => {
                value.native_is_default = Some(true);
                value.default_value = Some("75".into());
                value.default_source = SettingDefaultSource::NativeFlag;
            }
            "context" => value.native_context = Some("guessed-pool-0".into()),
            "restart" => value.pending_restart = Some(false),
            "namespace" => value.namespace = "sys.dm_resource_governor_workload_groups".into(),
            "source" => value.source = "another-source".into(),
            _ => value.nature = SettingNature::Measurement,
        }
        assert!(!fits(&value), "{mutation}");
    }
}

#[test]
fn canonical_native_integers_reject_negative_fractional_nonfinite_overflow_and_out_of_range_percentages() {
    for value in ["-1", "1.0", "NaN", "inf", "01", "+1", "101", "4294967296"] {
        assert!(!fits(&setting("min_cpu", Some(value))), "{value}");
    }
    assert!(fits(&setting("pool_max_io", Some("2147483647"))));
    assert!(!fits(&setting("pool_max_io", Some("2147483648"))));
}

#[test]
fn a_membership_needs_the_guids_of_its_member_a_writable_database_and_a_point_after_it() {
    type Change = fn(&mut MssqlPoolSettingsMembership);
    let changes: [(&str, Change); 8] = [
        ("logical", |read| replace_guid(read, "logical_database_guid", "33333333-3333-3333-3333-333333333333")),
        ("physical", |read| replace_guid(read, "physical_database_guid", "00000000-0000-0000-0000-000000000000")),
        ("another qualifier", |read| replace_guid(read, "kind", "node")),
        ("role", |read| read.database_writable = false),
        ("database id", |read| point_of(read).database_id = 0),
        ("point before the member", |read| point_of(read).observed_at = "2019-12-31T23:59:59Z".into()),
        ("no clock", |read| read.member_observed_at = "yesterday".into()),
        ("no point", |read| read.point = None),
    ];
    assert!(read().is_valid());
    for (name, change) in changes {
        let mut read = read();
        change(&mut read);
        assert_eq!(read.is_valid(), name == "no point", "{name}");
        if read.is_valid() {
            assert!(!setting_fits_membership(&setting("min_cpu", Some("0")), Some(&read)), "{name}");
        } else {
            assert!(read.checked_rows([], false).is_none(), "{name}");
        }
    }
}

/// A readable copy can have another share of the pool than the primary, so its settings need its name.
#[test]
fn the_settings_of_a_copy_say_which_copy_it_is() {
    let instance = culprit_model::SharedResourceIdentity {
        engine: crate::ID,
        kind: culprit_model::SharedResourceKind::Instance,
        namespace: culprit_model::NativeIdentity::new("server"),
        native: culprit_model::NativeIdentity::new("replica"),
    };
    let is_valid = |member: Option<&culprit_model::SharedResourceIdentity>, writable| {
        let mut read = read();
        read.partition = SourcePartition::InstanceLocal { member: member.cloned(), epoch: Some("run".into()) };
        read.database_writable = writable;
        read.is_valid()
    };
    assert!(is_valid(Some(&instance), false));
    assert!(!is_valid(Some(&instance), true), "the primary is known by its database");
    assert!(!is_valid(None, false), "nobody knows which copy it was");
}

fn replace_guid(read: &mut MssqlPoolSettingsMembership, name: &str, value: &str) {
    read.member.qualifiers.insert(name.into(), value.into());
}

fn point_of(read: &mut MssqlPoolSettingsMembership) -> &mut MssqlPoolSettingsPoint {
    read.point.as_mut().unwrap()
}

#[test]
fn a_whole_read_brings_each_setting_once() {
    let rows = MSSQL_POOL_SETTING_NAMES.map(|name| setting(name, Some("0")));
    let read = read();
    assert!(read.checked_rows(&rows, true).is_some());
    assert!(read.checked_rows(&rows[1..], true).is_none(), "one is missing");
    assert!(read.checked_rows(&rows[1..], false).is_some(), "the read says that it isn't whole");
    assert!(read.checked_rows(rows.iter().chain(&rows[..1]), false).is_none(), "one came twice");
}

//! PostgreSQL's facts in a scan that Core shares.
use crate::{SnapshotDraft, analysis::postgres_settings_fixture::record_settings_acquisition};
use culprit_model::{MeasurementScope, catalog::Setting};
use culprit_postgres_knowledge::facts::scan;
use culprit_postgres_knowledge::settings::cohort::PostgresSettingsRead;
use culprit_protocol::settings::SettingObservation;

#[test]
fn a_shared_scan_keeps_the_settings_it_read_and_no_password() {
    let mut snapshot: SnapshotDraft =
        serde_json::from_str(include_str!("../../../../../fixtures/postgres-demo.json")).unwrap();
    let setting = |name: &str, value: &str| Setting {
        name: name.into(),
        value: value.into(),
        default_value: None,
        scope: "server".into(),
    };
    snapshot.settings = vec![setting("autovacuum", "off")];
    record_settings_acquisition(&mut snapshot, true);
    let mut read = scan::settings(&snapshot).unwrap().clone();
    let observed = |name: &str, value: &str, scope| SettingObservation {
        name: name.into(),
        value_in_use: Some(value.into()),
        scope,
        ..read.observations[0].clone()
    };
    let application = observed("application_name", "billing password=hunter2", MeasurementScope::Session);
    // Our reader never asks for this one, but a saved file can hold it.
    let replica = observed("primary_conninfo", "host=db1 password=hunter2", MeasurementScope::Server);
    let mut share = |read: &PostgresSettingsRead| {
        scan::set_settings(&mut snapshot, Some(Box::new(read.clone()))).unwrap();
        scan::settings(&crate::test_support::shared(&snapshot)).unwrap().clone()
    };
    read.observations.push(application);
    let shared = share(&read);
    assert_eq!(shared.observations[1].value_in_use.as_deref(), Some("billing password=…"));
    read.observations[1].value_in_use = shared.observations[1].value_in_use.clone();
    assert_eq!(shared, read);

    read.observations.push(replica);
    let value = share(&read).observations[2].value_in_use.clone().unwrap();
    assert!(value.contains("host=db1") && !value.contains("hunter2"));
}

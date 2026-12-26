//! Explicit controlled Settings facts shared by pure rule and wording tests.
use crate::SnapshotDraft as Snapshot;
use culprit_model::MeasurementScope;
use culprit_postgres_knowledge::facts as postgres;
use culprit_postgres_knowledge::facts::PostgresFact;
use culprit_postgres_knowledge::{maintenance::FreezeAge, scan_sources::MULTIXACTS};
use culprit_protocol::{
    own_scan::ScanFacts,
    settings::{SettingDefaultSource, SettingNature, SettingObservation},
};

pub(crate) fn set_multixacts(snapshot: &mut Snapshot, ages: Vec<FreezeAge>) {
    snapshot.remove(&|fact: &postgres::rows::FactIn<crate::Observation>| fact.multixact_age().is_some());
    for age in ages {
        snapshot.add(MULTIXACTS.name, MeasurementScope::Database, PostgresFact::MultixactFreezeAge(age));
    }
}

/// These are explicit controlled native facts for the existing pure rule tests, never provider admission.
pub(crate) fn record_settings_acquisition(snapshot: &mut Snapshot, writable: bool) {
    use culprit_model::DatabaseIdentity;
    use culprit_model::identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind};
    use culprit_postgres_knowledge::settings::cohort::{
        PostgresSettingsAcquisition, PostgresSettingsContext, PostgresSettingsRead,
    };
    use culprit_protocol::{NativeReadContext, SourcePartition};
    assert_eq!(snapshot.server.engine, culprit_portable_roster::engine_ids::POSTGRES);
    let database = DatabaseIdentity::server(
        culprit_portable_roster::engine_ids::POSTGRES,
        &snapshot.server.database,
        "settings-fixture.invalid",
        5432,
        None,
    );
    let context = NativeReadContext {
        target: database.clone().into(),
        partition: SourcePartition::InstanceLocal {
            member: Some(SharedResourceIdentity {
                engine: culprit_portable_roster::engine_ids::POSTGRES,
                kind: SharedResourceKind::Instance,
                namespace: NativeIdentity::new("config-settings-system"),
                native: NativeIdentity::new("config-settings-member"),
            }),
            epoch: Some("config-settings-db-process".into()),
        },
        observed_from: "2026-11-23T10:00:00Z".into(),
        observed_until: "2026-11-23T10:00:01Z".into(),
        database_writable: Some(writable),
    };
    let observations = snapshot
        .settings
        .iter()
        .filter(|setting| matches!(setting.name.as_str(), "autovacuum" | "autovacuum_vacuum_scale_factor"))
        .map(|setting| SettingObservation {
            source: "pg_settings".into(),
            namespace: "pg_catalog.pg_settings".into(),
            name: setting.name.clone(),
            scope: MeasurementScope::Server,
            nature: SettingNature::Configuration,
            value: None,
            value_in_use: Some(setting.value.clone()),
            value_for_secondary: None,
            unit: None,
            native_context: Some("sighup".into()),
            native_source: Some("configuration file".into()),
            pending_restart: Some(false),
            native_is_default: None,
            default_value: None,
            default_source: SettingDefaultSource::Unknown,
        })
        .collect();
    snapshot.identity = Some(database);
    let read = PostgresSettingsRead {
        settings_context: PostgresSettingsContext::new("180006".into()),
        observations,
        population_complete: true,
        acquisition: PostgresSettingsAcquisition::Completed { context: Box::new(context) },
    };
    postgres::scan::set_settings(snapshot, Some(Box::new(read))).unwrap();
    assert!(postgres::scan::settings(snapshot).unwrap().is_valid());
}

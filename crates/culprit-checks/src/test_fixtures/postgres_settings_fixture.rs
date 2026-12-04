//! Explicit controlled Settings facts shared by pure rule and wording tests.
use culprit_core::SnapshotDraft as Snapshot;

/// These are explicit controlled native facts for the existing pure rule tests, never provider admission.
pub(crate) fn record_settings_acquisition(snapshot: &mut Snapshot, writable: bool) {
    use culprit_core::telemetry::*;
    use culprit_model::{DatabaseIdentity, MeasurementScope};
    assert_eq!(snapshot.server.engine, culprit_core::engine_ids::POSTGRES);
    let database = DatabaseIdentity::server(
        culprit_core::engine_ids::POSTGRES,
        &snapshot.server.database,
        "settings-fixture.invalid",
        5432,
        None,
    );
    let context = NativeReadContext {
        target: database.clone().into(),
        partition: SourcePartition::InstanceLocal {
            member: Some(SharedResourceIdentity {
                engine: culprit_core::engine_ids::POSTGRES,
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
    culprit_core::facts::postgres::set_settings_read(
        snapshot,
        Some(Box::new(PostgresSettingsRead {
            settings_context: NativeSettingsContext {
                format: NativeSettingsFormat::PostgresSettings,
                version: "180006".into(),
            },
            observations,
            population_complete: true,
            acquisition: PostgresSettingsAcquisition::Completed { context: Box::new(context) },
        })),
    );
    assert!(culprit_core::facts::postgres::settings_read(snapshot).unwrap().is_valid());
}

use crate::telemetry::{
    CollectionDescription, CollectionRequest, CollectionSelection, ExportedRecord, SnapshotDataset, SourceObservation,
    StateSnapshotDescription, TelemetryRecord,
};
use culprit_model::{
    CaptureIdentity, NativeIdentity, SharedResourceIdentity, SharedResourceKind, SourceContinuity, StateSourceCoverage,
};
use culprit_model::{MeasurementScope, coverage::SourceState};
use culprit_mssql::resources::pool::settings::{
    self, MSSQL_POOL_SETTING_NAMES, MSSQL_POOL_SETTINGS_NAMESPACE, MSSQL_POOL_SETTINGS_SOURCE,
    MssqlPoolSettingsMembership, MssqlPoolSettingsPoint, mssql_pool_setting_unit,
};
use culprit_protocol::settings::{SettingDefaultSource, SettingNature, SettingObservation};
use culprit_protocol::{CollectionBudget, CollectionSubject, CollectionTarget, SourcePartition};

fn source() -> CollectionDescription {
    CollectionDescription {
        target: CollectionTarget::Shared(SharedResourceIdentity {
            engine: culprit_portable_roster::engine_ids::MSSQL,
            kind: SharedResourceKind::Pool,
            namespace: NativeIdentity::new("logical-server").qualified("kind", "azure-sql-logical-server"),
            native: NativeIdentity::new("original-pool"),
        }),
        partition: SourcePartition::Target,
        source: MSSQL_POOL_SETTINGS_SOURCE.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::engine_snapshot(
            StateSnapshotDescription {
                dataset: SnapshotDataset::Settings,
                observed_from: "2020-01-01T00:00:01Z".into(),
                observed_until: "2020-01-01T00:00:03Z".into(),
                records: 6,
                sources: vec![StateSourceCoverage::collected(MSSQL_POOL_SETTINGS_SOURCE.into(), 6)],
            },
            crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlPoolSettingsScope {
                membership: Box::new(MssqlPoolSettingsMembership {
                    database: {
                        let mut database = member_database("logical-server");
                        database.incarnation = Some("11111111-1111-1111-1111-111111111111".into());
                        database
                    },
                    elastic_pool: Some(SharedResourceIdentity {
                        engine: culprit_portable_roster::engine_ids::MSSQL,
                        kind: SharedResourceKind::Pool,
                        namespace: NativeIdentity::new("logical-server").qualified("kind", "azure-sql-logical-server"),
                        native: NativeIdentity::new("original-pool"),
                    }),
                    elastic_pool_error: None,
                    member: NativeIdentity::new("logical-server")
                        .qualified("logical_database_guid", "11111111-1111-1111-1111-111111111111")
                        .qualified("physical_database_guid", "22222222-2222-2222-2222-222222222222"),
                    member_observed_at: "2020-01-01T00:00:00Z".into(),
                    database_writable: true,
                    partition: culprit_protocol::SourcePartition::Target,
                    point: Some(MssqlPoolSettingsPoint { database_id: 7, observed_at: "2020-01-01T00:00:02Z".into() }),
                }),
            }),
        ),
    }
}
fn setting(name: &str, value: Option<&str>) -> SettingObservation {
    SettingObservation {
        source: MSSQL_POOL_SETTINGS_SOURCE.into(),
        namespace: MSSQL_POOL_SETTINGS_NAMESPACE.into(),
        name: name.into(),
        scope: MeasurementScope::Pool,
        nature: SettingNature::Configuration,
        value: value.map(str::to_owned),
        value_in_use: None,
        value_for_secondary: None,
        unit: mssql_pool_setting_unit(name).map(str::to_owned),
        native_context: None,
        native_source: Some(MSSQL_POOL_SETTINGS_NAMESPACE.into()),
        pending_restart: None,
        native_is_default: None,
        default_value: None,
        default_source: SettingDefaultSource::Unknown,
    }
}
#[test]
fn original_pool_membership_and_current_point_keep_nullable_zero_configuration_and_native_units() {
    let roster = culprit_portable_roster::builtin_roster();
    let source = source();
    assert!(source.partition_is_consistent());
    for name in MSSQL_POOL_SETTING_NAMES {
        for value in [None, Some("0"), Some("100")] {
            let point = setting(name, value);
            assert!(source.accepts_setting(&point));
            let record = ExportedRecord::new_in(
                &source,
                &CaptureIdentity { observation_id: "pool-original".into(), revision: None },
                TelemetryRecord::Setting(point),
                crate::test_support::engine(&roster, &source.target.engine()),
            )
            .unwrap();
            assert!(record.record_id.is_some());
        }
    }
    let serialized = serde_json::to_value(&source).unwrap();
    assert_eq!(serde_json::from_value::<CollectionDescription>(serialized).unwrap(), source);
}
#[test]
fn a_capture_of_another_target_or_partition_holds_no_setting_of_the_pool() {
    type Change = fn(&mut CollectionDescription);
    let changes: [(&str, Change); 4] = [
        ("engine", |value| pool_of(value).engine = culprit_portable_roster::engine_ids::POSTGRES),
        ("pool", |value| pool_of(value).kind = SharedResourceKind::Instance),
        ("server", |value| pool_of(value).namespace.id = "foreign-server".into()),
        ("partition", |value| value.partition = SourcePartition::InstanceLocal { member: None, epoch: None }),
    ];
    for (name, change) in changes {
        let mut value = source();
        change(&mut value);
        assert!(!value.accepts_setting(&setting("min_cpu", Some("0"))), "{name}");
    }
}

fn pool_of(value: &mut CollectionDescription) -> &mut SharedResourceIdentity {
    let CollectionTarget::Shared(pool) = &mut value.target else { panic!("the capture is about a pool") };
    pool
}

#[test]
fn an_engine_without_a_source_of_its_own_never_holds_settings_of_a_pool() {
    let mut postgres = source();
    postgres.target = culprit_model::DatabaseIdentity::server(
        culprit_portable_roster::engine_ids::POSTGRES,
        "shop",
        "db",
        5432,
        None,
    )
    .into();
    postgres.source = "pg_settings".into();
    let snapshot = postgres.observation.snapshot().unwrap().clone();
    postgres.observation = SourceObservation::plain_snapshot(snapshot);

    let mut own = setting("work_mem", Some("4096"));
    own.source = "pg_settings".into();
    own.scope = MeasurementScope::Server;
    assert!(postgres.accepts_setting(&own));
    let of_a_pool = SettingObservation { scope: MeasurementScope::Pool, ..own.clone() };
    assert!(!postgres.accepts_setting(&of_a_pool));
    let of_another_engine = SettingObservation { source: MSSQL_POOL_SETTINGS_SOURCE.into(), ..own.clone() };
    assert!(!postgres.accepts_setting(&of_another_engine));
    assert!(crate::engines::settings::admit_settings(&postgres, &[&own], true).is_err());
}

#[test]
fn unavailable_layout_or_permission_keeps_original_membership_and_cannot_render_missing_point_as_empty() {
    let mut value = source();
    let SourceObservation::Snapshot {
        snapshot,
        header: None,
        scope: Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlPoolSettingsScope { membership })),
    } = &mut value.observation
    else {
        panic!()
    };
    membership.point = None;
    snapshot.records = 0;
    snapshot.sources = vec![StateSourceCoverage::unavailable(
        MSSQL_POOL_SETTINGS_SOURCE.into(),
        culprit_model::error::ErrorCode::PermissionDenied,
        None,
    )];
    assert!(value.partition_is_consistent());
    assert!(!value.accepts_setting(&setting("min_cpu", None)));
    let SourceObservation::Snapshot {
        snapshot,
        header: None,
        scope: Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlPoolSettingsScope { .. })),
    } = &mut value.observation
    else {
        panic!()
    };
    snapshot.sources[0].state = SourceState::Empty;
    assert!(!value.partition_is_consistent());
}
#[test]
fn plain_snapshot_and_omitted_nullable_point_cannot_assert_pool_membership() {
    let mut value = source();
    let snapshot = value.observation.snapshot().unwrap().clone();
    value.observation = SourceObservation::plain_snapshot(snapshot);
    assert!(!value.accepts_setting(&setting("min_cpu", Some("0"))));
    let membership = settings::recorded_membership(&source()).unwrap().unwrap().clone();
    let mut encoded = serde_json::to_value(membership).unwrap();
    encoded.as_object_mut().unwrap().remove("point");
    assert!(serde_json::from_value::<MssqlPoolSettingsMembership>(encoded).is_err());
}

fn member_database(server: &str) -> culprit_model::identity::DatabaseIdentity {
    culprit_model::identity::DatabaseIdentity::server(
        culprit_portable_roster::engine_ids::MSSQL,
        "recorded-member",
        server,
        1433,
        None,
    )
}

#[test]
fn database_originals_keep_native_pool_scope_with_or_without_elastic_membership() {
    for pooled in [false, true] {
        let mut original = source();
        let SourceObservation::Snapshot {
            header: None,
            scope:
                Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlPoolSettingsScope {
                    membership, ..
                })),
            ..
        } = &mut original.observation
        else {
            panic!()
        };
        if !pooled {
            membership.elastic_pool = None;
        }
        original.target = membership.database.clone().into();
        assert!(original.partition_is_consistent());
        assert!(original.accepts_setting(&setting("min_cpu", Some("0"))));
        let request = CollectionRequest {
            subject: CollectionSubject::Database,
            selection: crate::facts::mssql::resource_pool_settings_selection(),
            budget: CollectionBudget::default(),
        };
        assert!(original.matches_request(&request).is_ok());
        let ordinary =
            CollectionRequest { selection: CollectionSelection::plain_snapshot(SnapshotDataset::Settings), ..request };
        assert!(original.matches_request(&ordinary).is_err());
        let CollectionTarget::Database(database) = &mut original.target else { panic!() };
        database.incarnation = Some("33333333-3333-3333-3333-333333333333".into());
        assert!(!original.accepts_setting(&setting("min_cpu", Some("0"))));
    }
}
#[test]
fn absent_elastic_membership_cannot_authenticate_a_shared_pool_or_be_omitted_from_the_header() {
    let mut original = source();
    let SourceObservation::Snapshot {
        header: None,
        scope: Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlPoolSettingsScope { membership, .. })),
        ..
    } = &mut original.observation
    else {
        panic!()
    };
    membership.elastic_pool = None;
    assert!(!original.partition_is_consistent());
    let SourceObservation::Snapshot {
        header: None,
        scope: Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlPoolSettingsScope { membership, .. })),
        ..
    } = &original.observation
    else {
        panic!()
    };
    let mut encoded = serde_json::to_value(membership.as_ref()).unwrap();
    encoded.as_object_mut().unwrap().remove("elastic_pool");
    assert!(serde_json::from_value::<MssqlPoolSettingsMembership>(encoded).is_err());
    let mut original = source();
    let CollectionTarget::Shared(pool) = &mut original.target else { panic!() };
    pool.native.id = "another-pool".into();
    assert!(!original.partition_is_consistent());
}

#[test]
fn optional_visibility_failure_is_valid_only_for_a_database_target_without_an_asserted_elastic_pool() {
    let mut source = source();
    let SourceObservation::Snapshot {
        header: None,
        scope: Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlPoolSettingsScope { membership, .. })),
        ..
    } = &mut source.observation
    else {
        panic!()
    };
    membership.elastic_pool_error = Some(culprit_model::error::ErrorCode::PermissionDenied);
    assert!(!membership.is_valid());
    membership.elastic_pool = None;
    source.target = membership.database.clone().into();
    assert!(source.partition_is_consistent());
    assert!(source.accepts_setting(&setting("min_cpu", Some("0"))));
    let mut encoded = serde_json::to_value(&source).unwrap();
    encoded["observation"]["data"]["scope"]["fact"]["data"]["membership"]
        .as_object_mut()
        .unwrap()
        .remove("elastic_pool_error");
    assert!(serde_json::from_value::<CollectionDescription>(encoded).is_err());
}

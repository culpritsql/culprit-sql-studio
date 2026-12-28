use super::{
    CaptureIdentity, CollectionDescription, CollectionTarget, ExportedRecord, FileKind, NativeIdentity,
    SharedResourceIdentity, SharedResourceKind, SourceObservation, SourcePartition, SpaceAllocation,
    StateSourceCoverage, StoragePopulation, StorageRead, TelemetryRecord, rows, snapshot_source,
};
use culprit_model::Counter;
use culprit_model::plan::digest;
use culprit_model::resources::FileScope;
use culprit_mssql::resources::space::read::{StoragePoint, StorageSample};
use culprit_mssql::resources::space::{MssqlOperationalSpace, SpaceAllocationKind};

fn source() -> CollectionDescription {
    let owner = SharedResourceIdentity {
        engine: culprit_portable_roster::engine_ids::MSSQL,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("native-machine").qualified("kind", "sql-server-network-machine"),
        native: NativeIdentity::new("native-instance").qualified("kind", "sql-server-instance"),
    };
    let mut source = snapshot_source();
    source.target = CollectionTarget::Shared(owner.clone());
    source.partition = SourcePartition::InstanceLocal { member: Some(owner), epoch: Some(digest(b"native-process")) };
    let SourceObservation::Snapshot { snapshot: header, header: None, scope: None } = &mut source.observation else {
        unreachable!()
    };
    header.records = 1;
    header.sources = vec![StateSourceCoverage::collected(crate::source_id::LOG_CAPACITY.into(), 1)];
    source
}

fn row() -> crate::Observation {
    let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
        crate::facts::MssqlFact::MssqlOperationalSpace(mut space),
    )) = rows().remove(0).body
    else {
        unreachable!()
    };
    space.population = StoragePopulation::SharedTempdbTransactionLog;
    space.kind = FileKind::Log;
    space.scope = FileScope::Server;
    space.database = None;
    space.native_name = Some("tempdb".into());
    space.parts.clear();
    crate::Observation::engine_sample(
        crate::source_id::LOG_CAPACITY,
        "shared-tempdb-log",
        crate::facts::MssqlFact::MssqlOperationalSpace(space).into(),
    )
}

#[test]
fn original_shared_owner_and_exact_log_values_survive_export_and_offline_storage_replay() {
    let roster = culprit_portable_roster::builtin_roster();
    let source = source();
    let capture = CaptureIdentity { observation_id: "shared-tempdb-log".into(), revision: None };
    for name in [Some("tempdb".into()), None] {
        let mut row = row();
        row_space_mut(&mut row).native_name = name.clone();
        let exported = ExportedRecord::new_in(
            &source,
            &capture,
            TelemetryRecord::Operational(row.clone()),
            crate::test_support::engine(&roster, &source.target.engine()),
        )
        .unwrap();
        let read = StorageRead::from_source(&source, [&row], true).unwrap();
        let encoded = serde_json::to_string(&exported).unwrap();
        assert!(encoded.contains("shared-tempdb-transaction-log"));
        let restored: StorageRead = serde_json::from_slice(&serde_json::to_vec(&read).unwrap()).unwrap();
        assert_eq!(restored, read);
        let StoragePoint::OperationalSpace(space) = &restored.observations[0].body else { unreachable!() };
        assert_eq!(space.total_bytes, Some(Counter::new(9_007_199_254_740_993)));
        assert_eq!(space.used_bytes, Some(Counter::new(0)));
        assert_eq!(space.database, None);
        assert_eq!(space.native_name, name);
        assert!(space.parts.is_empty());
    }
}

#[test]
fn database_routes_unknown_epochs_and_other_shared_kinds_never_acquire_tempdb_log_authority() {
    let roster = culprit_portable_roster::builtin_roster();
    for invalid in
        ["database", "target-partition", "missing-member", "missing-epoch", "other-member", "pool", "node", "engine"]
    {
        let mut source = source();
        match invalid {
            "database" => source = snapshot_source(),
            "target-partition" => source.partition = SourcePartition::Target,
            "missing-member" => {
                let SourcePartition::InstanceLocal { member, .. } = &mut source.partition else { unreachable!() };
                *member = None;
            }
            "missing-epoch" => {
                let SourcePartition::InstanceLocal { epoch, .. } = &mut source.partition else { unreachable!() };
                *epoch = None;
            }
            "other-member" => {
                let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut source.partition else {
                    unreachable!()
                };
                member.native.id = "different-owner".into();
            }
            change => {
                let CollectionTarget::Shared(owner) = &mut source.target else { unreachable!() };
                match change {
                    "pool" => owner.kind = SharedResourceKind::Pool,
                    "node" => owner.kind = SharedResourceKind::Node,
                    _ => owner.engine = culprit_portable_roster::engine_ids::POSTGRES,
                }
                let SourcePartition::InstanceLocal { member, .. } = &mut source.partition else { unreachable!() };
                *member = Some(owner.clone());
            }
        }
        assert!(!row_space(&row()).fits_source(&source), "{invalid}");
        assert!(StorageRead::from_source(&source, [&row()], true).is_err(), "{invalid}");
        let capture = CaptureIdentity { observation_id: "shared-tempdb-log-owner-refusal".into(), revision: None };
        assert!(
            ExportedRecord::new_in(
                &source,
                &capture,
                TelemetryRecord::Operational(row()),
                crate::test_support::engine(&roster, &source.target.engine())
            )
            .is_err(),
            "{invalid}"
        );
    }
}

#[test]
fn raw_shared_log_refuses_other_families_even_with_coherently_changed_original_coverage() {
    let roster = culprit_portable_roster::builtin_roster();
    let capture = CaptureIdentity { observation_id: "shared-tempdb-log-source-refusal".into(), revision: None };
    for family in [crate::source_id::TEMP_CAPACITY, crate::source_id::FILE_CAPACITY] {
        let mut source = source();
        let SourceObservation::Snapshot { snapshot: header, header: None, scope: None } = &mut source.observation
        else {
            unreachable!()
        };
        header.sources = vec![StateSourceCoverage::collected(family.into(), 1)];
        let mut row = row();
        row.source = family.into();
        assert!(source.partition_is_consistent());
        assert!(!row.is_valid());
        assert!(
            ExportedRecord::new_in(
                &source,
                &capture,
                TelemetryRecord::Operational(row.clone()),
                crate::test_support::engine(&roster, &source.target.engine())
            )
            .is_err()
        );
        assert!(StorageRead::from_source(&source, [&row], true).is_err());
    }
}

#[test]
fn shared_log_cannot_borrow_a_data_population_application_database_or_collector_clock() {
    for invalid in ["kind", "scope", "database", "parts", "source", "sample-scope", "collector"] {
        let mut row = row();
        let space = row_space_mut(&mut row);
        match invalid {
            "kind" => space.kind = FileKind::Temp,
            "scope" => space.scope = FileScope::Database,
            "database" => space.database = Some("sample".into()),
            "parts" => space
                .parts
                .push(SpaceAllocation { kind: SpaceAllocationKind::UserObjects, bytes: Some(Counter::new(1)) }),
            _ => {}
        }
        if invalid == "source" {
            row.source = crate::source_id::TEMP_CAPACITY.into();
        }
        if invalid == "sample-scope" {
            row.scope = culprit_model::MeasurementScope::Database;
            assert!(!row.is_valid());
        }
        let read = StorageRead::from_source(&source(), [&row], true);
        if invalid == "collector" {
            let mut changed = read.unwrap();
            changed.context = super::read().context;
            assert!(!changed.is_valid());
        } else {
            assert!(read.is_err(), "{invalid}");
        }
    }
}

#[test]
fn log_point_must_fit_the_original_native_read_and_unknown_is_not_a_measured_zero() {
    let source = source();
    for at in ["2020-01-01T11:59:59.999Z", "2020-01-01T12:00:01.001Z"] {
        let mut row = row();
        row_space_mut(&mut row).observed_at = at.into();
        assert!(StorageRead::from_source(&source, [&row], true).is_err());
    }
    for used in [None, Some(Counter::new(0))] {
        let mut row = row();
        row_space_mut(&mut row).used_bytes = used;
        let read = StorageRead::from_source(&source, [&row], true).unwrap();
        assert_eq!(sample_space(&read.observations[0]).used_bytes, used);
    }
}

fn row_space(row: &crate::Observation) -> &MssqlOperationalSpace {
    let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
        crate::facts::MssqlFact::MssqlOperationalSpace(space),
    )) = &row.body
    else {
        unreachable!()
    };
    space
}

fn row_space_mut(row: &mut crate::Observation) -> &mut MssqlOperationalSpace {
    let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
        crate::facts::MssqlFact::MssqlOperationalSpace(space),
    )) = &mut row.body
    else {
        unreachable!()
    };
    space
}

fn sample_space(sample: &StorageSample) -> &culprit_mssql::resources::space::MssqlOperationalSpace {
    let StoragePoint::OperationalSpace(space) = &sample.body else { unreachable!() };
    space
}

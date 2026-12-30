use super::{CollectionDescription, SnapshotDataset, source};
use crate::telemetry::{ExportedRecord, SourceObservation, StorageRead, TelemetryRecord};
use culprit_model::Counter;
use culprit_model::time::ResetMarker;
use culprit_model::{CaptureIdentity, StateSourceCoverage};
use culprit_mssql::resources::pool::{self, MSSQL_POOL_OPERATIONAL_SOURCES};
use culprit_mssql::resources::pool::{
    MSSQL_POOL_OPERATIONAL_SOURCE, MssqlPoolNativeAuthority, MssqlPoolNativeMember, MssqlPoolNativeScope,
};
use culprit_mssql::resources::space::{MssqlOperationalSpace, StoragePopulation};
fn native_source() -> CollectionDescription {
    let mut original = source();
    original.source = MSSQL_POOL_OPERATIONAL_SOURCE.into();
    let SourceObservation::Snapshot {
        snapshot,
        header: None,
        scope: Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlPoolCurrentScope { authority })),
    } = &mut original.observation
    else {
        panic!()
    };
    let before = MssqlPoolNativeScope::Observed {
        process_epoch: "a".repeat(64),
        anchor_replica_id: None,
        members: vec![MssqlPoolNativeMember {
            database_id: authority.before.database_id,
            database_name: authority.before.database_name.clone(),
            identity: authority.before.member.clone(),
            workload_group_id: 3,
        }],
    };
    authority.native = Some(Box::new(MssqlPoolNativeAuthority { after: before.key().unwrap(), before }));
    original.partition = authority.partition();
    snapshot.dataset = SnapshotDataset::Operational;
    snapshot.records = 0;
    snapshot.sources = MSSQL_POOL_OPERATIONAL_SOURCES
        .iter()
        .map(|source| {
            StateSourceCoverage::unavailable((*source).into(), culprit_model::error::ErrorCode::Unsupported, None)
        })
        .collect();
    assert!(original.partition_is_consistent());
    original
}
#[test]
fn pool_current_native_scope_roundtrips_and_cannot_be_replaced_by_a_public_or_generic_pool_header() {
    let original = native_source();
    let restored: CollectionDescription = serde_json::from_slice(&serde_json::to_vec(&original).unwrap()).unwrap();
    assert_eq!(restored, original);
    assert!(restored.partition_is_consistent());
    let mut bare = original.clone();
    bare.observation = SourceObservation::plain_snapshot(bare.observation.snapshot().unwrap().clone());
    assert!(!bare.partition_is_consistent());
    let mut forged = original.clone();
    let SourceObservation::Snapshot {
        header: None,
        scope: Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlPoolCurrentScope { authority, .. })),
        ..
    } = &mut forged.observation
    else {
        panic!()
    };
    authority.native = None;
    assert!(!forged.partition_is_consistent());
}
#[test]
fn final_digest_membership_reused_ids_duplicate_groups_and_wrong_epoch_are_not_repaired() {
    for change in 0..6 {
        let mut original = native_source();
        let SourceObservation::Snapshot {
            header: None,
            scope:
                Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlPoolCurrentScope { authority, .. })),
            ..
        } = &mut original.observation
        else {
            panic!()
        };
        let native = authority.native.as_mut().unwrap();
        let MssqlPoolNativeScope::Observed { process_epoch, members, .. } = &mut native.before else { panic!() };
        match change {
            0 => *process_epoch = "b".repeat(64),
            1 => members[0].database_id += 1,
            2 => assert!(
                members[0]
                    .identity
                    .qualifiers
                    .insert("physical_database_guid".into(), "33333333-3333-3333-3333-333333333333".into())
                    .is_some()
            ),
            3 => members.push(members[0].clone()),
            4 => native.after = "c".repeat(64),
            5 => members[0].workload_group_id = 0,
            _ => unreachable!(),
        }
        assert!(!original.partition_is_consistent(), "{change}");
    }
}
/// The primary answers for the pool. A copy has waits of its own, and they count only with the start of its process.
#[test]
fn a_readable_copy_is_context_for_the_pool_and_its_waits_have_to_name_its_process() {
    let as_a_copy = |mut original: CollectionDescription, process: Option<String>| {
        let SourceObservation::Snapshot {
            header: None,
            scope: Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlPoolCurrentScope { authority })),
            ..
        } = &mut original.observation
        else {
            panic!()
        };
        authority.before.database_writable = false;
        authority.after.database_writable = false;
        authority.process = process;
        let partition = authority.partition();
        (original, partition)
    };
    let (operational, partition) = as_a_copy(native_source(), None);
    assert_eq!(operational.partition, partition);
    assert!(operational.partition_is_consistent());
    assert_eq!(operational.snapshot_read_context().unwrap().database_writable, Some(false));

    let start = "b".repeat(64);
    let (nameless, _) = as_a_copy(source(), None);
    assert!(!nameless.partition_is_consistent(), "they would pass for the waits of the primary");
    let (mut waits, partition) = as_a_copy(source(), Some(start.clone()));
    assert!(!waits.partition_is_consistent(), "the capture has to be of the same process");
    waits.partition = partition;
    assert!(waits.partition_is_consistent());
    assert_eq!(waits.partition.native_epoch(), Some(start.as_str()));
    let (malformed, _) = as_a_copy(waits, Some("yesterday".into()));
    assert!(!malformed.partition_is_consistent());
}
#[test]
fn hyperscale_requires_positive_native_replica_identity_not_role_name_or_startup_key() {
    let mut original = native_source();
    let SourceObservation::Snapshot {
        header: None,
        scope: Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlPoolCurrentScope { authority, .. })),
        ..
    } = &mut original.observation
    else {
        panic!()
    };
    authority.before.native_tier = Some("Hyperscale".into());
    authority.after.native_tier = Some("Hyperscale".into());
    let native = authority.native.as_mut().unwrap();
    assert!(matches!(&native.before, MssqlPoolNativeScope::Observed { anchor_replica_id: None, .. }));
    assert!(!native.before.is_valid_for(&authority.before));
    let MssqlPoolNativeScope::Observed { anchor_replica_id, .. } = &mut native.before else { panic!() };
    *anchor_replica_id = Some("55555555-5555-5555-5555-555555555555".into());
    native.after = native.before.key().unwrap();
    assert!(original.partition_is_consistent());
}

fn tempdb_row() -> crate::Observation {
    crate::Observation::engine_sample(
        crate::source_id::TEMP_CAPACITY,
        "shared-tempdb",
        crate::facts::MssqlFact::MssqlOperationalSpace(Box::new(MssqlOperationalSpace {
            kind: culprit_model::FileKind::Temp,
            scope: culprit_model::resources::FileScope::Server,
            population: StoragePopulation::SharedTempdbDataFiles,
            observed_at: "2026-11-21T00:00:01Z".into(),
            database: None,
            native_name: None,
            total_bytes: Some(Counter::new(1_048_576)),
            used_bytes: Some(Counter::new(65_536)),
            limit_bytes: None,
            growth_enabled: None,
            reuse_wait: None,
            parts: vec![],
        }))
        .into(),
    )
}
fn tempdb_source() -> CollectionDescription {
    let mut source = native_source();
    let SourceObservation::Snapshot {
        snapshot,
        header: None,
        scope: Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlPoolCurrentScope { .. })),
    } = &mut source.observation
    else {
        panic!()
    };
    snapshot.records = 1;
    *snapshot.sources.iter_mut().find(|source| source.source == crate::source_id::TEMP_CAPACITY).unwrap() =
        StateSourceCoverage::collected(crate::source_id::TEMP_CAPACITY.into(), 1);
    source
}

#[test]
fn the_report_about_a_pool_says_whether_its_read_is_complete_and_rests_on_no_file_of_tempdb() {
    use crate::test_support::instance_report;
    let source = tempdb_source();
    let row = tempdb_row();
    let present = instance_report(&source, [&row], true).unwrap();
    assert_eq!(present.read_complete, Some(true));
    let partial = instance_report(&source, [], false).unwrap();
    assert_eq!(partial.read_complete, Some(false));

    // The files belong to another report. Whoever lends the capture counts their rows, as the next test shows.
    assert_eq!(instance_report(&source, [], true).unwrap(), present);
    let mut foreign = row;
    foreign.source = "another-read".into();
    assert!(instance_report(&source, [&foreign], false).is_err());
}

#[test]
fn pool_file_original_requires_observed_member_id_name_and_unknown_reset() {
    let mut source = native_source();
    let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { panic!() };
    snapshot.records = 1;
    *snapshot.sources.iter_mut().find(|source| source.source == crate::source_id::FILE_LATENCY).unwrap() =
        StateSourceCoverage::collected(crate::source_id::FILE_LATENCY.into(), 1);
    let TelemetryRecord::Operational(mut row) = crate::test_support::captures::file_io_row() else {
        panic!("expected an operational file I/O row")
    };
    let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::FileIo(file))) =
        &mut row.body
    else {
        panic!()
    };
    file.database = Some("anchor".into());
    let authority = pool::recorded_authority(&source).unwrap().unwrap();
    let population = authority.operational_population(source.observation.snapshot().unwrap()).unwrap();
    assert!(population.accepts_read([&row], true));

    for (database, native_id, reset) in [
        ("other", "7", ResetMarker::Unknown),
        ("anchor", "8", ResetMarker::Unknown),
        ("anchor", "7", ResetMarker::Generation("another-read".into())),
    ] {
        let mut row = row.clone();
        let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::FileIo(file))) =
            &mut row.body
        else {
            panic!()
        };
        row.key = format!("{native_id}:{}", file.file_id);
        file.database = Some(database.into());
        file.native_database_id = native_id.into();
        file.reset = reset;
        assert!(row.is_valid());
        assert!(!population.accepts_read([&row], true));
    }
}

#[test]
fn operational_rows_require_the_exact_current_header_with_canonical_utc_bounds() {
    let roster = culprit_portable_roster::builtin_roster();
    let original = tempdb_source();
    let row = tempdb_row();
    let SourceObservation::Snapshot {
        snapshot,
        header: None,
        scope: Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlPoolCurrentScope { authority })),
    } = &original.observation
    else {
        panic!()
    };
    assert!(authority.operational_population(snapshot).unwrap().accepts(&row));

    let mut equivalent = snapshot.clone();
    equivalent.observed_until = chrono::DateTime::parse_from_rfc3339(&snapshot.observed_until)
        .unwrap()
        .to_rfc3339_opts(chrono::SecondsFormat::Nanos, false);
    assert_ne!(equivalent.observed_until, snapshot.observed_until);
    assert!(authority.operational_population(&equivalent).unwrap().accepts(&row));

    let mut different = snapshot.clone();
    different.observed_until = chrono::DateTime::parse_from_rfc3339(&snapshot.observed_until)
        .unwrap()
        .checked_add_signed(chrono::TimeDelta::milliseconds(1))
        .unwrap()
        .to_rfc3339();
    assert!(different.is_valid(), "a valid header can still belong to a different acquisition");
    assert!(authority.operational_population(&different).is_none());
    let profile = crate::test_support::engine(&roster, &original.target.engine()).spec();
    let record = TelemetryRecord::Operational(row);
    record.clone().into_export(&original, profile).unwrap();
    // The same row and the same read. Only the scope is another one, of PostgreSQL and then of SQL Server.
    for scope in [
        crate::facts::EngineFact::Postgres(
            culprit_postgres_knowledge::facts::PostgresFact::ReadableSecondaryRecoveryScope,
        ),
        crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::ReadableSecondaryRecoveryScope),
    ] {
        let mut other = original.clone();
        other.observation = SourceObservation::engine_snapshot(snapshot.clone(), scope);
        let error = record.clone().into_export(&other, profile).unwrap_err();
        assert_eq!(
            error.diagnostic().unwrap().locator_in_test(),
            Some("telemetry.export.scoped_operational_row_matches")
        );
    }
}
#[test]
fn pool_tempdb_preserves_shared_population_and_exact_native_authority_through_original_and_storage_contracts() {
    let roster = culprit_portable_roster::builtin_roster();
    let source = tempdb_source();
    let row = tempdb_row();
    let authority = pool::recorded_authority(&source).unwrap().unwrap();
    let population = authority.operational_population(source.observation.snapshot().unwrap()).unwrap();
    assert!(population.accepts_read([&row], true));
    assert!(!population.accepts_read([&row, &row], false));
    assert!(!population.accepts_read(std::iter::empty::<&crate::Observation>(), true));
    ExportedRecord::new_in(
        &source,
        &CaptureIdentity { observation_id: "pool-tempdb-original".into(), revision: None },
        TelemetryRecord::Operational(row.clone()),
        crate::test_support::engine(&roster, &source.target.engine()),
    )
    .unwrap();
    let read = StorageRead::from_source(&source, &[row], true).unwrap();
    assert_eq!(read.target, source.target);
    assert_eq!(read.context.native().unwrap().database_writable, Some(true));
    assert!(serde_json::from_value::<StorageRead>(serde_json::to_value(&read).unwrap()).unwrap().is_valid());
    let mut readonly = source.clone();
    let SourceObservation::Snapshot {
        header: None,
        scope: Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlPoolCurrentScope { authority, .. })),
        ..
    } = &mut readonly.observation
    else {
        panic!()
    };
    authority.before.database_writable = false;
    authority.after.database_writable = false;
    let read = StorageRead::from_source(&readonly, &[tempdb_row()], true).unwrap();
    assert_eq!(read.context.native().unwrap().database_writable, Some(false));
}
#[test]
fn a_selected_database_label_different_population_or_missing_pool_authority_cannot_mint_pool_allocation() {
    let roster = culprit_portable_roster::builtin_roster();
    let source = tempdb_source();
    for change in 0..7 {
        let mut row = tempdb_row();
        let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
            crate::facts::MssqlFact::MssqlOperationalSpace(space),
        )) = &mut row.body
        else {
            panic!()
        };
        match change {
            0 => space.database = Some("anchor".into()),
            1 => space.native_name = Some("anchor".into()),
            2 => {
                space.kind = culprit_model::FileKind::Log;
                space.population = StoragePopulation::SharedTempdbTransactionLog;
            }
            3 => {
                space.kind = culprit_model::FileKind::Data;
                space.scope = culprit_model::resources::FileScope::Database;
                space.population = StoragePopulation::WritableOnlineDataFilegroups;
            }
            4 => row.source = crate::source_id::LOG_CAPACITY.into(),
            5 => space.observed_at = "2026-11-20T23:59:59Z".into(),
            6 => space.observed_at = "2026-11-21T00:00:00.500Z".into(),
            _ => unreachable!(),
        }
        assert!(
            ExportedRecord::new_in(
                &source,
                &CaptureIdentity { observation_id: "refused-pool-allocation".into(), revision: None },
                TelemetryRecord::Operational(row),
                crate::test_support::engine(&roster, &source.target.engine())
            )
            .is_err(),
            "{change}"
        );
    }
    for change in 0..4 {
        let mut original = source.clone();
        let SourceObservation::Snapshot {
            snapshot,
            header: None,
            scope: Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlPoolCurrentScope { authority })),
        } = &mut original.observation
        else {
            panic!()
        };
        match change {
            0 => authority.native = None,
            1 => authority.native.as_mut().unwrap().after = "f".repeat(64),
            2 => {
                snapshot.sources.retain(|source| source.source != crate::source_id::TEMP_CAPACITY);
            }
            3 => {
                authority.before.native_tier = Some("Hyperscale".into());
                authority.after.native_tier = Some("Hyperscale".into());
            }
            _ => unreachable!(),
        }
        assert!(
            ExportedRecord::new_in(
                &original,
                &CaptureIdentity { observation_id: "refused-pool-owner".into(), revision: None },
                TelemetryRecord::Operational(tempdb_row()),
                crate::test_support::engine(&roster, &original.target.engine())
            )
            .is_err(),
            "{change}"
        );
    }
}

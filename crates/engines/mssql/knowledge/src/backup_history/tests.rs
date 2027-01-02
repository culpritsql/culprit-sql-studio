use super::*;
use crate::authority::fixture::{BOXED_2022, FORK, GUID, local, point};
use culprit_model::{DatabaseIdentity, NativeIdentity, SharedResourceIdentity, coverage::SourcePart};
use culprit_mssql_portable::reports::backup::BackupHistoryEntry;
use culprit_protocol::{CollectionTarget, SourcePartition};

fn local_layout() -> (NativeReadContext, BackupLayout) {
    let (context, database) = local();
    let layout = BackupLayout {
        version: BOXED_2022,
        authority: BackupAuthority::Msdb { database },
        columns_match: true,
        observed_at: point(1),
    };
    (context, layout)
}

fn row() -> BackupRow {
    BackupRow {
        database: "shop".into(),
        database_id: 7,
        writable: true,
        observed_at: point(2),
        identity: BackupRowAuthority::Msdb { database_guid: GUID.into(), recovery_fork_guid: FORK.into() },
        record: MssqlBackupRecord::Msdb(Box::new(MssqlMsdbBackup {
            backup_set_id: 1,
            backup_set_uuid: GUID.into(),
            database_guid: GUID.into(),
            database_name: "shop".into(),
            family_guid: None,
            first_recovery_fork_guid: None,
            // A historical fork isn't the selected current fork.
            last_recovery_fork_guid: Some(GUID.into()),
            started_without_offset: None,
            finished_without_offset: None,
            time_zone_quarter_hours: Some(127),
            backup_type: None,
            size_bytes: None,
            compressed_size_bytes: None,
            initiator_user_name: None,
            server_name: None,
            machine_name: None,
            software: MssqlBackupSoftware { vendor_id: None, major: None, minor: None, build: None },
            lsns: MssqlBackupLsns {
                first: None,
                last: None,
                checkpoint: None,
                database_backup: None,
                differential_base: None,
                fork_point: None,
            },
            flags: MssqlBackupFlags {
                copy_only: None,
                snapshot: None,
                checksums: None,
                damaged: None,
                begins_log_chain: None,
                incomplete_metadata: None,
            },
        })),
    }
}

#[test]
fn local_history_checks_current_fork_and_full_lookahead_before_truncating() {
    assert!(!available(BOXED_2022, ReadRoute::Scan));
    assert!(!available(BOXED_2022, ReadRoute::OptInScan));
    assert!(available(BOXED_2022, ReadRoute::Selected));
    let (context, layout) = local_layout();
    let witness = BackupWitness::bind(context, layout).unwrap();
    let first = row();
    let mut tail = first.clone();
    let MssqlBackupRecord::Msdb(tail_record) = &mut tail.record else { unreachable!() };
    tail_record.backup_set_id = 2;
    tail_record.backup_set_uuid = FORK.into();
    let valid = [first.clone(), tail.clone()];
    assert_eq!(witness.retained_prefix(&valid, 1).unwrap(), &valid[..1]);

    tail.identity = BackupRowAuthority::Msdb { database_guid: GUID.into(), recovery_fork_guid: GUID.into() };
    assert!(witness.retained_prefix(&[first.clone(), tail], 1).is_err());
    assert!(witness.retained_prefix(&[first.clone(), first.clone()], 1).is_err());

    let late = BackupRow { observed_at: point(6), ..first.clone() };
    assert!(witness.retained_prefix(&[late], 1).is_err());
    let MssqlBackupRecord::Msdb(mut record) = first.record else { unreachable!() };
    record.finished_without_offset = Some("2026-02-30T12:00:00.0000000".into());
    let invalid = BackupRow { record: MssqlBackupRecord::Msdb(record), ..row() };
    assert!(witness.retained_prefix(&[invalid], 1).is_err());
}

#[test]
fn backup_layout_and_final_authority_must_be_the_same_and_ordered() {
    let (context, layout) = local_layout();
    let before = BackupWitness::bind(context.clone(), layout.clone()).unwrap();
    let after_context =
        NativeReadContext { observed_from: point(6).to_string(), observed_until: point(9).to_string(), ..context };
    let after_layout = BackupLayout { observed_at: point(7), ..layout };
    let after = BackupWitness::bind(after_context.clone(), after_layout.clone()).unwrap();
    before.recheck(&after).unwrap();
    let different_layout = BackupLayout { columns_match: false, ..after_layout.clone() };
    let after = BackupWitness::bind(after_context.clone(), different_layout).unwrap();
    assert!(before.recheck(&after).is_err());
    assert!(after.require_layout().is_err());

    let mut moved = after_layout;
    let BackupAuthority::Msdb { database } = &mut moved.authority else { unreachable!() };
    database.identity.qualifiers.insert("recovery_fork_guid".into(), GUID.into());
    let after = BackupWitness::bind(after_context, moved).unwrap();
    assert!(before.recheck(&after).is_err());
}

#[test]
fn azure_requires_primary_logical_and_physical_authority_with_conventional_layout() {
    let mut database = DatabaseIdentity::server(ID, "shop", "example.invalid", 1433, None);
    database.incarnation = Some(GUID.into());
    let context = NativeReadContext {
        target: CollectionTarget::Database(database),
        partition: SourcePartition::Target,
        observed_from: point(0).to_string(),
        observed_until: point(5).to_string(),
        database_writable: Some(true),
    };
    let authority = AzureDatabaseAuthority { logical_guid: GUID.into(), physical_guid: FORK.into() };
    let layout = BackupLayout {
        version: SqlServerVersion::from_native(5, 16).unwrap(),
        authority: BackupAuthority::Azure { database: authority.clone(), database_id: 7, hyperscale: Some(false) },
        columns_match: true,
        observed_at: point(1),
    };
    let witness = BackupWitness::bind(context.clone(), layout.clone()).unwrap();
    let mut row = BackupRow {
        identity: BackupRowAuthority::Azure(authority.clone()),
        record: MssqlBackupRecord::AzureSqlDatabase(Box::new(MssqlAzureSqlBackup {
            backup_file_id: FORK.into(),
            logical_database_id: GUID.into(),
            physical_database_name: "store".into(),
            logical_server_name: "server".into(),
            logical_database_name: "shop".into(),
            started_without_offset: "2026-10-01T12:00:00.0000000".into(),
            finished_without_offset: "2026-10-01T12:01:00.0000000".into(),
            backup_type: MssqlBackupType::Database,
            in_retention: true,
        })),
        ..row()
    };
    assert_eq!(witness.retained_prefix(&[row.clone()], 1).unwrap().len(), 1);
    row.identity = BackupRowAuthority::Azure(AzureDatabaseAuthority { physical_guid: GUID.into(), ..authority });
    assert!(witness.retained_prefix(&[row], 1).is_err());
    let mut hyperscale = layout.clone();
    let BackupAuthority::Azure { hyperscale: answer, .. } = &mut hyperscale.authority else { unreachable!() };
    *answer = Some(true);
    assert_eq!(
        BackupWitness::bind(context.clone(), hyperscale).unwrap().require_layout().unwrap_err().code,
        ErrorCode::Unsupported
    );
    assert!(BackupWitness::bind(NativeReadContext { database_writable: Some(false), ..context }, layout).is_err());
}

/// The writable primary of an Azure SQL database, read for five seconds.
fn azure_primary() -> NativeReadContext {
    let mut database = DatabaseIdentity::server(ID, "shop", "example.invalid", 1433, None);
    database.incarnation = Some(GUID.into());
    NativeReadContext {
        target: CollectionTarget::Database(database),
        partition: SourcePartition::Target,
        observed_from: point(0).to_string(),
        observed_until: point(5).to_string(),
        database_writable: Some(true),
    }
}

fn azure_scope() -> MssqlBackupHistoryScope {
    MssqlBackupHistoryScope {
        profile: MssqlBackupHistoryProfile::AzureSqlDatabase,
        database_id: 7,
        native_database: NativeIdentity::new(GUID)
            .qualified("kind", "azure-sql-logical-database")
            .qualified("physical_database_guid", FORK),
        hyperscale: Some(false),
    }
}

#[test]
fn an_azure_history_belongs_to_its_own_database_and_a_readable_copy_says_which_one_it_is() {
    let (primary, scope) = (azure_primary(), azure_scope());
    assert!(scope.matches_context(&primary));
    let replica = NativeReadContext { database_writable: Some(false), ..primary.clone() };
    assert!(!scope.matches_context(&replica));
    let instance = NativeReadContext { partition: local().0.partition, ..primary.clone() };
    assert!(!scope.matches_context(&instance));
    let SourcePartition::InstanceLocal { member: Some(member), epoch } = instance.partition else { unreachable!() };
    let node = SharedResourceIdentity { kind: SharedResourceKind::Node, ..member };
    let copy = SourcePartition::InstanceLocal { member: Some(node), epoch };
    assert!(scope.matches_context(&NativeReadContext { partition: copy, ..replica }));
    let mut recreated = primary;
    let CollectionTarget::Database(database) = &mut recreated.target else { unreachable!() };
    database.incarnation = Some(FORK.into());
    assert!(!scope.matches_context(&recreated));
}

fn entry(native: MssqlBackupRecord) -> BackupHistoryEntry {
    BackupHistoryEntry {
        observation_key: "backup".into(),
        observed_at: point(2).to_string(),
        native,
        title: String::new(),
        explanation: String::new(),
        investigation: String::new(),
        verify: String::new(),
    }
}

fn azure_report(entries: Vec<BackupHistoryEntry>) -> BackupHistoryReport {
    BackupHistoryReport {
        context: azure_primary(),
        scope: azure_scope(),
        source: StateSourceCoverage::observed(SOURCE.into(), entries.len() as u32, false),
        source_state: SourceState::Partial,
        read_complete: true,
        title: "".into(),
        summary: String::new(),
        limitations: Vec::new(),
        entries,
    }
}

/// Says since when the database exists.
fn created(report: &mut BackupHistoryReport, time: &str) {
    let qualifiers = &mut report.scope.native_database.qualifiers;
    qualifiers.insert("database_created_without_offset".into(), time.into());
}

#[test]
fn a_backup_age_needs_a_read_that_shows_every_backup() {
    let finished = "2026-09-25T22:00:05.0000000";
    let report = azure_report(vec![entry(MssqlBackupRecord::AzureSqlDatabase(Box::new(MssqlAzureSqlBackup {
        backup_file_id: FORK.into(),
        logical_database_id: GUID.into(),
        physical_database_name: "store".into(),
        logical_server_name: "server".into(),
        logical_database_name: "shop".into(),
        started_without_offset: "2026-09-25T21:00:00.0000000".into(),
        finished_without_offset: finished.into(),
        backup_type: MssqlBackupType::Database,
        in_retention: true,
    })))]);
    // The server's clock may run 14 hours ahead of UTC, so the backup is at least five days old.
    let age = FullBackup::Recorded { days: 5.0, observation_key: "backup" };
    assert_eq!(last_full_backup(&report), Some(age));

    // A history without a full backup says how old the database is, never that a backup is that old.
    let mut empty = report.clone();
    empty.entries.clear();
    created(&mut empty, "2026-09-05T22:00:05.0000000");
    assert_eq!(last_full_backup(&empty), Some(FullBackup::NotRecorded { database_days: 25.0 }));
    let mut of_copy = empty.clone();
    of_copy.context.database_writable = Some(false);
    assert_eq!(last_full_backup(&of_copy), None, "a readable copy may not have the list");
    empty.source.stopped = Some(CollectionStop::RowLimit);
    assert_eq!(last_full_backup(&empty), None, "a full backup may be in the rows that weren't read");

    let without = |change: fn(&mut BackupHistoryReport)| {
        let mut report = report.clone();
        change(&mut report);
        last_full_backup(&report).is_none()
    };
    assert!(without(|report| report.read_complete = false));
    assert!(without(|report| report.source_state = SourceState::Unavailable));
    assert!(without(|report| report.source.error_code = Some(ErrorCode::PermissionDenied)));
    assert!(without(|report| report.source.stopped = Some(CollectionStop::TimedOut)));
    assert!(without(|report| report.source.stopped = Some(CollectionStop::Cancelled)));
    assert!(without(|report| report.scope.hyperscale = Some(true)));
    assert!(without(|report| report.scope.hyperscale = None));
    assert!(!without(|report| report.source.stopped = Some(CollectionStop::RowLimit)), "the newest rows are here");
}

/// However long the whole history is: the read looked for the newest usable backup of each kind.
#[test]
fn a_cut_list_proves_the_absence_of_a_full_backup_only_if_the_read_looked_for_one() {
    let full = |damaged| {
        let MssqlBackupRecord::Msdb(mut record) = row().record else { unreachable!() };
        record.backup_type = Some(MssqlBackupType::Database);
        record.finished_without_offset = Some("2026-09-25T22:00:05.0000000".into());
        record.flags.damaged = Some(damaged);
        entry(MssqlBackupRecord::Msdb(record))
    };
    let judged = |entries: Vec<BackupHistoryEntry>, part: SourcePart| {
        let mut report = azure_report(entries);
        report.source = report.source.with_part(Some(part));
        created(&mut report, "2026-09-05T22:00:05.0000000");
        last_full_backup(&report).map(|backup| backup.reading())
    };
    let none = Some(UpkeepReading::NoFullBackup { database_days: 25.0 });
    let last = Some(UpkeepReading::LastFullBackup { days: 5.0 });
    assert_eq!(judged(vec![], SourcePart::NewestOfEachKind), none);
    assert_eq!(judged(vec![full(true)], SourcePart::NewestOfEachKind), none, "no other one is usable");
    assert_eq!(judged(vec![full(true), full(false)], SourcePart::NewestOfEachKind), last);
    for part in [SourcePart::FirstRows { of: None }, SourcePart::FirstBytes] {
        assert_eq!(judged(vec![], part.clone()), None, "nobody knows what the rest of it has");
        assert_eq!(judged(vec![full(false)], part), last, "the newest rows are here");
    }
}

#[test]
fn a_capture_shows_the_newest_backups_first_in_whatever_order_their_places_were_given() {
    let backup = |id| {
        let MssqlBackupRecord::Msdb(mut record) = row().record else { unreachable!() };
        record.backup_set_id = id;
        MssqlBackupRecord::Msdb(record)
    };
    let mut places = [3, 9, 5, 8].map(backup);
    places.sort_by(newest_first);
    assert_eq!(places, [9, 8, 5, 3].map(backup));
}

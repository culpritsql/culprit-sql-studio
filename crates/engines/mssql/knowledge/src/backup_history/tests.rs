use super::*;
use crate::authority::fixture::{FORK, GUID, local, point};
use culprit_model::DatabaseIdentity;
use culprit_protocol::{CollectionTarget, SourcePartition};

const VERSION: SqlServerVersion = SqlServerVersion { edition: 3, major: 16 };

fn local_layout() -> (NativeReadContext, BackupLayout) {
    let (context, database) = local();
    let layout = BackupLayout {
        version: VERSION,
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
    assert!(!available(VERSION, ReadRoute::Scan));
    assert!(!available(VERSION, ReadRoute::OptInScan));
    assert!(available(VERSION, ReadRoute::Selected));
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
        version: SqlServerVersion { edition: 5, ..VERSION },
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

//! One row of a database's backup history.
use crate::backup_history::MssqlBackupHistoryObservation;
use culprit_model::{
    NativeIdentity, SharedResourceIdentity, SharedResourceKind, identity::DatabaseIdentity, plan::digest,
};
use culprit_mssql_portable::reports::backup::{
    MssqlBackupFlags, MssqlBackupHistoryProfile, MssqlBackupHistoryScope, MssqlBackupLsns, MssqlBackupRecord,
    MssqlBackupSoftware, MssqlBackupType, MssqlMsdbBackup,
};
use culprit_protocol::{NativeReadContext, SourcePartition};

pub const DATABASE: &str = "10000000-0000-0000-0000-000000000001";

/// A log backup of a database on a server, with what `msdb` keeps about it.
pub fn point() -> MssqlBackupHistoryObservation {
    let native = NativeIdentity::new("5")
        .qualified("kind", "sql-server-local-database-recovery-epoch")
        .qualified("database_created_without_offset", "2019-01-01T00:00:00.0000000")
        .qualified("database_file_guid", "native-file")
        .qualified("database_guid", DATABASE)
        .qualified("recovery_fork_guid", "native-fork")
        .qualified("instance_epoch", "native-process");
    let context = NativeReadContext {
        target: DatabaseIdentity::server(crate::ID, "owned-db", "owned.invalid", 1433, None).into(),
        partition: SourcePartition::InstanceLocal {
            member: Some(SharedResourceIdentity {
                engine: crate::ID,
                kind: SharedResourceKind::Instance,
                namespace: NativeIdentity::new("owned-machine"),
                native: NativeIdentity::new("owned-instance"),
            }),
            epoch: Some(digest(&serde_json::to_vec(&native).unwrap())),
        },
        observed_from: "2020-01-01T12:00:00.000000000Z".into(),
        observed_until: "2020-01-01T12:00:01.000000000Z".into(),
        database_writable: Some(true),
    };
    MssqlBackupHistoryObservation {
        scope: MssqlBackupHistoryScope {
            profile: MssqlBackupHistoryProfile::SqlServerMsdb,
            database_id: 5,
            native_database: native,
            hyperscale: None,
        },
        context,
        observed_at: "2020-01-01T12:00:00.5000000Z".into(),
        position: 1,
        record: MssqlBackupRecord::Msdb(Box::new(MssqlMsdbBackup {
            backup_set_id: 1,
            backup_set_uuid: "20000000-0000-0000-0000-000000000002".into(),
            database_guid: DATABASE.into(),
            database_name: "owned-db".into(),
            family_guid: None,
            first_recovery_fork_guid: None,
            last_recovery_fork_guid: None,
            started_without_offset: Some("2019-12-31T21:00:00.1230000".into()),
            finished_without_offset: None,
            time_zone_quarter_hours: Some(127),
            backup_type: Some(MssqlBackupType::Log),
            size_bytes: Some("18446744073709551616".into()),
            compressed_size_bytes: None,
            initiator_user_name: Some("historical-login".into()),
            server_name: None,
            machine_name: None,
            software: MssqlBackupSoftware { vendor_id: None, major: None, minor: None, build: None },
            lsns: MssqlBackupLsns {
                first: Some("9999999999999999999999999".into()),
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

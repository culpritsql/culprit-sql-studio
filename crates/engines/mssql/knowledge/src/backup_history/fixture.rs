use crate::instance::fixture::{epoch, metadata as platform_row};
use crate::plan_cache::reads::cache_entry_memory;
use crate::reads::Answers;
use crate::row::replace;
use crate::row::{NativeRow, Val};
use crate::session::scripted::FakeRead;
use crate::session::{ReadResult, SqlServerSession};
use crate::sql_parameter::SqlParameter;
use culprit_protocol::SourceShutdown;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

pub const DATABASE: &str = "10000000-0000-0000-0000-000000000001";

pub const PHYSICAL: &str = "40000000-0000-0000-0000-000000000004";

pub fn azure_authority() -> NativeRow {
    NativeRow::of(&[
        ("database_name", Val::Text("shop".into())),
        ("incarnation", Val::Text(DATABASE.into())),
        ("physical_incarnation", Val::Text(PHYSICAL.into())),
        ("updateability", Val::Text("READ_WRITE".into())),
    ])
}

pub const FORK: &str = "30000000-0000-0000-0000-000000000003";

pub const FILE: &str = "50000000-0000-0000-0000-000000000005";

pub fn platform(edition: i64, at: &str) -> NativeRow {
    let major = Val::Text(if edition == 5 { "12" } else { "16" }.into());
    replace(&platform_row(), &[("edition", Val::Int(edition)), ("major", major), ("observed_at", Val::Text(at.into()))])
}

pub fn local(edition: i64, at: &str) -> NativeRow {
    replace(
        &crate::activity::reads::held::database_context::fixture::row(edition),
        &[
            ("database_guid", Val::Text(DATABASE.into())),
            ("recovery_fork_guid", Val::Text(FORK.into())),
            ("database_file_guid", Val::Text(FILE.into())),
            ("observed_at", Val::Text(at.into())),
        ],
    )
}

pub fn metadata_row(edition: i64, at: &str) -> NativeRow {
    NativeRow::of(&[
        ("database_id", Val::Int(7)),
        ("database_name", Val::Text("shop".into())),
        ("engine_edition", Val::Int(edition)),
        ("major", Val::Text(if edition == 5 { "12" } else { "16" }.into())),
        ("database_edition", Val::Text("General Purpose".into())),
        ("replica_id", Val::Null),
        ("updateability", Val::Text("READ_WRITE".into())),
        ("observed_at", Val::Text(at.into())),
        ("layout_available", Val::Int(1)),
    ])
}

pub fn msdb_row() -> NativeRow {
    NativeRow::of(&[
        ("selected_database_id", Val::Int(7)),
        ("selected_database_name", Val::Text("shop".into())),
        ("updateability", Val::Text("READ_WRITE".into())),
        ("observed_at", Val::Text("2020-01-01T06:00:00.5Z".into())),
        ("selected_database_guid", Val::Text(DATABASE.to_uppercase())),
        ("selected_recovery_fork_guid", Val::Text(FORK.to_uppercase())),
        ("backup_set_id", Val::Int(1)),
        ("backup_set_uuid", Val::Text("20000000-0000-0000-0000-000000000002".into())),
        ("database_guid", Val::Text(DATABASE.into())),
        ("database_name", Val::Text("shop".into())),
        ("family_guid", Val::Null),
        ("first_recovery_fork_guid", Val::Null),
        ("last_recovery_fork_guid", Val::Null),
        ("started_without_offset", Val::Text("2019-12-31T21:00:00.123".into())),
        ("finished_without_offset", Val::Null),
        ("time_zone", Val::Int(127)),
        ("backup_type", Val::Text("D".into())),
        ("size_bytes", Val::Text("18446744073709551616".into())),
        ("compressed_size_bytes", Val::Null),
        ("user_name", Val::Text("historical-user".into())),
        ("server_name", Val::Null),
        ("machine_name", Val::Null),
        ("software_vendor_id", Val::Int(4608)),
        ("software_major_version", Val::Int(16)),
        ("software_minor_version", Val::Int(0)),
        ("software_build_version", Val::Int(4325)),
        ("first_lsn", Val::Text("9999999999999999999999999".into())),
        ("last_lsn", Val::Null),
        ("checkpoint_lsn", Val::Null),
        ("database_backup_lsn", Val::Null),
        ("differential_base_lsn", Val::Null),
        ("fork_point_lsn", Val::Null),
        ("is_copy_only", Val::Int(1)),
        ("is_snapshot", Val::Null),
        ("has_backup_checksums", Val::Int(0)),
        ("is_damaged", Val::Null),
        ("begins_log_chain", Val::Null),
        ("has_incomplete_metadata", Val::Null),
    ])
}

pub fn azure_row() -> NativeRow {
    NativeRow::of(&[
        ("selected_database_id", Val::Int(7)),
        ("selected_database_name", Val::Text("shop".into())),
        ("updateability", Val::Text("READ_WRITE".into())),
        ("observed_at", Val::Text("2020-01-01T06:00:00.5Z".into())),
        ("native_identity_rows", Val::Int(1)),
        ("incarnation", Val::Text(DATABASE.into())),
        ("physical_incarnation", Val::Text(PHYSICAL.into())),
        ("engine_edition", Val::Int(5)),
        ("database_name", Val::Text("shop".into())),
        ("backup_file_id", Val::Text("20000000-0000-0000-0000-000000000002".into())),
        ("logical_database_id", Val::Text(DATABASE.into())),
        ("physical_database_name", Val::Text("native-physical".into())),
        ("logical_server_name", Val::Text("native-server".into())),
        ("logical_database_name", Val::Text("historical-db-name".into())),
        ("started_without_offset", Val::Text("2019-12-31T21:00:00.1234567".into())),
        ("finished_without_offset", Val::Text("2019-12-31T21:01:00.7654321".into())),
        ("backup_type", Val::Text("I".into())),
        ("in_retention", Val::Int(0)),
    ])
}

pub fn msdb_backup(set: i64, kind: &str) -> NativeRow {
    let uuid = Val::Text(format!("20000000-0000-0000-0000-{set:012}"));
    let (set, kind) = (Val::Int(set), Val::Text(kind.into()));
    replace(&msdb_row(), &[("backup_set_id", set), ("backup_set_uuid", uuid), ("backup_type", kind)])
}

pub fn azure_backup(number: u32, kind: &str) -> NativeRow {
    let file = Val::Text(format!("20000000-0000-0000-0000-{number:012}"));
    replace(&azure_row(), &[("backup_file_id", file), ("backup_type", Val::Text(kind.into()))])
}

/// What the statement for the newest backup of each kind brings: a row for every kind. If there is none of a kind, the row has
/// no backup in it.
pub fn newest_of_each_kind(mut found: Vec<NativeRow>, kinds: usize, saw_all: bool) -> Vec<NativeRow> {
    let none = ["backup_set_id", "backup_set_uuid", "backup_file_id"].map(|key| (key, Val::Null));
    let nothing = replace(&found[0], &none);
    found.resize(kinds, nothing);
    found.into_iter().map(|row| row.with("saw_all", Val::Int(saw_all.into()))).collect()
}

/// A server whose history has room in the list, and one that had so many log backups since the last full one that the list ends
/// before it.
///
/// Nobody has recorded a long history of Azure SQL Database. Its columns are those that Microsoft documents for
/// `sys.dm_database_backups`, and the statement itself makes `saw_all`.
pub fn recordings() -> Vec<Answers> {
    let layout = vec![metadata_row(5, cache_entry_memory::fixture::AT)];
    let of_azure = (1..=65).map(|number| azure_backup(number, "L")).collect();
    let older_of_azure = vec![azure_backup(900, "D"), azure_backup(1, "L")];
    let of_msdb = (936..=1_000).rev().map(|set| msdb_backup(set, "L")).collect();
    let older_of_msdb = vec![msdb_backup(40, "D"), msdb_backup(943, "L")];
    vec![
        vec![
            (&["layout_available"], layout.clone()),
            (&["sys.dm_database_backups"], vec![azure_row()]),
            (&["msdb.dbo.backupset"], vec![msdb_row()]),
        ],
        vec![
            (&["layout_available"], layout),
            (&["sys.dm_database_backups", "AS saw_all"], newest_of_each_kind(older_of_azure, 3, true)),
            (&["sys.dm_database_backups"], of_azure),
            (&["msdb.dbo.backupset", "AS saw_all"], newest_of_each_kind(older_of_msdb, 7, true)),
            (&["msdb.dbo.backupset"], of_msdb),
        ],
    ]
}

#[derive(Default)]
pub struct Trace {
    pub sql: Mutex<Vec<String>>,
    pub closed: AtomicU32,
}

pub struct Reader {
    pub inner: FakeRead,
    pub trace: Arc<Trace>,
    pub generation: Option<u64>,
    pub change_at: Option<u32>,
}

#[async_trait::async_trait]
impl SqlServerSession for Reader {
    fn declared_use(&self) -> culprit_protocol::recipes::ReadUse {
        culprit_protocol::recipes::ReadUse::EVERYTHING
    }
    fn engine(&self) -> culprit_model::Engine {
        crate::test_support::engine()
    }
    async fn query(&mut self, sql: &str, parameters: Vec<SqlParameter>, limit: usize) -> ReadResult<Vec<NativeRow>> {
        self.trace.sql.lock().unwrap().push(sql.into());
        self.inner.query(sql, parameters, limit).await
    }
    fn queries(&self) -> u32 {
        self.inner.queries()
    }
    fn connection_generation(&self) -> Option<u64> {
        self.generation.map(|value| value + u64::from(self.change_at.is_some_and(|at| self.queries() >= at)))
    }
    async fn close(&mut self) -> SourceShutdown {
        self.trace.closed.fetch_add(1, Ordering::SeqCst);
        self.inner.close().await
    }
}

pub fn reader(replies: Vec<ReadResult<Vec<NativeRow>>>) -> Reader {
    Reader { inner: FakeRead::new(replies), trace: Arc::new(Trace::default()), generation: Some(1), change_at: None }
}

pub fn authority_replies(edition: i64, at: &str) -> Vec<ReadResult<Vec<NativeRow>>> {
    if edition == 5 {
        vec![Ok(vec![platform(5, at)]), Ok(vec![azure_authority()])]
    } else {
        vec![
            Ok(vec![platform(edition, at)]),
            Ok(vec![platform(edition, at)]),
            Ok(vec![epoch(100)]),
            Ok(vec![local(edition, at)]),
        ]
    }
}

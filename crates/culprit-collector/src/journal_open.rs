//! SQLite format checks must never open the main database for writing.
use crate::{
    durable_fs,
    failure::{io_failure, io_failure_at, journal_failure},
};
use culprit_model::{Error, Result, i18n::Message, locate_error, message};
use rusqlite::Connection;
use std::path::{Path, PathBuf};

pub const CAPTURE_JOURNAL_FILENAME: &str = "journal.sqlite3";
pub const DELIVERY_JOURNAL_FILENAME: &str = "delivery.sqlite3";
#[cfg(any(test, feature = "test-support"))]
pub const FILE_SINK_JOURNAL_FILENAME: &str = "warehouse.sqlite3";
pub const SCHEDULE_JOURNAL_FILENAME: &str = "schedule.sqlite3";

pub const PAGE_SIZE: i64 = 4096;
const FULL_SYNCHRONOUS: i64 = 2;

/// Bounded durability and resource settings shared by every collector-owned SQLite WAL journal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WalJournalConfig {
    pub max_pages: i64,
    pub journal_size_limit: i64,
    pub wal_autocheckpoint: i64,
    pub cache_size_kib: i64,
    pub busy_timeout: std::time::Duration,
}

impl WalJournalConfig {
    pub const fn bounded(max_pages: i64, journal_size_limit: i64) -> Self {
        Self {
            max_pages,
            journal_size_limit,
            wal_autocheckpoint: 128,
            cache_size_kib: 2048,
            busy_timeout: std::time::Duration::from_millis(250),
        }
    }
}

const MOVE_PAGE: &str = "https://github.com/culpritsql/culprit-sql-studio/blob/main/docs/collector.md";

/// What somebody does about a state file of another version. The collector itself leaves it as it is, because it can hold
/// captures that nobody has delivered yet.
pub fn other_version(path: &Path, found: i64, needed: i64) -> Message {
    let (file, found, needed) = (path.display().to_string(), found.to_string(), needed.to_string());
    message!("collector.state.other_version", file = file, found = found, needed = needed, page = MOVE_PAGE)
}

pub fn open_writer(path: &Path, storage: fn() -> Error) -> Result<Connection> {
    let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let connection = Connection::open_with_flags(path, flags);
    #[cfg(any(test, feature = "test-support"))]
    let connection = connection.and_then(|mut connection| {
        let hook = || {
            culprit_admission::disk::written();
            false
        };
        connection.commit_hook(Some(hook)).map(|()| connection)
    });
    connection.map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))
}

pub fn check_connection(
    conn: &Connection,
    max_pages: i64,
    busy_timeout: std::time::Duration,
    storage: fn() -> Error,
    integrity: fn() -> Error,
) -> Result<()> {
    conn.busy_timeout(busy_timeout)
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    let pages: i64 = conn
        .pragma_query_value(None, "page_count", |row| row.get(0))
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    if pages > max_pages {
        return Err(locate_error!(integrity()));
    }
    Ok(())
}

/// Apply the single bounded WAL configuration and verify SQLite accepted durability and size limits.
pub fn configure_wal(
    conn: &Connection,
    config: WalJournalConfig,
    storage: fn() -> Error,
    integrity: fn() -> Error,
) -> Result<()> {
    check_connection(conn, config.max_pages, config.busy_timeout, storage, integrity)?;
    conn.execute_batch(
        "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;
         PRAGMA mmap_size=0; PRAGMA trusted_schema=OFF;",
    )
    .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    conn.pragma_update(None, "wal_autocheckpoint", config.wal_autocheckpoint)
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    conn.pragma_update(None, "journal_size_limit", config.journal_size_limit)
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    conn.pragma_update(None, "cache_size", -config.cache_size_kib)
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    let limit: i64 = conn
        .pragma_update_and_check(None, "max_page_count", config.max_pages, |row| row.get(0))
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    let mode: String = conn
        .pragma_query_value(None, "journal_mode", |row| row.get(0))
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    let sync: i64 = conn
        .pragma_query_value(None, "synchronous", |row| row.get(0))
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    let page_size: i64 = conn
        .pragma_query_value(None, "page_size", |row| row.get(0))
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    if !mode.eq_ignore_ascii_case("wal")
        || sync != FULL_SYNCHRONOUS
        || limit != config.max_pages
        || page_size != PAGE_SIZE
    {
        return Err(locate_error!(storage()));
    }
    Ok(())
}

/// Hold a shared owner lock for an idle inspection. When an owner is active, use SQLite's normal WAL reader.
pub fn inspection_lock(path: &Path) -> Option<durable_fs::FileLock> {
    if std::fs::symlink_metadata(sidecar(path, "-wal")).is_ok() {
        return None;
    }
    let owner = durable_fs::regular_file(&path.with_file_name("owner.lock")).ok()?;
    durable_fs::FileLock::try_shared(owner).ok()?
}

pub fn read_only(path: &Path, owner_excluded: bool, storage: fn() -> Error) -> Result<Connection> {
    durable_fs::regular_file(path).map_err(|io| io_failure_at(locate_error!(storage()), &io, path))?;
    let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX;
    if owner_excluded && !has_journal(path, "-wal", storage)? && !has_journal(path, "-journal", storage)? {
        // With the owner excluded and no journal to replay, immutable mode avoids creating empty WAL sidecars.
        let path = std::path::absolute(path).map_err(|io| io_failure(locate_error!(storage()), &io))?;
        let mut uri = String::from("file:");
        for &byte in path.as_os_str().as_encoded_bytes() {
            if byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_' | b'~') {
                uri.push(char::from(byte));
            } else {
                use std::fmt::Write as _;
                write!(uri, "%{byte:02X}").expect("writing to a String");
            }
        }
        uri.push_str("?immutable=1");
        return Connection::open_with_flags(uri, flags | rusqlite::OpenFlags::SQLITE_OPEN_URI)
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error));
    }
    Connection::open_with_flags(path, flags)
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))
}

fn sidecar(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(suffix);
    name.into()
}

fn has_journal(path: &Path, suffix: &str, storage: fn() -> Error) -> Result<bool> {
    // A symlink at this path cannot establish that the database is idle and journal-free.
    let journal_path = sidecar(path, suffix);
    match std::fs::symlink_metadata(&journal_path) {
        Ok(_) => Ok(true),
        Err(io) if io.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(io) => Err(io_failure_at(locate_error!(storage()), &io, &journal_path)),
    }
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod tests {
    use super::*;
    use std::path::PathBuf;

    pub const CRASH_PATH: &str = "CULPRIT_TEST_ABANDONED_JOURNAL";
    pub const CRASH_FORMAT: &str = "CULPRIT_TEST_ABANDONED_FORMAT";

    pub fn sidecars(path: &Path) -> [Option<Vec<u8>>; 4] {
        ["", "-wal", "-shm", "-journal"].map(|suffix| match std::fs::read(sidecar(path, suffix)) {
            Ok(bytes) => Some(bytes),
            Err(io) if io.kind() == std::io::ErrorKind::NotFound => None,
            Err(io) => panic!("read journal snapshot: {io}"),
        })
    }

    #[cfg(test)]
    pub fn leave_abandoned_wal(path: &Path, version: u32) {
        let child = culprit_process::fixture::Fixture::test("journal_open::tests::abandoned_journal_child")
            .env(CRASH_PATH, path)
            .env(CRASH_FORMAT, version.to_string())
            .output()
            .unwrap();
        assert_eq!(child.status.code(), Some(73), "{}", String::from_utf8_lossy(&child.stdout));
    }

    #[cfg(test)]
    #[test]
    fn abandoned_journal_child() {
        abandon_if_requested();
    }

    #[cfg(test)]
    #[test]
    fn configure_wal_applies_and_verifies_durability_and_page_bounds() {
        use culprit_model::error_detail::DeliveryProblem;
        let storage = || DeliveryProblem::Storage.error();
        let integrity = || DeliveryProblem::Integrity.error();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wal.sqlite3");
        durable_fs::create_file(&path).unwrap().sync_all().unwrap();
        let conn = open_writer(&path, storage).unwrap();
        configure_wal(&conn, WalJournalConfig::bounded(64, 1_048_576), storage, integrity).unwrap();
        let mode: String = conn.pragma_query_value(None, "journal_mode", |row| row.get(0)).unwrap();
        let sync: i64 = conn.pragma_query_value(None, "synchronous", |row| row.get(0)).unwrap();
        let fk: i64 = conn.pragma_query_value(None, "foreign_keys", |row| row.get(0)).unwrap();
        let trusted: i64 = conn.pragma_query_value(None, "trusted_schema", |row| row.get(0)).unwrap();
        let mmap: i64 = conn.pragma_query_value(None, "mmap_size", |row| row.get(0)).unwrap();
        let size_limit: i64 = conn.pragma_query_value(None, "journal_size_limit", |row| row.get(0)).unwrap();
        let max_pages: i64 = conn.pragma_query_value(None, "max_page_count", |row| row.get(0)).unwrap();
        assert_eq!(mode.to_ascii_lowercase(), "wal");
        assert_eq!((sync, fk, trusted, mmap, size_limit, max_pages), (2, 1, 0, 0, 1_048_576, 64));
        conn.execute_batch("CREATE TABLE t(v BLOB); INSERT INTO t VALUES(zeroblob(12000));").unwrap();
        let err = configure_wal(&conn, WalJournalConfig::bounded(1, 1_048_576), storage, integrity).unwrap_err();
        assert_eq!(err.detail, Some(culprit_model::ErrorDetail::Delivery(DeliveryProblem::Integrity)));
    }

    #[cfg(test)]
    #[test]
    fn a_file_of_another_version_says_what_to_do_and_the_page_has_the_steps() {
        let message = super::other_version(Path::new("/state/outbox/journal.sqlite3"), 1045, 1046).render();
        assert_eq!(
            message,
            "Another version of Culprit wrote /state/outbox/journal.sqlite3 (format 1045, this version needs 1046). \
             Culprit has not changed it. It can hold captures that are not in the warehouse yet, so don't delete it. \
             Start the version that wrote it and let it deliver everything. Then start this version with an empty \
             state directory and a new recovery prefix. The steps are under \"Move a collector\" in \
             https://github.com/culpritsql/culprit-sql-studio/blob/main/docs/collector.md."
        );
        assert!(include_str!("../../../docs/collector.md").contains("\n### Move a collector to "));
        assert!(super::MOVE_PAGE.ends_with("/docs/collector.md"));
    }

    pub fn abandon_if_requested() {
        let Some(path) = std::env::var_os(CRASH_PATH) else { return };
        let version: u32 = std::env::var(CRASH_FORMAT).unwrap().parse().unwrap();
        let path = PathBuf::from(path);
        let mut db = Connection::open(&path).unwrap();
        db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0; PRAGMA synchronous=FULL;").unwrap();
        let tx = db.transaction().unwrap();
        // Keep the new marker in the WAL. Reading the main header alone would see the previously accepted format.
        tx.pragma_update(None, "user_version", version).unwrap();
        tx.execute_batch("CREATE TABLE old_format_commit(marker INTEGER); INSERT INTO old_format_commit VALUES(7);")
            .unwrap();
        tx.commit().unwrap();
        std::process::exit(73);
    }

    pub fn assert_wal_preserved(before: &[Option<Vec<u8>>; 4], after: &[Option<Vec<u8>>; 4]) {
        assert!(before[0].is_some());
        assert!(before[1].as_ref().is_some_and(|wal| !wal.is_empty()));
        assert!(before[2].is_some() && after[2].is_some(), "SQLite can rebuild the shared-memory index");
        assert_eq!(before[0], after[0], "main database");
        assert_eq!(before[1], after[1], "WAL");
        assert_eq!(before[3], after[3], "rollback journal");
    }
}

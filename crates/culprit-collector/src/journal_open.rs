//! SQLite format checks must never open the main database for writing.
use crate::{
    durable_fs,
    failure::{io_failure, io_failure_at, journal_failure},
};
use culprit_model::{Error, Result, locate_error};
use rusqlite::Connection;
use std::{
    fs::File,
    path::{Path, PathBuf},
};

pub const CAPTURE_JOURNAL_FILENAME: &str = "journal.sqlite3";
pub const DELIVERY_JOURNAL_FILENAME: &str = "delivery.sqlite3";
pub const FILE_SINK_JOURNAL_FILENAME: &str = "warehouse.sqlite3";
pub const RECOVERY_JOURNAL_FILENAME: &str = "recovery.sqlite3";
pub const SCHEDULE_JOURNAL_FILENAME: &str = "schedule.sqlite3";

/// Hold a shared owner lock for an idle inspection. When an owner is active, use SQLite's normal WAL reader.
pub fn inspection_lock(path: &Path) -> Option<File> {
    if std::fs::symlink_metadata(sidecar(path, "-wal")).is_ok() {
        return None;
    }
    let owner = durable_fs::regular_file(&path.with_file_name("owner.lock")).ok()?;
    owner.try_lock_shared().ok()?;
    Some(owner)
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

    const CRASH_PATH: &str = "CULPRIT_TEST_ABANDONED_JOURNAL";
    const CRASH_FORMAT: &str = "CULPRIT_TEST_ABANDONED_FORMAT";

    pub fn sidecars(path: &Path) -> [Option<Vec<u8>>; 4] {
        ["", "-wal", "-shm", "-journal"].map(|suffix| match std::fs::read(sidecar(path, suffix)) {
            Ok(bytes) => Some(bytes),
            Err(io) if io.kind() == std::io::ErrorKind::NotFound => None,
            Err(io) => panic!("read journal snapshot: {io}"),
        })
    }

    pub fn leave_abandoned_wal(path: &Path, version: u32) {
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "journal_open::tests::abandoned_journal_child"])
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

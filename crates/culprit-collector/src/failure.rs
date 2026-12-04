use culprit_model::{
    Error,
    error::{FailureClass, IoFailure, StorageCode},
};
use std::path::Path;

pub(crate) fn io_failure(error: Error, cause: &std::io::Error) -> Error {
    filesystem_failure(error, cause, None)
}

pub(crate) fn io_failure_at(error: Error, cause: &std::io::Error, path: impl AsRef<Path>) -> Error {
    filesystem_failure(error, cause, Some(path.as_ref()))
}

fn filesystem_failure(error: Error, cause: &std::io::Error, path: Option<&Path>) -> Error {
    // Filesystem helpers can also reject inputs with a synthetic error, such as a non-regular file.
    let Some(code) = cause.raw_os_error() else { return error };
    error
        .with_class(FailureClass::Io { kind: IoFailure::from(cause.kind()), code: Some(StorageCode::Os(code)) })
        .attach_storage_detail(cause.to_string(), path)
}

pub(crate) fn ownership_failure(error: Error, cause: &crate::durable_fs::OwnershipError, path: &Path) -> Error {
    match cause {
        crate::durable_fs::OwnershipError::Io(io) => io_failure_at(error, io, path),
        _ => error,
    }
}

pub(crate) fn journal_failure(error: Error, cause: &rusqlite::Error) -> Error {
    let rusqlite::Error::SqliteFailure(result, message) = cause else { return error };
    let Some((kind, code)) = StorageCode::classify_local_journal(result.extended_code) else { return error };
    error
        .with_class(FailureClass::Io { kind, code: Some(code) })
        .attach_storage_detail(message.clone().unwrap_or_else(|| result.to_string()), None)
}

// The delivery lane still calls this spelling until its journal adapters are converted.
pub(crate) use journal_failure as sqlite_failure;

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::error::local_operation_error_detail;
    use culprit_model::error_detail::DeliveryProblem;
    use culprit_model::locate_error;
    use rusqlite::{Error as SqliteError, ffi, types::Type};

    #[test]
    fn sqlite_classes_use_typed_codes_and_distinguish_a_moved_database() {
        use IoFailure::{Corrupt, Full, NotFound, Other, Permission};
        for (code, expected) in [
            (ffi::SQLITE_PERM, Some(Permission)),
            (ffi::SQLITE_READONLY, Some(Permission)),
            (ffi::SQLITE_READONLY_DIRECTORY, Some(Permission)),
            (ffi::SQLITE_READONLY_DBMOVED, Some(Other)),
            (ffi::SQLITE_FULL, Some(Full)),
            (ffi::SQLITE_CORRUPT, Some(Corrupt)),
            (ffi::SQLITE_CORRUPT_INDEX, Some(Corrupt)),
            (ffi::SQLITE_NOTADB, Some(Corrupt)),
            (ffi::SQLITE_CANTOPEN, Some(Other)),
            (ffi::SQLITE_CANTOPEN_SYMLINK, Some(Other)),
            (ffi::SQLITE_BUSY, Some(Other)),
            (ffi::SQLITE_BUSY_TIMEOUT, Some(Other)),
            (ffi::SQLITE_LOCKED_SHAREDCACHE, Some(Other)),
            (ffi::SQLITE_IOERR_WRITE, Some(Other)),
            (ffi::SQLITE_IOERR_DELETE_NOENT, Some(NotFound)),
            (ffi::SQLITE_IOERR_AUTH, Some(Permission)),
            (ffi::SQLITE_IOERR_CORRUPTFS, Some(Corrupt)),
            (ffi::SQLITE_PROTOCOL, Some(Other)),
            (ffi::SQLITE_NOLFS, Some(Other)),
            (ffi::SQLITE_NOTFOUND, None),
            (ffi::SQLITE_MISUSE, None),
            (ffi::SQLITE_CONSTRAINT_UNIQUE, None),
        ] {
            let cause = SqliteError::SqliteFailure(ffi::Error::new(code), Some("native canary".into()));
            let error = journal_failure(locate_error!(DeliveryProblem::Storage.error()), &cause);
            let class = error.diagnostic().unwrap().class;
            assert_eq!(
                class.map(|class| match class {
                    FailureClass::Io { kind, code: Some(code) } => (kind, code.namespace(), code.number()),
                    class => panic!("expected a storage code, got {class:?}"),
                }),
                expected.map(|kind| (kind, "sqlite", code)),
                "SQLite code {code}",
            );
            assert_eq!(
                local_operation_error_detail(&error).is_some_and(|text| text.contains("native canary")),
                class.is_some()
            );
        }

        let cause = SqliteError::InvalidColumnType(0, "test_column".into(), Type::Text);
        let error = journal_failure(locate_error!(DeliveryProblem::Storage.error()), &cause);
        assert_eq!(error.diagnostic().unwrap().class, None);
        assert!(local_operation_error_detail(&error).is_none());
    }

    #[test]
    fn a_missing_sqlite_parent_and_a_held_write_lock_report_real_other_codes() {
        let directory = tempfile::tempdir().unwrap();
        let missing = directory.path().join("missing").join("store.sqlite3");
        let cannot_open = rusqlite::Connection::open(missing).unwrap_err();
        let path = directory.path().join("store.sqlite3");
        let owner = rusqlite::Connection::open(&path).unwrap();
        owner.execute_batch("CREATE TABLE fixture (value INTEGER)").unwrap();
        let contender = rusqlite::Connection::open(&path).unwrap();
        contender.busy_timeout(std::time::Duration::ZERO).unwrap();
        owner.execute_batch("BEGIN EXCLUSIVE").unwrap();
        let busy = contender.execute("INSERT INTO fixture VALUES (1)", []).unwrap_err();
        for (cause, expected) in [(cannot_open, ffi::SQLITE_CANTOPEN), (busy, ffi::SQLITE_BUSY)] {
            let SqliteError::SqliteFailure(code, Some(sentence)) = &cause else { panic!("{cause:?}") };
            assert_eq!(code.extended_code, expected);
            let error = journal_failure(locate_error!(DeliveryProblem::Storage.error()), &cause);
            let Some(FailureClass::Io { kind: IoFailure::Other, code: Some(code) }) = error.diagnostic().unwrap().class
            else {
                panic!("missing storage diagnostic for result {expected}");
            };
            assert_eq!((code.namespace(), code.number()), ("sqlite", expected));
            assert!(local_operation_error_detail(&error).unwrap().contains(sentence));
        }
    }

    #[test]
    fn native_full_volume_codes_survive_classification_and_keep_the_path_local() {
        #[cfg(unix)]
        const DISK_FULL: i32 = 28; // ENOSPC
        #[cfg(windows)]
        const DISK_FULL: i32 = 112; // ERROR_DISK_FULL
        let cause = std::io::Error::from_raw_os_error(DISK_FULL);
        let path = Path::new("temporary/private-full-path-canary/outbox");
        let error = io_failure_at(locate_error!(DeliveryProblem::Storage.error()), &cause, path);

        assert_eq!(
            error.diagnostic().unwrap().class,
            Some(FailureClass::Io { kind: IoFailure::Full, code: Some(StorageCode::Os(DISK_FULL)) })
        );
        let local = local_operation_error_detail(&error).unwrap();
        assert!(local.contains(&cause.to_string()));
        assert!(local.contains(path.to_str().unwrap()));
        assert!(!serde_json::to_string(&error).unwrap().contains("private-full-path-canary"));
    }

    #[test]
    fn regular_file_shape_and_filesystem_failures_have_distinct_diagnostics() {
        let directory = tempfile::tempdir().unwrap();
        let error = || locate_error!(DeliveryProblem::Storage.error());
        let wrong_shape = crate::durable_fs::regular_file(directory.path()).unwrap_err();
        let missing = crate::durable_fs::regular_file(&directory.path().join("missing")).unwrap_err();

        let wrong_shape = io_failure(error(), &wrong_shape);
        assert_eq!(wrong_shape.diagnostic().unwrap().class, None);
        assert!(local_operation_error_detail(&wrong_shape).is_none());
        assert_eq!(
            io_failure(error(), &missing).diagnostic().unwrap().class,
            Some(FailureClass::Io { kind: IoFailure::NotFound, code: missing.raw_os_error().map(StorageCode::Os) })
        );
    }
}

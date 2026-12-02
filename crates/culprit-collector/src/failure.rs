use culprit_core::{
    Error,
    error::{FailureClass, IoFailure},
};

pub(crate) fn io_failure(error: Error, cause: &std::io::Error) -> Error {
    // Filesystem helpers can also reject inputs with a synthetic error, such as a non-regular file.
    if cause.raw_os_error().is_none() {
        return error;
    }
    error.with_class(FailureClass::Io(IoFailure::from(cause.kind())))
}

pub(crate) fn ownership_failure(error: Error, cause: &crate::durable_fs::OwnershipError) -> Error {
    match cause {
        crate::durable_fs::OwnershipError::Io(io) => io_failure(error, io),
        _ => error,
    }
}

pub(crate) fn sqlite_failure(error: Error, cause: &rusqlite::Error) -> Error {
    use rusqlite::{ErrorCode, ffi::SQLITE_READONLY_DBMOVED};

    let rusqlite::Error::SqliteFailure(code, _) = cause else { return error };
    if code.extended_code == SQLITE_READONLY_DBMOVED {
        return error;
    }
    let kind = match code.code {
        ErrorCode::PermissionDenied | ErrorCode::ReadOnly => IoFailure::Permission,
        ErrorCode::DiskFull => IoFailure::Full,
        ErrorCode::DatabaseCorrupt | ErrorCode::NotADatabase => IoFailure::Corrupt,
        // CANTOPEN has several causes. SQLITE_NOTFOUND describes an unknown file-control opcode.
        _ => return error,
    };
    error.with_class(FailureClass::Io(kind))
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_core::{locate_error, telemetry::DeliveryProblem};
    use rusqlite::{Error as SqliteError, ffi, types::Type};

    #[test]
    fn sqlite_classes_use_typed_codes_and_distinguish_a_moved_database() {
        for (code, expected) in [
            (ffi::SQLITE_PERM, Some(IoFailure::Permission)),
            (ffi::SQLITE_READONLY, Some(IoFailure::Permission)),
            (ffi::SQLITE_READONLY_DIRECTORY, Some(IoFailure::Permission)),
            (ffi::SQLITE_READONLY_DBMOVED, None),
            (ffi::SQLITE_FULL, Some(IoFailure::Full)),
            (ffi::SQLITE_CORRUPT, Some(IoFailure::Corrupt)),
            (ffi::SQLITE_CORRUPT_INDEX, Some(IoFailure::Corrupt)),
            (ffi::SQLITE_NOTADB, Some(IoFailure::Corrupt)),
            (ffi::SQLITE_CANTOPEN, None),
            (ffi::SQLITE_NOTFOUND, None),
        ] {
            let cause = SqliteError::SqliteFailure(ffi::Error::new(code), Some("native canary".into()));
            let error = sqlite_failure(locate_error!(DeliveryProblem::Storage.error()), &cause);
            assert_eq!(error.diagnostic().unwrap().class, expected.map(FailureClass::Io), "SQLite code {code}");
        }

        let cause = SqliteError::InvalidColumnType(0, "test_column".into(), Type::Text);
        let error = sqlite_failure(locate_error!(DeliveryProblem::Storage.error()), &cause);
        assert_eq!(error.diagnostic().unwrap().class, None);
    }

    #[test]
    fn regular_file_shape_and_filesystem_failures_have_distinct_diagnostics() {
        let directory = tempfile::tempdir().unwrap();
        let error = || locate_error!(DeliveryProblem::Storage.error());
        let wrong_shape = crate::durable_fs::regular_file(directory.path()).unwrap_err();
        let missing = crate::durable_fs::regular_file(&directory.path().join("missing")).unwrap_err();

        assert_eq!(io_failure(error(), &wrong_shape).diagnostic().unwrap().class, None);
        assert_eq!(
            io_failure(error(), &missing).diagnostic().unwrap().class,
            Some(FailureClass::Io(IoFailure::NotFound))
        );
    }
}

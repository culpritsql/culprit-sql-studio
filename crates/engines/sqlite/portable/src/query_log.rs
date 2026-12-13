//! Match the application log's status against the native result-code families.
use culprit_model::profile::QueryLogStatus;

pub(crate) fn status(code: &str) -> QueryLogStatus {
    let name = match code {
        "SQLITE_OK" => return QueryLogStatus::Success,
        "SQLITE_BUSY" | "5" => "SQLITE_BUSY",
        "SQLITE_LOCKED" | "6" => "SQLITE_LOCKED",
        "SQLITE_BUSY_SNAPSHOT" | "517" => "SQLITE_BUSY_SNAPSHOT",
        "SQLITE_CONSTRAINT" | "19" => "SQLITE_CONSTRAINT",
        "SQLITE_FULL" | "13" => "SQLITE_FULL",
        "SQLITE_READONLY" | "8" => "SQLITE_READONLY",
        // Keep the native allocation failures distinct before reducing extended I/O error families.
        // https://www.sqlite.org/rescode.html#nomem
        "SQLITE_NOMEM" | "7" => "SQLITE_NOMEM",
        "SQLITE_IOERR_NOMEM" | "3082" => "SQLITE_IOERR_NOMEM",
        "SQLITE_IOERR" | "10" => "SQLITE_IOERR",
        "SQLITE_CORRUPT" | "11" => "SQLITE_CORRUPT",
        c if c.contains("SQLITE_CONSTRAINT") => "SQLITE_CONSTRAINT",
        c if c.contains("SQLITE_READONLY") => "SQLITE_READONLY",
        c if c.contains("SQLITE_IOERR") => "SQLITE_IOERR",
        c if c.contains("SQLITE_BUSY_SNAPSHOT") => "SQLITE_BUSY_SNAPSHOT",
        c if c.contains("SQLITE_BUSY") || c.contains("DATABASE IS LOCKED") => "SQLITE_BUSY",
        c if c.contains("SQLITE_LOCKED") => "SQLITE_LOCKED",
        c if c.contains("SQLITE_FULL") => "SQLITE_FULL",
        c if c.contains("SQLITE_CORRUPT") => "SQLITE_CORRUPT",
        _ => return extended_status(code),
    };
    QueryLogStatus::Failure(name)
}

fn extended_status(code: &str) -> QueryLogStatus {
    let Ok(value) = code.parse::<i32>() else {
        return QueryLogStatus::Unknown;
    };
    if value <= 255 {
        return QueryLogStatus::Unknown;
    }
    let name = match value & 255 {
        5 => "SQLITE_BUSY",
        6 => "SQLITE_LOCKED",
        7 => "SQLITE_NOMEM",
        19 => "SQLITE_CONSTRAINT",
        8 => "SQLITE_READONLY",
        10 => "SQLITE_IOERR",
        11 => "SQLITE_CORRUPT",
        _ => return QueryLogStatus::Unknown,
    };
    QueryLogStatus::Failure(name)
}

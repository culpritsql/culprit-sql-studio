use chrono::{DateTime, NaiveDateTime, Utc};
use serde::{Deserialize, Deserializer, Serialize};
use std::io::ErrorKind;
use ts_rs::TS;

/// A safe I/O cause. The original error and its path stay with the caller.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate, generic_id)]
pub enum IoFailure {
    NotFound,
    Permission,
    Full,
    Corrupt,
    Other,
}

impl From<ErrorKind> for IoFailure {
    fn from(kind: ErrorKind) -> Self {
        match kind {
            ErrorKind::NotFound => Self::NotFound,
            ErrorKind::PermissionDenied | ErrorKind::ReadOnlyFilesystem => Self::Permission,
            ErrorKind::StorageFull | ErrorKind::QuotaExceeded => Self::Full,
            ErrorKind::InvalidData | ErrorKind::UnexpectedEof => Self::Corrupt,
            _ => Self::Other,
        }
    }
}

impl IoFailure {
    /// Classify a storage result from SQLite's public result-code table (sqlite3.h).
    pub fn from_sqlite_code(code: i32) -> Option<Self> {
        const PERM: i32 = 3;
        const BUSY: i32 = 5;
        const LOCKED: i32 = 6;
        const READONLY: i32 = 8;
        const IOERR: i32 = 10;
        const CORRUPT: i32 = 11;
        const FULL: i32 = 13;
        const CANTOPEN: i32 = 14;
        const PROTOCOL: i32 = 15;
        const NOLFS: i32 = 22;
        const NOTADB: i32 = 26;
        const READONLY_DBMOVED: i32 = 4;
        const IOERR_DELETE_NOENT: i32 = 23;
        const IOERR_AUTH: i32 = 28;
        const IOERR_DATA: i32 = 32;
        const IOERR_CORRUPTFS: i32 = 33;

        // The low byte is the primary code. Only published extensions of these storage families qualify.
        match (code & 0xff, code >> 8) {
            (PERM, 0) | (READONLY, 0..=3 | 5..=6) | (IOERR, IOERR_AUTH) => Some(Self::Permission),
            (FULL, 0) => Some(Self::Full),
            (CORRUPT, 0..=3) | (NOTADB, 0) | (IOERR, IOERR_DATA | IOERR_CORRUPTFS) => Some(Self::Corrupt),
            (IOERR, IOERR_DELETE_NOENT) => Some(Self::NotFound),
            (BUSY, 0..=3)
            | (LOCKED, 0..=2)
            | (READONLY, READONLY_DBMOVED)
            | (IOERR, 0..=36)
            | (CANTOPEN, 0..=6)
            | (PROTOCOL | NOLFS, 0) => Some(Self::Other),
            _ => None,
        }
    }
}

/// A numeric storage error code. OS and SQLite codes belong to independent namespaces.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate, generic_id)]
pub enum StorageCode {
    Os(i32),
    Sqlite(i32),
}

impl std::fmt::Display for StorageCode {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Os(code) => write!(formatter, "os.{code}"),
            Self::Sqlite(code) => write!(formatter, "sqlite.{code}"),
        }
    }
}

fn deserialize_storage_failure<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<(IoFailure, Option<StorageCode>), D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum ReportedCode {
        Valid(StorageCode),
        Unknown(serde::de::IgnoredAny),
    }

    #[derive(Deserialize)]
    struct Wire {
        kind: IoFailure,
        code: Option<ReportedCode>,
    }

    let Wire { kind, code } = Wire::deserialize(deserializer)?;
    let code = match code {
        // OS result numbers differ by platform. An event can come from another machine.
        Some(ReportedCode::Valid(code @ StorageCode::Os(number))) if number > 0 => Some(code),
        Some(ReportedCode::Valid(code @ StorageCode::Sqlite(number)))
            if IoFailure::from_sqlite_code(number) == Some(kind) =>
        {
            Some(code)
        }
        _ => None,
    };
    Ok((kind, code))
}

/// A safe HTTP response class. The status text, headers and body are never retained.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate, generic_id)]
pub enum HttpFailure {
    Authentication,
    Throttled {
        #[serde(default, deserialize_with = "deserialize_retry_delay")]
        #[ts(type = "number | null")]
        retry_after_seconds: Option<u32>,
    },
    Server,
    Other,
}

impl HttpFailure {
    /// Maximum retained HTTP retry delay. Retry policy applies its own limits.
    pub const MAX_RETRY_AFTER_SECONDS: u32 = 24 * 60 * 60;

    /// Capture Retry-After at the point where the transport observes the reply headers.
    pub fn from_headers(status: u16, retry_after: Option<&str>) -> Self {
        Self::classify(status, retry_after, Utc::now())
    }

    /// Classify a status when the transport has no header information.
    pub fn from_status(status: u16) -> Self {
        match status {
            401 | 403 => Self::Authentication,
            429 => Self::Throttled { retry_after_seconds: None },
            500..=599 => Self::Server,
            _ => Self::Other,
        }
    }

    /// Retain the class and delay at header receipt. The adapter owns the success check.
    pub fn classify(status: u16, retry_after: Option<&str>, received_at: DateTime<Utc>) -> Self {
        match Self::from_status(status) {
            Self::Throttled { .. } => Self::Throttled {
                retry_after_seconds: retry_after.and_then(|value| Self::parse_retry_after(value, received_at)),
            },
            class => class,
        }
    }

    /// Parse a Retry-After observation separately from an adapter's status policy.
    pub fn parse_retry_after(value: &str, received_at: DateTime<Utc>) -> Option<u32> {
        retry_delay(value.trim_matches([' ', '\t']), received_at)
    }

    /// Convert a retry deadline to a bounded delay, rounding a partial second up.
    pub fn retry_delay_until(deadline: DateTime<Utc>, received_at: DateTime<Utc>) -> u32 {
        let remaining = deadline.signed_duration_since(received_at);
        let whole = remaining.num_seconds().max(0) + i64::from(remaining.subsec_nanos() > 0);
        whole.min(i64::from(Self::MAX_RETRY_AFTER_SECONDS)) as u32
    }
}

const IMF_FIXDATE: &str = "%a, %d %b %Y %H:%M:%S GMT";

fn deserialize_retry_delay<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<u32>, D::Error> {
    let seconds = Option::<u64>::deserialize(deserializer)?;
    Ok(seconds.map(|seconds| seconds.min(u64::from(HttpFailure::MAX_RETRY_AFTER_SECONDS)) as u32))
}

fn retry_delay(value: &str, received_at: DateTime<Utc>) -> Option<u32> {
    if !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Some(value.bytes().fold(0u32, |seconds, byte| {
            (seconds * 10 + u32::from(byte - b'0')).min(HttpFailure::MAX_RETRY_AFTER_SECONDS)
        }));
    }
    // Chrono parses the calendar. The round trip enforces HTTP's fixed padding, capitalization and GMT zone.
    let deadline = NaiveDateTime::parse_from_str(value, IMF_FIXDATE).ok()?;
    if value.len() != 29 || deadline.format(IMF_FIXDATE).to_string() != value {
        return None;
    }
    Some(HttpFailure::retry_delay_until(deadline.and_utc(), received_at))
}

/// The class a database provider can establish from its native code or typed driver failure.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate, generic_id)]
pub enum DatabaseFailure {
    Permission,
    MissingObject,
    Timeout,
    Cancelled,
    Contention,
    Syntax,
    Unavailable,
    Other,
}

impl DatabaseFailure {
    pub(super) fn message(self) -> crate::i18n::Message {
        match self {
            Self::Permission => crate::message!("common.error.database.permission"),
            Self::MissingObject => crate::message!("common.error.database.missing_object"),
            Self::Timeout => crate::message!("common.error.database.timeout"),
            Self::Cancelled => crate::message!("common.error.database.cancelled"),
            Self::Contention => crate::message!("common.error.database.contention"),
            Self::Syntax => crate::message!("common.error.database.syntax"),
            Self::Unavailable => crate::message!("common.error.database.unavailable"),
            Self::Other => crate::message!("common.error.database.other"),
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Permission => "database.permission",
            Self::MissingObject => "database.missing-object",
            Self::Timeout => "database.timeout",
            Self::Cancelled => "database.cancelled",
            Self::Contention => "database.contention",
            Self::Syntax => "database.syntax",
            Self::Unavailable => "database.unavailable",
            Self::Other => "database.other",
        }
    }
}

/// A validated server code. SQLSTATE and numeric codes stay distinct even when a SQLSTATE uses only digits.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(untagged)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate, generic_id)]
pub enum DatabaseCode {
    #[non_exhaustive]
    SqlState(#[serde(with = "sql_state")] [u8; 5]),
    Number(u32),
}

impl DatabaseCode {
    pub fn sql_state(code: &str) -> Option<Self> {
        sql_state::validate(code).map(Self::SqlState)
    }
}

impl std::fmt::Display for DatabaseCode {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SqlState(bytes) => formatter.write_str(sql_state::as_text(bytes)),
            Self::Number(number) => std::fmt::Display::fmt(number, formatter),
        }
    }
}

mod sql_state {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    pub(super) fn validate(code: &str) -> Option<[u8; 5]> {
        let bytes = <[u8; 5]>::try_from(code.as_bytes()).ok()?;
        bytes.iter().all(|byte| byte.is_ascii_digit() || byte.is_ascii_uppercase()).then_some(bytes)
    }

    pub(super) fn as_text(bytes: &[u8; 5]) -> &str {
        std::str::from_utf8(bytes).expect("SQLSTATE contains only ASCII digits and capital letters")
    }

    pub(super) fn serialize<S: Serializer>(bytes: &[u8; 5], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(as_text(bytes))
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u8; 5], D::Error> {
        validate(&String::deserialize(deserializer)?).ok_or_else(|| D::Error::custom("invalid SQLSTATE"))
    }
}

/// A machine-readable cause independent of the error's business detail and prose.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate, generic_id)]
pub enum FailureClass {
    #[serde(deserialize_with = "deserialize_storage_failure")]
    Io {
        kind: IoFailure,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        code: Option<StorageCode>,
    },
    Http(HttpFailure),
    Database {
        kind: DatabaseFailure,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(type = "string | number", optional)]
        code: Option<DatabaseCode>,
    },
}

impl FailureClass {
    pub fn storage_code(self) -> Option<StorageCode> {
        match self {
            Self::Io { code, .. } => code,
            _ => None,
        }
    }

    /// A fixed label for health metrics. Retry durations stay out of metric labels.
    pub fn label(self) -> &'static str {
        match self {
            Self::Io { kind: IoFailure::NotFound, .. } => "io.not-found",
            Self::Io { kind: IoFailure::Permission, .. } => "io.permission",
            Self::Io { kind: IoFailure::Full, .. } => "io.full",
            Self::Io { kind: IoFailure::Corrupt, .. } => "io.corrupt",
            Self::Io { kind: IoFailure::Other, .. } => "io.other",
            Self::Http(HttpFailure::Authentication) => "http.authentication",
            Self::Http(HttpFailure::Throttled { .. }) => "http.throttled",
            Self::Http(HttpFailure::Server) => "http.server",
            Self::Http(HttpFailure::Other) => "http.other",
            Self::Database { kind, .. } => kind.label(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn database_codes_distinguish_numeric_codes_from_sqlstates_and_validate_sqlstate_shape() {
        let state = DatabaseCode::sql_state("57014").unwrap();
        let number = DatabaseCode::Number(57_014);
        for (code, wire) in [(state, serde_json::json!("57014")), (number, serde_json::json!(57_014))] {
            assert_eq!(serde_json::to_value(code).unwrap(), wire);
            assert_eq!(serde_json::from_value::<DatabaseCode>(wire).unwrap(), code);
        }
        for invalid in ["short!", "a2345", "1234", "A2 45", "PRIVATE"] {
            assert!(DatabaseCode::sql_state(invalid).is_none());
            assert!(serde_json::from_value::<DatabaseCode>(serde_json::json!(invalid)).is_err());
        }
    }

    #[test]
    fn io_classification_keeps_only_the_kind() {
        for (kind, expected) in [
            (ErrorKind::NotFound, IoFailure::NotFound),
            (ErrorKind::PermissionDenied, IoFailure::Permission),
            (ErrorKind::ReadOnlyFilesystem, IoFailure::Permission),
            (ErrorKind::StorageFull, IoFailure::Full),
            (ErrorKind::QuotaExceeded, IoFailure::Full),
            (ErrorKind::InvalidData, IoFailure::Corrupt),
            (ErrorKind::UnexpectedEof, IoFailure::Corrupt),
            (ErrorKind::BrokenPipe, IoFailure::Other),
        ] {
            let error = std::io::Error::new(kind, "private path canary");
            assert_eq!(IoFailure::from(error.kind()), expected);
        }
    }

    #[test]
    fn storage_codes_round_trip_by_namespace_and_malformed_codes_leave_the_kind_intact() {
        use serde_json::json;
        for (kind, code, wire) in [
            (IoFailure::Other, StorageCode::Os(13), json!({"os": 13})),
            (IoFailure::Full, StorageCode::Sqlite(13), json!({"sqlite": 13})),
            (IoFailure::Other, StorageCode::Sqlite(1032), json!({"sqlite": 1032})),
        ] {
            let class = FailureClass::Io { kind, code: Some(code) };
            let wire = json!({"io": {"kind": kind, "code": wire}});
            assert_eq!(serde_json::to_value(class).unwrap(), wire);
            assert_eq!(serde_json::from_value::<FailureClass>(wire).unwrap(), class);
        }
        for code in [
            json!(null),
            json!(13),
            json!({"unknown": 13}),
            json!({"os": "private-path-canary"}),
            json!({"os": 13.0}),
            json!({"os": 0}),
            json!({"os": i32::MIN}),
            json!({"os": i64::from(i32::MAX) + 1}),
            json!({"sqlite": -1}),
            json!({"sqlite": i64::from(i32::MAX) + 1}),
            json!({"os": 13, "sqlite": 13}),
        ] {
            let decoded: crate::error::ErrorDiagnostic =
                serde_json::from_value(json!({"class": {"io": {"kind": "other", "code": code}}})).unwrap();
            assert_eq!(decoded.class, Some(FailureClass::Io { kind: IoFailure::Other, code: None }));
        }
    }

    #[test]
    fn incoming_sqlite_codes_must_name_a_storage_error_of_the_reported_kind() {
        use serde_json::json;
        for (code, kind) in [
            (0, IoFailure::Full),
            (100, IoFailure::Full),
            (101, IoFailure::Full),
            (i32::MAX, IoFailure::Full),
            (37 << 8 | 10, IoFailure::Other), // Unknown IOERR extension.
            (1 << 8 | 13, IoFailure::Full),   // FULL has no extensions.
            (2067, IoFailure::Full),          // CONSTRAINT_UNIQUE.
            (2067, IoFailure::Other),
            (11, IoFailure::Full),
            (14, IoFailure::NotFound),     // CANTOPEN has several causes.
            (1032, IoFailure::Permission), // READONLY_DBMOVED is Other.
        ] {
            let decoded: crate::error::ErrorDiagnostic =
                serde_json::from_value(json!({"class": {"io": {"kind": kind, "code": {"sqlite": code}}}})).unwrap();
            assert_eq!(decoded.class, Some(FailureClass::Io { kind, code: None }), "SQLite code {code}");
        }
    }

    #[test]
    fn wire_retry_delays_are_capped_before_becoming_diagnostics() {
        for (fields, expected) in [
            (serde_json::json!({}), None),
            (serde_json::json!({"retry_after_seconds": null}), None),
            (serde_json::json!({"retry_after_seconds": 0}), Some(0)),
            (serde_json::json!({"retry_after_seconds": 23}), Some(23)),
            (serde_json::json!({"retry_after_seconds": 4_000_000_000u64}), Some(86_400)),
            (serde_json::json!({"retry_after_seconds": u64::MAX}), Some(86_400)),
        ] {
            let mut http = fields;
            http["kind"] = "throttled".into();
            let diagnostic: crate::error::ErrorDiagnostic =
                serde_json::from_value(serde_json::json!({"class": {"http": http}})).unwrap();
            assert_eq!(
                diagnostic.class,
                Some(FailureClass::Http(HttpFailure::Throttled { retry_after_seconds: expected }))
            );
        }
    }

    #[test]
    fn http_classifies_status_and_only_keeps_a_parsed_retry_delay() {
        let now = "1994-11-06T08:49:30.500Z".parse().unwrap();
        for (status, header, expected) in [
            (401, Some("23"), HttpFailure::Authentication),
            (403, None, HttpFailure::Authentication),
            (500, None, HttpFailure::Server),
            (599, None, HttpFailure::Server),
            (404, None, HttpFailure::Other),
            (429, Some(" 23 "), HttpFailure::Throttled { retry_after_seconds: Some(23) }),
            (429, Some("Sun, 06 Nov 1994 08:49:37 GMT"), HttpFailure::Throttled { retry_after_seconds: Some(7) }),
            (429, Some("Sun, 06 Nov 1994 08:49:20 GMT"), HttpFailure::Throttled { retry_after_seconds: Some(0) }),
            (429, None, HttpFailure::Throttled { retry_after_seconds: None }),
            (429, Some("private header canary"), HttpFailure::Throttled { retry_after_seconds: None }),
            (429, Some("+3"), HttpFailure::Throttled { retry_after_seconds: None }),
            (429, Some("Sun, 06 Nov 1994 08:49:37 +0000"), HttpFailure::Throttled { retry_after_seconds: None }),
            (429, Some("Sunday, 06-Nov-94 08:49:37 GMT"), HttpFailure::Throttled { retry_after_seconds: None }),
            (429, Some("Sun Nov  6 08:49:37 1994"), HttpFailure::Throttled { retry_after_seconds: None }),
            (429, Some("Mon, 07 Nov 1994 08:49:37 GMT"), HttpFailure::Throttled { retry_after_seconds: Some(86_400) }),
            (429, Some("18446744073709551616"), HttpFailure::Throttled { retry_after_seconds: Some(86_400) }),
        ] {
            assert_eq!(HttpFailure::classify(status, header, now), expected);
        }
    }
}

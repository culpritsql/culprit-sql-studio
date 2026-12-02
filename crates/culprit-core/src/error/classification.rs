use chrono::{DateTime, NaiveDateTime, Utc};
use serde::{Deserialize, Deserializer, Serialize};
use std::io::ErrorKind;
use ts_rs::TS;

/// A safe I/O cause. The original error and its path stay with the caller.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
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

/// A safe HTTP response class. The status text, headers and body are never retained.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case")]
#[ts(export)]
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
pub enum FailureClass {
    Io(IoFailure),
    Http(HttpFailure),
    Database {
        kind: DatabaseFailure,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(type = "string | number", optional)]
        code: Option<DatabaseCode>,
    },
}

impl FailureClass {
    /// A fixed label for health metrics. Retry durations stay out of metric labels.
    pub fn label(self) -> &'static str {
        match self {
            Self::Io(IoFailure::NotFound) => "io.not-found",
            Self::Io(IoFailure::Permission) => "io.permission",
            Self::Io(IoFailure::Full) => "io.full",
            Self::Io(IoFailure::Corrupt) => "io.corrupt",
            Self::Io(IoFailure::Other) => "io.other",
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

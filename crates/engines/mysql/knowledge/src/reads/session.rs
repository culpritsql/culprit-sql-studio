//! The MySQL session contract preserves database values without exposing a wire library.
use culprit_model::{Result, limits::MAX_RESULT_ROWS as APPLICATION_ROWS};
use std::future::Future;

pub const TAG: &str = "/* culprit */";
pub const VERSION_SQL: &str = "SELECT VERSION() AS version";

/// Session setup and bounded collection use the same native version evidence.
pub fn require_version(value: Option<String>) -> Result<String> {
    value.filter(|version| !version.trim().is_empty()).ok_or_else(invalid_native_row)
}

pub fn read_version(rows: &[Rec]) -> Result<String> {
    let [row] = rows else { return Err(invalid_native_row()) };
    require_version(row.native_text("version")?)
}

mod same_connection;
#[cfg(any(test, feature = "native-test-support"))]
pub mod selected_columns;
pub use same_connection::SameConnection;

/// What an error of one query costs the question that it belongs to.
pub fn missing_reason(error: culprit_model::Error) -> Result<culprit_protocol::activity::MissingReason> {
    use culprit_model::error::{DatabaseFailure as Kind, ErrorCode, FailureClass::Database};
    let failure = error.diagnostic().and_then(|diagnostic| diagnostic.class);
    // The server numbers its answers. Without a number it's the connection that failed, also if that ran out of time.
    if matches!(failure, Some(Database { code: None, .. })) {
        return Err(error);
    }
    culprit_protocol::activity::MissingReason::of(error, |error| {
        let only_this_query = |kind| !matches!(kind, Kind::Timeout | Kind::Cancelled | Kind::Unavailable);
        matches!(failure, Some(Database { kind, .. }) if only_this_query(kind)) && error.code != ErrorCode::AuthFailed
    })
}

/// The variable that each session of Culprit sets for itself. The server shows it to others, also of a session that does
/// nothing, so a scan can say how many connections are Culprit's own. Anybody can set it, so it only counts: no session is
/// left out of an answer because of it.
///
/// The name of the application says the same, but over an encrypted connection the driver announces it too late for the
/// server. This goes away once a release of `mysql_async` has the repair, 41abc52c0575885a704d058b00dde43f7600d102.
pub const OWN_SESSION: &str = "culprit_session";

/// What the driver counts for the setup of a session, before the first statement of a read.
pub const SESSION_SETUP_QUERIES: u32 = 7;
/// The server prepares a statement with bound values, and then it executes it.
pub const QUERIES_WITH_VALUES: u32 = 2;

/// The time that the server gets for one statement of the collector. The client waits a little longer: if the server ends
/// the statement itself, the session goes on and the read can say what it didn't get. If the client has to end it, the
/// session is gone as well.
pub fn statement_limit(budget: &culprit_protocol::CollectionBudget) -> std::time::Duration {
    std::time::Duration::from_millis(u64::from(budget.statement_timeout_ms) * 9 / 10)
}

/// The server itself ended this one statement at its time limit, so the session goes on. A lock that nobody released in
/// time ends a statement as well, but that says nothing about how long the read itself takes.
pub(crate) fn ended_at_time_limit(error: &culprit_model::Error) -> bool {
    use culprit_model::error::{DatabaseCode, FailureClass::Database};
    let class = error.diagnostic().and_then(|diagnostic| diagnostic.class);
    matches!(class, Some(Database { code: Some(DatabaseCode::Number(MYSQL_TIME_LIMIT | MARIADB_TIME_LIMIT)), .. }))
}
/// The error behind a warning, if it's one that ends a statement. Whoever answers with a warning instead has left out rows.
pub(crate) fn error_of_warning(code: u32) -> Option<culprit_model::Error> {
    use culprit_model::error::{DatabaseCode, DatabaseFailure, Error, ErrorCode};
    let (business_code, kind) = match code {
        MYSQL_TIME_LIMIT | MARIADB_TIME_LIMIT | FOUND_LOCKED => (ErrorCode::Timeout, DatabaseFailure::Timeout),
        INTERRUPTED => (ErrorCode::QueryFailed, DatabaseFailure::Cancelled),
        _ => return None,
    };
    Some(Error::database(business_code, kind, Some(DatabaseCode::Number(code))))
}
/// `ER_LOCK_WAIT_TIMEOUT`.
pub(crate) const FOUND_LOCKED: u32 = 1205;
/// `ER_QUERY_INTERRUPTED`.
const INTERRUPTED: u32 = 1317;
/// `ER_QUERY_TIMEOUT` and `ER_STATEMENT_TIMEOUT`.
const MYSQL_TIME_LIMIT: u32 = 3024;
const MARIADB_TIME_LIMIT: u32 = 1969;

/// Only the endpoint identity is required for catalog and workload scope. No driver handles or credentials.
#[derive(Clone, Copy)]
pub struct Target<'a> {
    pub host: &'a str,
    pub port: u16,
    pub database: Option<&'a str>,
}

impl Target<'_> {
    pub fn requested_database(&self) -> Result<&str> {
        self.database.ok_or_else(crate::probe::needs_database_error)
    }
}

/// A scan owns the scope and budget of each read. The driver creates lazy, separately settled sessions.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    Server,
    Database,
}

pub trait SessionHost: Sync + Send {
    type Reader: QueryRead + culprit_protocol::SettledSession;

    fn target(&self) -> Target<'_>;
    fn owner(&self) -> culprit_model::Engine;
    fn flavor(&self) -> super::Flavor;
    fn version(&self) -> Option<&str>;
    /// The shared transport fence stays unconfirmed if any session could not settle.
    fn source_shutdown(&self) -> culprit_protocol::SourceShutdown;
    fn application(self: &std::sync::Arc<Self>, scope: Scope) -> Self::Reader;
    fn bounded(self: &std::sync::Arc<Self>, budget: culprit_protocol::CollectionBudget) -> Self::Reader;
}

pub async fn confirmed_result<T>(reader: &mut impl culprit_protocol::SettledSession, result: Result<T>) -> Result<T> {
    culprit_protocol::confirm_shutdown(reader.settle_session().await, result)
}

/// The host owns the connection, deadlines, cancellation and confirmed shutdown.
pub trait QueryRead: Send {
    /// Only a currently owned original client may supply this process-local acquisition generation.
    fn connection_generation(&self) -> Option<u64>;
    fn read(
        &mut self,
        sql: &str,
        parameters: Vec<Value>,
        row_limit: usize,
    ) -> impl Future<Output = Result<Vec<Rec>>> + Send;
    /// Explains a statement of an application. It's prepared first, so the text can only be one statement. MySQL prepares no
    /// question about the plan of another session: [`Self::read`] sends that.
    fn explain(&mut self, sql: &str) -> impl Future<Output = Result<Option<Rec>>> + Send;
    /// How many queries this reader may still send. One with parameters counts twice, because the server prepares it first.
    fn queries_left(&self) -> u32;
    /// Whether the server refused its own lists because of somebody's statement, and the answers so far came from its other
    /// ones. See `reads::server_lists`.
    fn lists_are_refused(&self) -> bool {
        false
    }
    /// Waits, without a request to the server, until InnoDB makes a new copy of its lists for the next read. `false` if
    /// other reads of this server left no time for that. See `reads::innodb_copy`.
    fn until_innodb_looks_again(&mut self) -> impl Future<Output = Result<bool>> + Send;
}

/// Distinguish exact binary numbers, raw bytes and calendar values before interpreting a field.
#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Null,
    Bytes(Vec<u8>),
    Int(i64),
    UInt(u64),
    Float(f32),
    Double(f64),
    Date(u16, u8, u8, u8, u8, u8, u32),
    Time(bool, u32, u8, u8, u8, u32),
}

impl From<&str> for Value {
    fn from(value: &str) -> Self {
        Self::Bytes(value.as_bytes().to_vec())
    }
}
impl From<&String> for Value {
    fn from(value: &String) -> Self {
        Self::from(value.as_str())
    }
}
impl From<String> for Value {
    fn from(value: String) -> Self {
        Self::Bytes(value.into_bytes())
    }
}
impl From<&[u8]> for Value {
    fn from(value: &[u8]) -> Self {
        Self::Bytes(value.into())
    }
}
impl From<Vec<u8>> for Value {
    fn from(value: Vec<u8>) -> Self {
        Self::Bytes(value)
    }
}
impl<T: Into<Value>> From<Option<T>> for Value {
    fn from(value: Option<T>) -> Self {
        value.map(Into::into).unwrap_or(Self::Null)
    }
}
impl From<u32> for Value {
    fn from(value: u32) -> Self {
        Self::UInt(u64::from(value))
    }
}
impl From<u64> for Value {
    fn from(value: u64) -> Self {
        Self::UInt(value)
    }
}
impl From<i64> for Value {
    fn from(value: i64) -> Self {
        Self::Int(value)
    }
}
impl From<f64> for Value {
    fn from(value: f64) -> Self {
        Self::Double(value)
    }
}

/// One result row with case-insensitive access by column name, tolerant of whatever protocol and type the server used.
pub struct Rec {
    columns: Vec<String>,
    values: Vec<Value>,
    /// The columns of the statement that answered, if a test knows it.
    #[cfg(any(test, feature = "native-test-support"))]
    selected: Option<std::collections::BTreeSet<String>>,
}

impl Rec {
    #[cfg(any(test, feature = "native-test-support"))]
    pub fn with_fields(&self, fields: &[(&str, Value)]) -> Self {
        let mut row =
            Self { columns: self.columns.clone(), values: self.values.clone(), selected: self.selected.clone() };
        for (name, value) in fields {
            if let Some(index) = row.columns.iter().position(|column| column == name) {
                row.values[index] = value.clone();
            } else {
                row.columns.push((*name).into());
                row.values.push(value.clone());
            }
        }
        row
    }
    #[cfg(any(test, feature = "native-test-support"))]
    pub fn from_values(values: Vec<(&str, Value)>) -> Self {
        Self {
            columns: values.iter().map(|(name, _)| name.to_ascii_lowercase()).collect(),
            values: values.into_iter().map(|(_, value)| value).collect(),
            selected: None,
        }
    }

    /// Each column with its value, as a server sends them.
    #[cfg(any(test, feature = "native-test-support"))]
    pub fn cells(&self) -> impl Iterator<Item = (&str, &Value)> {
        self.columns.iter().map(String::as_str).zip(&self.values)
    }

    /// Its values as text. They can be a customer's, so only tests print them.
    #[cfg(any(test, feature = "native-test-support"))]
    pub fn as_text(&self) -> String {
        self.values.iter().filter(|value| !matches!(value, Value::Null)).map(value_text).collect::<Vec<_>>().join(" ")
    }

    /// The row as it arrives if its statement has no parameters: then a server sends numbers as text, too.
    #[cfg(any(test, feature = "native-test-support"))]
    pub fn sent_as_text(mut self) -> Self {
        let numbers = self.values.iter_mut().filter(|value| !matches!(value, Value::Null | Value::Bytes(_)));
        numbers.for_each(|value| *value = value_text(value).into());
        self
    }

    /// A server sends only the columns that a query selects. Commands such as `SHOW` name their columns themselves.
    #[cfg(any(test, feature = "native-test-support"))]
    pub fn selected_by(mut self, sql: &str) -> Self {
        self.selected = selected_columns::of(sql);
        if let Some(selected) = &self.selected {
            let answer = self.columns.into_iter().zip(self.values);
            (self.columns, self.values) = answer.filter(|(name, _)| selected.contains(name)).unzip();
        }
        self
    }

    /// Native metadata and values must be paired and have unambiguous ASCII-insensitive names.
    pub fn from_native(mut columns: Vec<String>, values: Vec<Value>) -> Result<Self> {
        columns.iter_mut().for_each(|column| column.make_ascii_lowercase());
        let row = Self {
            columns,
            values,
            #[cfg(any(test, feature = "native-test-support"))]
            selected: None,
        };
        let names: std::collections::BTreeSet<_> = row.columns.iter().collect();
        if names.len() != row.columns.len() || row.columns.len() != row.values.len() {
            return Err(invalid_native_row());
        }
        Ok(row)
    }

    pub(crate) fn replace(&mut self, name: &str, value: Value) -> Result<()> {
        let index = self.index_of(name).ok_or_else(invalid_native_row)?;
        self.values[index] = value;
        Ok(())
    }

    fn native_value(&self, name: &str) -> Result<Option<&Value>> {
        let index = self.index_of(name).ok_or_else(invalid_native_row)?;
        Ok(self.values.get(index).filter(|value| !matches!(value, Value::Null)))
    }
    fn index_of(&self, name: &str) -> Option<usize> {
        let name = name.to_ascii_lowercase();
        #[cfg(any(test, feature = "native-test-support"))]
        if self.selected.as_ref().is_some_and(|selected| !selected.contains(&name)) {
            selected_columns::note(&name);
        }
        self.columns.iter().position(|column| *column == name)
    }
    pub fn has_column(&self, name: &str) -> bool {
        self.columns.iter().any(|column| column.eq_ignore_ascii_case(name))
    }

    /// Missing columns are malformed; native NULL is unavailable. Never pass exact counters through f64.
    pub fn unsigned(&self, name: &str) -> Result<Option<u64>> {
        match self.native_value(name)? {
            None => Ok(None),
            Some(Value::UInt(value)) => Ok(Some(*value)),
            Some(Value::Int(value)) => u64::try_from(*value).map(Some).map_err(|_| invalid_native_row()),
            Some(Value::Bytes(value)) if !value.is_empty() && value.iter().all(u8::is_ascii_digit) => {
                std::str::from_utf8(value)
                    .ok()
                    .and_then(|value| value.parse().ok())
                    .map(Some)
                    .ok_or_else(invalid_native_row)
            }
            _ => Err(invalid_native_row()),
        }
    }

    /// Native text must be valid UTF-8. Display helpers may be forgiving; exported identities and SQL cannot be.
    pub fn native_text(&self, name: &str) -> Result<Option<String>> {
        match self.native_value(name)? {
            None => Ok(None),
            Some(Value::Bytes(value)) => String::from_utf8(value.clone()).map(Some).map_err(|_| invalid_native_row()),
            _ => Err(invalid_native_row()),
        }
    }

    /// A text of the server around the statements of its sessions. Those can have any bytes, for example the bytes of an
    /// image, and they take nothing from the server's own words.
    pub(crate) fn text_around_statements(&self, name: &str) -> Result<String> {
        let text = self.text_bytes(name).filter(|text| !text.is_empty()).ok_or_else(invalid_native_row)?;
        Ok(String::from_utf8_lossy(text).into_owned())
    }

    /// Optional native diagnostics may be absent, unrecognized, or in another encoding.
    pub fn text_bytes(&self, name: &str) -> Option<&[u8]> {
        let Value::Bytes(bytes) = self.value(name)? else { return None };
        Some(bytes)
    }

    pub fn decoded_value_bytes(&self) -> usize {
        decoded_value_bytes(&self.values)
    }

    fn value(&self, name: &str) -> Option<&Value> {
        let index = self.index_of(name)?;
        self.values.get(index).filter(|v| !matches!(v, Value::Null))
    }

    pub fn text(&self, name: &str) -> Option<String> {
        self.value(name).map(value_text)
    }

    /// The first column, whatever the server named it (`ANALYZE`, `EXPLAIN`).
    pub fn first_text(&self) -> Option<String> {
        self.values.first().filter(|v| !matches!(v, Value::Null)).map(value_text)
    }

    pub fn string(&self, name: &str) -> String {
        self.text(name).unwrap_or_default()
    }

    pub fn number(&self, name: &str) -> Option<f64> {
        match self.value(name)? {
            Value::Int(i) => Some(*i as f64),
            Value::UInt(u) => Some(*u as f64),
            Value::Float(f) => Some(f64::from(*f)),
            Value::Double(d) => Some(*d),
            Value::Bytes(b) => String::from_utf8_lossy(b).trim().parse().ok(),
            _ => None,
        }
    }

    pub fn flag(&self, name: &str) -> bool {
        self.number(name).is_some_and(|n| n != 0.0)
            || self.text(name).is_some_and(|t| matches!(t.to_ascii_uppercase().as_str(), "YES" | "ON" | "TRUE"))
    }
}

impl super::NativeEvidenceRow for Rec {
    fn has_column(&self, field: &str) -> bool {
        self.has_column(field)
    }
    fn unsigned(&self, field: &str) -> Result<Option<u64>> {
        self.unsigned(field)
    }
    fn native_text(&self, field: &str) -> Result<Option<String>> {
        self.native_text(field)
    }
}

impl super::ScanRow for Rec {
    fn text(&self, field: &str) -> Option<String> {
        self.text(field)
    }
    fn first_text(&self) -> Option<String> {
        self.first_text()
    }
    fn number(&self, field: &str) -> Option<f64> {
        self.number(field)
    }
    fn flag(&self, field: &str) -> bool {
        self.flag(field)
    }
    fn string(&self, field: &str) -> String {
        self.string(field)
    }
}

pub fn decoded_value_bytes(values: &[Value]) -> usize {
    values.iter().fold(0usize, |total, value| {
        total.saturating_add(match value {
            Value::Null => 0,
            Value::Bytes(value) => value.len(),
            Value::Int(_) | Value::UInt(_) | Value::Double(_) => 8,
            Value::Float(_) => 4,
            Value::Date(..) => 11,
            Value::Time(..) => 12,
        })
    })
}

fn invalid_native_row() -> culprit_model::Error {
    culprit_protocol::CollectionStop::InvalidPage.error()
}

pub fn value_text(value: &Value) -> String {
    match value {
        Value::Null => String::new(),
        Value::Bytes(b) => String::from_utf8_lossy(b).into_owned(),
        Value::Int(i) => i.to_string(),
        Value::UInt(u) => u.to_string(),
        Value::Float(f) => f.to_string(),
        Value::Double(d) => d.to_string(),
        Value::Date(y, mo, d, h, mi, s, us) => {
            if *us > 0 {
                format!("{y:04}-{mo:02}-{d:02} {h:02}:{mi:02}:{s:02}.{us:06}")
            } else {
                format!("{y:04}-{mo:02}-{d:02} {h:02}:{mi:02}:{s:02}")
            }
        }
        Value::Time(negative, days, h, mi, s, us) => {
            let hours = u32::from(*h) + days * 24;
            let sign = if *negative { "-" } else { "" };
            if *us > 0 {
                format!("{sign}{hours:02}:{mi:02}:{s:02}.{us:06}")
            } else {
                format!("{sign}{hours:02}:{mi:02}:{s:02}")
            }
        }
    }
}

pub async fn query(conn: &mut impl QueryRead, sql: &str) -> Result<Vec<Rec>> {
    conn.read(sql, vec![], APPLICATION_ROWS).await
}
pub async fn query_one(conn: &mut impl QueryRead, sql: &str) -> Result<Option<Rec>> {
    let mut rows = conn.read(sql, vec![], 1).await?;
    Ok(rows.pop())
}

/// EXPLAIN through the binary protocol: a prepared statement can only ever hold one statement, whatever the text says.
pub async fn explain_one(conn: &mut impl QueryRead, sql: &str) -> Result<Option<Rec>> {
    conn.explain(sql).await
}

/// A query with bound parameters (the schema name, mostly), so names are never spliced into SQL.
pub async fn query_with(conn: &mut impl QueryRead, sql: &str, params: Vec<Value>) -> Result<Vec<Rec>> {
    conn.read(sql, params, APPLICATION_ROWS).await
}

impl crate::replication::StatusColumns for Rec {
    fn has_column(&self, name: &str) -> bool {
        self.has_column(name)
    }

    fn text(&self, name: &str) -> Result<Option<String>> {
        self.native_text(name)
    }

    fn unsigned(&self, name: &str) -> Result<Option<u64>> {
        self.unsigned(name)
    }

    fn bytes(&self, name: &str) -> Option<&[u8]> {
        self.text_bytes(name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_numbered_answer_or_a_confirmed_time_limit_is_about_one_query_alone() {
        use culprit_model::{
            Error, ErrorCode,
            error::{DatabaseCode, DatabaseFailure as Kind},
        };
        use culprit_protocol::{CollectionStop, activity::MissingReason};
        let reason = |code, kind, number: Option<u32>| {
            missing_reason(Error::database(code, kind, number.map(DatabaseCode::Number))).ok()
        };
        let refused = |code| Some(MissingReason::Refused { code });
        let failed = ErrorCode::QueryFailed;
        assert_eq!(
            reason(ErrorCode::PermissionDenied, Kind::Permission, Some(1142)),
            refused(ErrorCode::PermissionDenied)
        );
        assert_eq!(reason(failed, Kind::MissingObject, Some(1146)), refused(failed));
        assert_eq!(reason(failed, Kind::Other, Some(1366)), refused(failed));
        assert_eq!(reason(ErrorCode::Timeout, Kind::Timeout, Some(3024)), Some(MissingReason::NotInTime));
        assert_eq!(missing_reason(CollectionStop::TimedOut.error()).unwrap(), MissingReason::NotInTime);

        assert_eq!(reason(ErrorCode::Timeout, Kind::Timeout, None), None, "the connection ran out of time");
        assert_eq!(reason(ErrorCode::ConnectionFailed, Kind::Unavailable, None), None);
        assert_eq!(reason(failed, Kind::Cancelled, Some(1317)), None, "somebody wants the read to stop");
        assert_eq!(reason(failed, Kind::Unavailable, Some(1053)), None, "the server shuts down");
        assert_eq!(reason(ErrorCode::AuthFailed, Kind::Permission, Some(1045)), None);
        assert_eq!(missing_reason(CollectionStop::QueryLimit.error()).unwrap(), MissingReason::LimitReached);
        for stop in [CollectionStop::CancellationUnconfirmed, CollectionStop::SourceChanged] {
            assert_eq!(CollectionStop::from_error(&missing_reason(stop.error()).unwrap_err()), stop);
        }
    }

    #[test]
    fn version_requires_one_nonempty_native_text_value() {
        let version = |value| Rec::from_values(vec![("version", value)]);
        let valid = || version(Value::Bytes(b"10.6-MariaDB".to_vec()));
        assert_eq!(read_version(&[valid()]).unwrap(), "10.6-MariaDB");
        for rows in [
            vec![],
            vec![valid(), valid()],
            vec![version(Value::Null)],
            vec![version(Value::UInt(8))],
            vec![version(Value::Bytes(b" ".to_vec()))],
            vec![version(Value::Bytes(vec![0xff]))],
        ] {
            assert!(read_version(&rows).is_err());
        }
    }

    #[test]
    fn values_render_as_text() {
        assert_eq!(value_text(&Value::Bytes(b"abc".to_vec())), "abc");
        assert_eq!(value_text(&Value::Date(2026, 1, 2, 3, 4, 5, 0)), "2026-01-02 03:04:05");
        assert_eq!(value_text(&Value::Time(false, 1, 2, 3, 4, 0)), "26:03:04");
        assert_eq!(value_text(&Value::UInt(7)), "7");
    }

    #[test]
    fn native_counters_preserve_unsigned_precision_in_both_protocols() {
        let row = Rec::from_values(vec![
            ("binary", Value::UInt(u64::MAX)),
            ("text", Value::Bytes(b"18446744073709551615".to_vec())),
            ("above_js", Value::Bytes(b"9007199254740993".to_vec())),
        ]);
        assert_eq!(row.unsigned("binary").unwrap(), Some(u64::MAX));
        assert_eq!(row.unsigned("text").unwrap(), Some(u64::MAX));
        assert_eq!(row.unsigned("above_js").unwrap(), Some(9_007_199_254_740_993));
    }

    #[test]
    fn native_null_is_distinct_from_missing_malformed_negative_or_rounded_counters() {
        let row = Rec::from_values(vec![("unknown", Value::Null), ("zero", Value::UInt(0))]);
        assert_eq!(row.unsigned("unknown").unwrap(), None);
        assert_eq!(row.unsigned("zero").unwrap(), Some(0));
        assert!(row.unsigned("missing").is_err());
        for value in [
            Value::Int(-1),
            Value::Double(42.0),
            Value::Bytes(b" 42".to_vec()),
            Value::Bytes(b"42.0".to_vec()),
            Value::Bytes(b"18446744073709551616".to_vec()),
        ] {
            assert!(Rec::from_values(vec![("value", value)]).unsigned("value").is_err());
        }
    }

    #[test]
    fn native_text_rejects_corrupt_identities_and_accounts_for_decoded_values() {
        let row = Rec::from_values(vec![
            ("text", Value::Bytes(b"native".to_vec())),
            ("null", Value::Null),
            ("bad", Value::Bytes(vec![0xff])),
            ("counter", Value::UInt(u64::MAX)),
        ]);
        assert_eq!(row.native_text("text").unwrap().as_deref(), Some("native"));
        assert_eq!(row.native_text("null").unwrap(), None);
        assert!(row.native_text("bad").is_err());
        assert!(row.native_text("missing").is_err());
        assert_eq!(row.decoded_value_bytes(), 15);
    }
}

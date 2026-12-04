use culprit_core::{
    Profile, Result,
    limits::{MAX_RESULT_BYTES, MAX_RESULT_ROWS},
    telemetry::CollectionStop,
};
use tokio_postgres::{Client, SimpleQueryMessage, SimpleQueryRow};

use crate::connect::WireClient;
use crate::read::{NativeReadFailure, NativeResult};

/// Appended to every statement Culprit sends, so its own queries can be told apart in pg_stat_statements
/// (which keeps trailing comments but drops leading ones).
pub const TAG: &str = "/* culprit */";

/// Separator used by `string_agg` in catalog queries; it cannot appear in identifiers.
pub const LIST_SEPARATOR: char = '\u{1f}';

/// A row from the simple-query protocol, where every value arrives as text.
#[derive(Clone, Debug)]
pub struct Row {
    columns: Vec<(String, Option<String>)>,
}

impl Row {
    pub fn from_fields(columns: impl IntoIterator<Item = (String, Option<String>)>) -> Self {
        Self { columns: columns.into_iter().collect() }
    }
    pub(crate) fn from_native(row: SimpleQueryRow) -> Self {
        Self::from_fields(
            row.columns()
                .iter()
                .enumerate()
                .map(|(index, column)| (column.name().to_owned(), row.get(index).map(str::to_owned))),
        )
    }
    /// Preserve absent columns separately from native NULL when another PostgreSQL-wire provider decodes a row.
    pub fn value(&self, column: &str) -> Option<Option<&str>> {
        self.columns.iter().find(|(name, _)| name == column).map(|(_, value)| value.as_deref())
    }

    pub fn text(&self, column: &str) -> Option<String> {
        self.value(column).flatten().map(str::to_owned)
    }

    /// Retain exact unsigned native text. NULL is unknown; absent columns and noncanonical values are invalid.
    pub fn unsigned_text(&self, column: &str) -> Result<Option<String>> {
        match self.value(column) {
            Some(Some(value)) => value
                .parse::<u64>()
                .ok()
                .filter(|parsed| parsed.to_string() == value)
                .map(|_| Some(value.to_owned()))
                .ok_or_else(|| CollectionStop::InvalidPage.error()),
            Some(None) => Ok(None),
            None => Err(CollectionStop::InvalidPage.error()),
        }
    }

    pub fn string(&self, column: &str) -> String {
        self.text(column).unwrap_or_default()
    }

    pub fn number(&self, column: &str) -> Option<f64> {
        let value = self.value(column).flatten()?;
        value.trim().parse::<f64>().ok().filter(|v| v.is_finite())
    }

    pub fn flag(&self, column: &str) -> bool {
        matches!(self.value(column).flatten(), Some("t" | "true" | "on" | "1"))
    }

    pub fn list(&self, column: &str) -> Vec<String> {
        self.text(column)
            .map(|v| v.split(LIST_SEPARATOR).filter(|s| !s.is_empty()).map(str::to_string).collect())
            .unwrap_or_default()
    }
}

impl culprit_postgres_family_portable::read_sql::NativeRow for Row {
    fn value(&self, column: &str) -> Option<Option<&str>> {
        Row::value(self, column)
    }
}

/// Low-level simple-query carrier. The production implementation owns wire decoration.
#[async_trait::async_trait]
pub trait SimpleQuery: Sync {
    async fn send(&self, sql: &str) -> std::result::Result<tokio_postgres::SimpleQueryStream, tokio_postgres::Error>;
}

#[async_trait::async_trait]
impl SimpleQuery for WireClient {
    async fn send(&self, sql: &str) -> std::result::Result<tokio_postgres::SimpleQueryStream, tokio_postgres::Error> {
        self.raw.simple_query_raw(&self.policy.sql(sql)).await
    }
}

#[cfg(any(test, feature = "native-test-support"))]
#[async_trait::async_trait]
impl SimpleQuery for Client {
    async fn send(&self, sql: &str) -> std::result::Result<tokio_postgres::SimpleQueryStream, tokio_postgres::Error> {
        self.simple_query_raw(&tagged(sql)).await
    }
}

pub async fn query(client: &impl SimpleQuery, sql: &str) -> Result<Vec<Row>> {
    checked_query(client, sql, culprit_core::limits::MAX_RESULT_ROWS).await
}

pub async fn checked_query(client: &impl SimpleQuery, sql: &str, limit: usize) -> Result<Vec<Row>> {
    let (rows, stopped) = bounded_rows(client, sql, limit).await.map_err(|failure| failure.error)?;
    if let Some(stopped) = stopped {
        return Err(stopped.error());
    }
    Ok(rows)
}

pub async fn checked_query_with_state(client: &impl SimpleQuery, sql: &str, limit: usize) -> NativeResult<Vec<Row>> {
    let (rows, stopped) = bounded_rows(client, sql, limit).await?;
    if let Some(stopped) = stopped {
        return Err(stopped.error().into());
    }
    Ok(rows)
}

/// Retain a bounded prefix of collector rows, draining completion and late errors after retention stops. The caller
/// must record partial coverage when truncated; dropping rows never establishes absence or a complete catalog.
pub async fn query_bounded(client: &impl SimpleQuery, sql: &str, limit: usize) -> Result<(Vec<Row>, bool)> {
    let (rows, stopped) = bounded_rows(client, sql, limit).await.map_err(|failure| failure.error)?;
    Ok((rows, stopped.is_some()))
}

async fn bounded_rows(
    client: &impl SimpleQuery,
    sql: &str,
    limit: usize,
) -> NativeResult<(Vec<Row>, Option<CollectionStop>)> {
    let stream = client.send(sql).await.map_err(NativeReadFailure::from)?;
    retain(stream, limit).await
}

pub(crate) async fn checked_query_decorated(client: &Client, sql: &str, limit: usize) -> Result<Vec<Row>> {
    let stream = client.simple_query_raw(sql).await.map_err(crate::connect::map_error)?;
    let (rows, stopped) = retain(stream, limit).await.map_err(|failure| failure.error)?;
    match stopped {
        Some(stop) => Err(stop.error()),
        None => Ok(rows),
    }
}

async fn retain(
    stream: tokio_postgres::SimpleQueryStream,
    limit: usize,
) -> NativeResult<(Vec<Row>, Option<CollectionStop>)> {
    use futures_util::TryStreamExt;
    tokio::pin!(stream);
    let mut budget = culprit_read::ReadBudget::new(limit.min(MAX_RESULT_ROWS), MAX_RESULT_BYTES);
    let mut rows = Vec::new();
    let mut stopped = None;
    while let Some(message) = stream.try_next().await.map_err(NativeReadFailure::from)? {
        if let SimpleQueryMessage::Row(row) = message {
            if stopped.is_some() {
                continue;
            }
            let bytes = (0..row.len()).fold(0usize, |total, i| total.saturating_add(row.get(i).map_or(0, str::len)));
            if let Err(error) = budget.row_started().and_then(|_| budget.charge_values(bytes)) {
                stopped = Some(CollectionStop::from_error(&error));
                continue;
            }
            rows.push(Row::from_native(row));
        }
    }
    Ok((rows, stopped))
}

pub async fn query_one(client: &impl SimpleQuery, sql: &str) -> Result<Option<Row>> {
    Ok(query(client, sql).await?.into_iter().next())
}

pub fn tagged(sql: &str) -> String {
    decorate(sql, None)
}

pub(crate) fn decorate(sql: &str, suffix: Option<&str>) -> String {
    let body = sql.strip_suffix(TAG).map_or(sql, str::trim_end);
    match suffix {
        Some(suffix) if !body.ends_with(suffix) => format!("{body}\n{suffix} {TAG}"),
        Some(_) => format!("{body} {TAG}"),
        None if sql.ends_with(TAG) => sql.to_owned(),
        None => format!("{body}\n{TAG}"),
    }
}

pub(crate) fn monitoring(sql: &str) -> String {
    format!("{sql}\n/* culprit:monitor */ /* culprit:template:{} */", culprit_core::telemetry::digest(sql.as_bytes()))
}

/// UTC ISO-8601 text for a timestamptz expression, matching the format other providers emit.
pub fn iso(expression: &str) -> String {
    format!("to_char(({expression}) AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')")
}

pub fn quote_ident_for(profile: &Profile, name: &str) -> String {
    if name.is_empty() { profile.grammar().quote_strict(name) } else { profile.dialect().quote(name) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_core::engine_ids;

    #[test]
    fn identifiers_quote_only_when_needed() {
        let roster = culprit_portable_roster::builtin_subset(&[engine_ids::YUGABYTE]).unwrap();
        let postgres = culprit_portable_roster::builtin_roster().require(&engine_ids::POSTGRES).unwrap().spec();
        let ysql = roster.require(&engine_ids::YUGABYTE).unwrap().spec();
        assert_eq!(quote_ident_for(postgres, ""), "\"\"");
        assert_eq!(quote_ident_for(ysql, ""), "\"\"");
        assert_eq!(quote_ident_for(postgres, "order"), r#""order""#);
        assert_eq!(quote_ident_for(postgres, "nonconcurrently"), "nonconcurrently");
        assert_eq!(quote_ident_for(ysql, "nonconcurrently"), r#""nonconcurrently""#);
        assert_eq!(quote_ident_for(postgres, "app_user"), "app_user");
        assert_eq!(quote_ident_for(postgres, "AppUser"), "\"AppUser\"");
        assert_eq!(quote_ident_for(postgres, "we\"ird"), "\"we\"\"ird\"");
    }

    #[test]
    fn exact_unsigned_text_preserves_native_null_and_full_precision_without_accepting_missing_or_malformed_values() {
        for value in ["0", "9007199254740993", "18446744073709551615"] {
            let row = Row::from_fields([("counter".into(), Some(value.into()))]);
            assert_eq!(row.unsigned_text("counter").unwrap().as_deref(), Some(value));
        }
        let row = Row::from_fields([("counter".into(), None)]);
        assert_eq!(row.unsigned_text("counter").unwrap(), None);
        assert!(row.unsigned_text("missing").is_err());
        for value in ["", " 1", "1 ", "+1", "-1", "01", "1.0", "18446744073709551616"] {
            let row = Row::from_fields([("counter".into(), Some(value.into()))]);
            assert!(row.unsigned_text("counter").is_err(), "accepted {value:?}");
        }
    }
}

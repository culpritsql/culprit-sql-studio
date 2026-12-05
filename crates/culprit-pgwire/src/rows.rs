use culprit_model::{Result, error_detail::CollectionStop};
#[cfg(any(test, feature = "native-test-support"))]
use tokio_postgres::Client;
use tokio_postgres::SimpleQueryRow;

use crate::WireClient;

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
    pub fn from_native(row: SimpleQueryRow) -> Self {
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

impl culprit_protocol::NativeRow for Row {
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
        self.simple_query_stream(sql).await
    }
}

#[cfg(any(test, feature = "native-test-support"))]
#[async_trait::async_trait]
impl SimpleQuery for Client {
    async fn send(&self, sql: &str) -> std::result::Result<tokio_postgres::SimpleQueryStream, tokio_postgres::Error> {
        self.simple_query_raw(&tagged(sql)).await
    }
}

pub fn tagged(sql: &str) -> String {
    decorate(sql, None)
}

pub fn decorate(sql: &str, suffix: Option<&str>) -> String {
    let body = sql.strip_suffix(TAG).map_or(sql, str::trim_end);
    match suffix {
        Some(suffix) if !body.ends_with(suffix) => format!("{body}\n{suffix} {TAG}"),
        Some(_) => format!("{body} {TAG}"),
        None if sql.ends_with(TAG) => sql.to_owned(),
        None => format!("{body}\n{TAG}"),
    }
}

pub fn monitoring(sql: &str) -> String {
    format!("{sql}\n/* culprit:monitor */ /* culprit:template:{} */", culprit_model::plan::digest(sql.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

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

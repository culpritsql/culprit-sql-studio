use futures_util::{StreamExt, stream::BoxStream};
use tokio_postgres::{Client, SimpleQueryMessage, SimpleQueryRow};

use crate::WireClient;

/// Appended to every statement Culprit sends, so its own queries can be told apart in pg_stat_statements
/// (which keeps trailing comments but drops leading ones).
pub const TAG: &str = "/* culprit */";

pub use culprit_protocol::text_query::{LIST_SEPARATOR, Row};

pub fn from_native(row: SimpleQueryRow) -> Row {
    Row::from_fields(
        row.columns()
            .iter()
            .enumerate()
            .map(|(index, column)| (column.name().to_owned(), row.get(index).map(str::to_owned))),
    )
}

/// The answer to a simple query, piece by piece.
pub type Messages = BoxStream<'static, std::result::Result<SimpleQueryMessage, tokio_postgres::Error>>;

/// Low-level simple-query carrier. The production implementation owns wire decoration.
#[async_trait::async_trait]
pub trait SimpleQuery: Sync {
    async fn send(&self, sql: &str) -> std::result::Result<Messages, tokio_postgres::Error>;
}

#[async_trait::async_trait]
impl SimpleQuery for WireClient {
    async fn send(&self, sql: &str) -> std::result::Result<Messages, tokio_postgres::Error> {
        self.simple_query_stream(sql).await
    }
}

/// The client of a reader between two of its reads, with the suffix of its owner's statements.
pub struct IdleReader<'a> {
    pub client: &'a Client,
    pub suffix: Option<&'static str>,
}

#[async_trait::async_trait]
impl SimpleQuery for IdleReader<'_> {
    async fn send(&self, sql: &str) -> std::result::Result<Messages, tokio_postgres::Error> {
        self.client.simple_query_raw(&decorate(sql, self.suffix)).await.map(StreamExt::boxed)
    }
}

#[cfg(any(test, feature = "native-test-support"))]
#[async_trait::async_trait]
impl SimpleQuery for Client {
    async fn send(&self, sql: &str) -> std::result::Result<Messages, tokio_postgres::Error> {
        self.simple_query_raw(&tagged(sql)).await.map(StreamExt::boxed)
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

//! A bounded text result over a caller-owned session. The transport handles
//! cancellation and cleanup, and a declaration selects the query and decodes each field.

use crate::CollectionBudget;
use culprit_model::{Result, coverage::UnplacedAnswer, error_detail::CollectionStop};

/// Separator used by `string_agg` in catalog queries; it cannot appear in identifiers.
pub const LIST_SEPARATOR: char = '\u{1f}';

/// Ordered text fields, with SQL NULL kept distinct from a missing column.
#[derive(Clone, Debug)]
pub struct Row {
    columns: Vec<(String, Option<String>)>,
}

impl Row {
    pub fn from_fields(columns: impl IntoIterator<Item = (String, Option<String>)>) -> Self {
        Self { columns: columns.into_iter().collect() }
    }
    /// The columns in the order of the statement.
    #[cfg(any(test, feature = "native-test-support"))]
    pub fn fields(&self) -> impl Iterator<Item = (&str, Option<&str>)> {
        self.columns.iter().map(|(name, value)| (name.as_str(), value.as_deref()))
    }
    /// Preserve absent columns separately from native NULL when another PostgreSQL-wire provider decodes a row.
    pub fn value(&self, column: &str) -> Option<Option<&str>> {
        self.columns.iter().find(|(name, _)| name == column).map(|(_, value)| value.as_deref())
    }

    pub fn text(&self, column: &str) -> Option<String> {
        self.value(column).flatten().map(str::to_owned)
    }

    /// Text by zero-based position for declarations whose native column label can vary.
    pub fn text_at(&self, index: usize) -> Option<String> {
        self.columns.get(index)?.1.clone()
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

impl crate::NativeRow for Row {
    fn value(&self, column: &str) -> Option<Option<&str>> {
        Row::value(self, column)
    }
}

/// A single array argument sent separately from the statement template.
pub enum ArrayParameter {
    Text(Vec<String>),
    Signed(Vec<i64>),
}

#[async_trait::async_trait]
pub trait QueryRead: Send {
    /// A held reader-local transport generation, never a native server/member identity.
    fn connection_generation(&self) -> Option<u64> {
        None
    }
    /// The connection went with the last statement. Its transaction, locks and prepared statements can't be reached any
    /// more, so there is nothing left to clean up.
    fn connection_ended(&self) -> bool {
        false
    }
    /// What the server called its version when this session logged in, in its own words. It costs no statement, but it opens
    /// the session. `None` if a session doesn't keep it.
    async fn server_version(&mut self) -> Result<Option<String>> {
        Ok(None)
    }
    /// While the server waits for other servers, it doesn't look at the limit of its statement. So it can say only after this
    /// time that it has ended one of the next statements, and a session with a clock of its own waits for that. The server's
    /// limit and the total time of the read stay as they are.
    fn server_may_answer_after(&mut self, _most: std::time::Duration) {}
    async fn query(&mut self, sql: &str, row_limit: usize) -> Result<Vec<Row>>;
    async fn batch_execute(&mut self, sql: &str) -> Result<()> {
        self.query(sql, culprit_model::limits::MAX_RESULT_ROWS).await.map(|_| ())
    }
    async fn query_array_rows(&mut self, _sql: &str, _values: ArrayParameter, _row_limit: usize) -> Result<Vec<Row>> {
        Err(culprit_model::Error::new(
            culprit_model::ErrorCode::Unsupported,
            culprit_model::t!("collection.unsupported"),
        ))
    }
}

/// Actual dispatches charged to the current read, including setup and identity checks.
pub trait MeteredQuery: QueryRead {
    fn queries(&self) -> u32;
}

/// A read whose later statements can get less time than the budget gives each of them.
pub trait TimedQuery: QueryRead {
    /// Never gives a statement more time than it had. Only this side stops a later one, and that ends the session.
    fn shorten_statements(&mut self, most: std::time::Duration);
    /// The server has just got this limit for the rest of the session. So it ends a later statement itself, and the session
    /// goes on.
    fn server_stops_after(&mut self, most: std::time::Duration) {
        self.shorten_statements(most);
    }
}

/// Whether a statement that asks for one row more than `requested` left out rows. At the largest budget a declaration's
/// hard SQL cap hides that one row.
pub fn left_out_rows(rows: usize, requested: usize) -> bool {
    let maximum = CollectionBudget::upper_limits().max_snapshot_rows as usize;
    rows > requested || requested >= maximum && rows >= maximum
}

pub async fn query(reader: &mut (impl QueryRead + ?Sized), sql: &str) -> Result<Vec<Row>> {
    reader.query(sql, culprit_model::limits::MAX_RESULT_ROWS).await
}
pub async fn query_one(reader: &mut (impl QueryRead + ?Sized), sql: &str) -> Result<Option<Row>> {
    let mut rows = reader.query(sql, 2).await?;
    if rows.len() > 1 {
        return Err(CollectionStop::InvalidPage.error());
    }
    Ok(rows.pop())
}
pub async fn query_bounded(
    reader: &mut (impl QueryRead + ?Sized),
    sql: &str,
    limit: usize,
) -> Result<(Vec<Row>, bool)> {
    let mut rows = reader.query(sql, limit.saturating_add(1)).await?;
    let truncated = rows.len() > limit;
    rows.truncate(limit);
    Ok((rows, truncated))
}

/// A source that can attach a count of notices to a bounded read.
#[async_trait::async_trait]
pub trait NoticeRead: QueryRead {
    fn notices(&self) -> u64;
    /// Say that the next reads have a deadline of their own. A session that goes on after a read that was stopped logs
    /// in again here, because a login that a deadline cuts short closes the source.
    async fn before_deadline(&mut self) {}
}

#[cfg(feature = "native-test-support")]
pub mod scripted;

/// What the driver counts for the setup of a session, before the first statement of a read.
#[cfg(feature = "native-test-support")]
pub const SESSION_SETUP_QUERIES: u32 = 1;

/// The approval owner authenticates the native session around a multi-query read.
/// The reader can bind and verify observed evidence, but cannot create an approval.
pub trait ReadBinding: Send + Sync {
    fn ensure_active(&self) -> Result<()>;
    /// The first held session fixes the generation for discovery, binding and final observation.
    fn check_connection(&self, generation: Option<u64>) -> Result<()>;
    /// `hidden` is the part that the server didn't say about itself, with the reason. Without a reason such a part is
    /// refused, because then nobody could tell the user what to do about it.
    fn bind_server(
        &self,
        context: &crate::NativeReadContext,
        hidden: Option<&UnplacedAnswer>,
        generation: Option<u64>,
    ) -> Result<()>;
    /// Whether the same run of the same server still answers in the same role. It has to say as much about itself as it did
    /// at the start of the read.
    fn verify_server(
        &self,
        context: &crate::NativeReadContext,
        hidden: Option<&UnplacedAnswer>,
        generation: Option<u64>,
    ) -> Result<()>;
    /// For a server that says both what it is and since when it runs.
    fn bind_native(&self, context: &crate::NativeReadContext, generation: Option<u64>) -> Result<()> {
        self.bind_server(context, None, generation)
    }
    fn verify_final(&self, context: &crate::NativeReadContext, generation: Option<u64>) -> Result<()> {
        self.verify_server(context, None, generation)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A reader says "and more" only if this says so. At the largest limit no statement can bring one row more.
    #[test]
    fn one_row_more_than_asked_for_says_that_rows_were_left_out() {
        assert!(!left_out_rows(9, 10) && !left_out_rows(10, 10) && left_out_rows(11, 10));
        let most = CollectionBudget::upper_limits().max_snapshot_rows as usize;
        assert!(!left_out_rows(most - 1, most) && left_out_rows(most, most));
        assert!(!left_out_rows(most - 1, most - 1), "there's still room for one row more");
    }
}

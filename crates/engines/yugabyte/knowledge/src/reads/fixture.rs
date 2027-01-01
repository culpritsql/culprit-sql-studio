//! Script the native replies, notices, and statement order without a wire driver.
pub(super) use super::recorded::{BACKEND, NODE, NOW, OTHER_NODE, REQUEST, measured, probe};
pub(crate) use crate::family::scripted::row;
use culprit_model::Result;
use culprit_protocol::text_query::{ArrayParameter, NoticeRead, QueryRead, Row, TimedQuery};
use std::collections::VecDeque;

#[derive(Default)]
pub(super) struct Reader {
    pub notices: u64,
    /// One more notice comes with this answer.
    pub warns_with: Option<usize>,
    pub replies: VecDeque<Result<Vec<Row>>>,
    pub calls: Vec<String>,
    /// What they bound, if they did.
    pub values: Vec<ArrayParameter>,
    /// What the server said to the login.
    pub login: Option<String>,
    pub replace_after: Option<usize>,
}
#[async_trait::async_trait]
impl QueryRead for Reader {
    fn connection_generation(&self) -> Option<u64> {
        self.replace_after.map(|call| if self.calls.len() >= call { 2 } else { 1 })
    }

    async fn server_version(&mut self) -> Result<Option<String>> {
        Ok(self.login.clone())
    }

    async fn query(&mut self, sql: &str, _: usize) -> Result<Vec<Row>> {
        self.calls.push(sql.into());
        self.replies.pop_front().expect("unexpected extra dispatch")
    }

    async fn query_array_rows(&mut self, sql: &str, values: ArrayParameter, limit: usize) -> Result<Vec<Row>> {
        self.values.push(values);
        self.query(sql, limit).await
    }
}
impl TimedQuery for Reader {
    fn shorten_statements(&mut self, _: std::time::Duration) {}
}
impl NoticeRead for Reader {
    fn notices(&self) -> u64 {
        self.notices + u64::from(self.warns_with.is_some_and(|call| self.calls.len() >= call))
    }
}

/// The node's answer to how many statements it has and how much work gets one of them a place.
pub(super) fn survey(statements: &str) -> Row {
    row(&[
        ("statements", Some(statements)),
        ("w0", Some("0.25")),
        ("w1", Some("40")),
        ("w2", Some("0")),
        ("w3", Some("0")),
        ("w4", None),
        ("calls", Some("9007199254740993")),
        ("rows", Some("12")),
        ("total_exec_time", Some("250.5")),
    ])
}
pub(super) fn context(node: &str, started: &str) -> Vec<Result<Vec<Row>>> {
    vec![
        Ok(vec![probe(&[("started", Some(started))])]),
        Ok(vec![row(&[("node", Some(node))])]),
        Ok(vec![row(&[("backend", Some("777"))])]),
    ]
}
/// A list asks in one question who the server is and which node answers.
pub(super) fn identified(node: Option<&str>, started: &str) -> Vec<Result<Vec<Row>>> {
    vec![Ok(vec![probe(&[("started", Some(started)), ("node", node), ("backend", Some("777"))])])]
}
/// A read of the statements asks for the instruments too.
pub(super) fn instrumented(node: &str, started: &str) -> Vec<Result<Vec<Row>>> {
    let mut replies = identified(Some(node), started);
    replies.push(Ok(vec![probe(&[("statement_schema", Some("public"))])]));
    replies
}

//! Script the native replies, notices, and statement order without a wire driver.
use culprit_model::Result;
use culprit_protocol::text_query::{ArrayParameter, NoticeRead, QueryRead, Row, TimedQuery};
use std::collections::VecDeque;
pub(super) const NODE: &str = "3d2d9e10555b4ae2a683a8402505e416";
pub(super) const OTHER_NODE: &str = "3d2d9e10555b4ae2a683a8402505e417";
pub(super) const BACKEND: &str = "2020-01-01T05:30:00.000001Z";
pub(super) const REQUEST: &str = "2020-01-01T05:59:00.000002Z";
pub(super) const NOW: &str = "2020-01-01T06:00:00.000003Z";

#[derive(Default)]
pub(super) struct Reader {
    pub notices: u64,
    /// One more notice comes with this answer.
    pub warns_with: Option<usize>,
    pub replies: VecDeque<Result<Vec<Row>>>,
    pub calls: Vec<String>,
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

    async fn query_array_rows(&mut self, sql: &str, _: ArrayParameter, limit: usize) -> Result<Vec<Row>> {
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

pub(crate) fn row(fields: &[(&str, Option<&str>)]) -> Row {
    Row::from_fields(fields.iter().map(|(key, value)| ((*key).into(), value.map(str::to_owned))))
}
pub(super) fn probe(changes: &[(&str, Option<&str>)]) -> Row {
    let mut fields = std::collections::BTreeMap::from([
        ("version", Some("PostgreSQL 15.12-YB-2026.1.2.0-b0")),
        ("compatibility", Some("150012")),
        ("database", Some("shop")),
        ("oid", Some("42")),
        ("now", Some(NOW)),
        ("started", Some("2020-01-01T05:00:00Z")),
        ("global_views", Some("f")),
        ("statement_schema", None),
        ("statement_info", Some("f")),
        ("cluster_statements", Some("f")),
        ("metrics", Some("f")),
        ("rpc_metrics", Some("f")),
        ("role_oid", Some("10")),
        ("all_stats", Some("t")),
    ]);
    fields.extend(changes.iter().copied());
    row(&fields.into_iter().collect::<Vec<_>>())
}
/// What a node says about itself, with so many of its 1,000 bytes in use.
pub(super) fn measured(id: &str, tracked: &str) -> Row {
    let known = [("cpu_user", "0.1"), ("cpu_system", "0.1"), ("total", "4000"), ("available", "2000")];
    let memory = [("free", "1000"), ("tracked", tracked), ("hard_limit", "1000"), ("soft_limit", "850")];
    let named = [("uuid", id), ("status", "OK")];
    let fields = [&named[..], &known, &memory].concat();
    row(&fields.iter().map(|(name, value)| (*name, Some(*value))).collect::<Vec<_>>())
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

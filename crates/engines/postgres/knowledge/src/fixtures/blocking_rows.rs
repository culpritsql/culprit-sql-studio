use crate::reads::native::activity::{ActivityFrame, decode_row};
use culprit_model::Result;
use culprit_protocol::text_query::{QueryRead, Row};
use std::collections::VecDeque;
pub const AT: &str = "2020-01-01T06:00:00Z";
pub const STARTED: &str = "2020-01-01T05:00:00.000000Z";
pub const QUERY: &str = "2020-01-01T05:59:00Z";

pub struct Reader {
    replies: VecDeque<Result<Vec<Row>>>,
    pub calls: Vec<(String, usize)>,
}
impl Reader {
    pub fn new(replies: Vec<Result<Vec<Row>>>) -> Self {
        Self { replies: replies.into(), calls: Vec::new() }
    }
}
#[async_trait::async_trait]
impl QueryRead for Reader {
    async fn query(&mut self, sql: &str, limit: usize) -> Result<Vec<Row>> {
        self.calls.push((sql.into(), limit));
        self.replies.pop_front().expect("only the planned bounded native reads")
    }
    async fn query_array_rows(
        &mut self,
        sql: &str,
        _: culprit_protocol::text_query::ArrayParameter,
        limit: usize,
    ) -> Result<Vec<Row>> {
        self.query(sql, limit).await
    }
}
pub fn metadata(pid: u32, database: &str, waiting: bool) -> Row {
    Row::from_fields(
        [
            ("observed_at", Some(AT.to_owned())),
            ("pid", Some(pid.to_string())),
            ("backend_start", Some(STARTED.to_owned())),
            ("backend_type", Some("client backend".into())),
            ("query_start", Some(QUERY.to_owned())),
            ("transaction_start", Some(QUERY.to_owned())),
            ("database_oid", Some(database.to_owned())),
            ("database", Some(if database == "42" { "shop" } else { "other" }.into())),
            ("state", Some("active".to_owned())),
            ("wait_event_type", waiting.then(|| "Lock".to_owned())),
            ("wait_event", waiting.then(|| "transactionid".to_owned())),
            ("elapsed_ms", Some("60000".to_owned())),
            ("transaction_ms", Some("60000".to_owned())),
            ("idle_ms", Some("0".to_owned())),
            ("query_id", Some("7".to_owned())),
            ("application_name", Some("fixture".to_owned())),
        ]
        .map(|(name, value)| (name.into(), value)),
    )
}
pub fn activity_frame(rows: Vec<Row>) -> ActivityFrame {
    ActivityFrame {
        at: AT.into(),
        records: rows.into_iter().map(|row| decode_row(row, "42").unwrap()).collect(),
        locks: Vec::new(),
    }
}

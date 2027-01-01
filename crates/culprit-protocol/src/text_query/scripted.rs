//! A finite queue of text results shared by observation and transport tests.
use super::{ArrayParameter, CollectionStop, QueryRead, Result, Row};
use std::collections::VecDeque;

#[derive(Default)]
pub struct Reader {
    pub replies: VecDeque<Result<Vec<Row>>>,
    pub calls: Vec<String>,
    pub closed: bool,
    pub unconfirmed: bool,
    pub query_limit: Option<usize>,
}
impl super::MeteredQuery for Reader {
    fn queries(&self) -> u32 {
        self.calls.len() as u32
    }
}
impl super::NoticeRead for Reader {
    /// It never warns.
    fn notices(&self) -> u64 {
        0
    }
}
impl super::TimedQuery for Reader {
    /// Its answers come at once.
    fn shorten_statements(&mut self, _: std::time::Duration) {}
}

#[async_trait::async_trait]
impl QueryRead for Reader {
    async fn query(&mut self, sql: &str, _: usize) -> Result<Vec<Row>> {
        assert!(!self.closed);
        if self.query_limit.is_some_and(|limit| self.calls.len() >= limit) {
            return Err(CollectionStop::QueryLimit.error());
        }
        self.calls.push(sql.into());
        self.replies.pop_front().expect("unexpected native read")
    }
    async fn query_array_rows(&mut self, sql: &str, _: ArrayParameter, limit: usize) -> Result<Vec<Row>> {
        self.query(sql, limit).await
    }
}

//! A scan describes one node from start to end. After a read that was stopped, its session goes on over another
//! connection, and a load balancer can lead that one to another node.
use super::probe::Probe;
use culprit_model::{Error, ErrorCode, Result, t};
use culprit_protocol::{
    CollectionStop,
    text_query::{ArrayParameter, NoticeRead, QueryRead, Row, query_one},
};

pub(crate) struct OneNode<'a, R> {
    reader: &'a mut R,
    /// When the server of this node started, to the microsecond.
    started: Option<String>,
    /// The caller of the last read stopped waiting for its answer.
    unanswered: bool,
    /// Whoever reads has a deadline of its own, so a login has to wait for the next `before_deadline`.
    under_deadline: bool,
    /// Why the session didn't go on.
    refusal: Option<Error>,
    moved: bool,
}

impl<'a, R: NoticeRead> OneNode<'a, R> {
    pub(crate) fn new(reader: &'a mut R, probe: &Probe) -> Self {
        let started = probe.started.clone();
        Self { reader, started, unanswered: false, under_deadline: false, refusal: None, moved: false }
    }

    fn interrupted(&self) -> bool {
        self.moved || self.unanswered || self.reader.connection_ended()
    }

    async fn go_on(&mut self) -> Result<()> {
        if !self.moved && self.interrupted() {
            self.unanswered = true;
            let answered = query_one(self.reader, &crate::probe::started_sql()).await;
            let started = match answered {
                Ok(row) => row.and_then(|row| row.text("started")),
                Err(error) => {
                    self.refusal = Some(error);
                    return self.refused();
                }
            };
            self.moved = started.is_none() || started != self.started;
            self.unanswered = false;
            self.refusal =
                self.moved.then(|| Error::new(ErrorCode::QueryFailed, t!("provider.yugabyte.error.another_node")));
        }
        self.refused()
    }

    /// Why it doesn't go on without another login.
    pub(crate) fn refused(&self) -> Result<()> {
        if !self.interrupted() {
            return Ok(());
        }
        Err(self.refusal.clone().unwrap_or_else(|| CollectionStop::SourceChanged.error()))
    }

    async fn admit(&mut self) -> Result<()> {
        if self.under_deadline { self.refused() } else { self.go_on().await }
    }
}

#[async_trait::async_trait]
impl<R: NoticeRead> QueryRead for OneNode<'_, R> {
    fn connection_generation(&self) -> Option<u64> {
        self.reader.connection_generation()
    }
    fn connection_ended(&self) -> bool {
        self.reader.connection_ended()
    }
    async fn server_version(&mut self) -> Result<Option<String>> {
        self.reader.server_version().await
    }
    async fn query(&mut self, sql: &str, row_limit: usize) -> Result<Vec<Row>> {
        self.admit().await?;
        self.unanswered = true;
        let answer = self.reader.query(sql, row_limit).await;
        self.unanswered = false;
        answer
    }
    async fn query_array_rows(&mut self, sql: &str, values: ArrayParameter, row_limit: usize) -> Result<Vec<Row>> {
        self.admit().await?;
        self.unanswered = true;
        let answer = self.reader.query_array_rows(sql, values, row_limit).await;
        self.unanswered = false;
        answer
    }
}

#[async_trait::async_trait]
impl<R: NoticeRead> NoticeRead for OneNode<'_, R> {
    fn notices(&self) -> u64 {
        self.reader.notices()
    }
    async fn before_deadline(&mut self) {
        self.under_deadline = true;
        // What stops it here is the answer of the next read.
        let _ = self.go_on().await;
    }
}

#[cfg(test)]
mod tests;

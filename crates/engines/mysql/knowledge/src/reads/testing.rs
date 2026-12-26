//! Scripted native session used by the declaration and transport tests.
use super::session::{QueryRead, Rec, Value};
use culprit_model::Result;
use culprit_protocol::{CollectionStop, SourceShutdown};
use std::collections::VecDeque;

#[derive(Default)]
pub struct Read {
    pub generation: Option<u64>,
    pub change_generation_after: Option<usize>,
    pub replies: VecDeque<Result<Vec<Rec>>>,
    pub queries: Vec<(String, Vec<Value>, usize)>,
    pub closed: usize,
    pub shutdown: Option<SourceShutdown>,
    /// How many queries were sent before each wait for a new copy of InnoDB's lists.
    pub waits: Vec<usize>,
    /// Whether somebody else reads the lists all the time.
    pub never_quiet: bool,
    query_limit: Option<u32>,
    initial_queries: u32,
    native_phases: bool,
    charged_phases: u32,
}

impl Read {
    pub fn recorded_count(&self) -> u32 {
        self.initial_queries + if self.native_phases { self.charged_phases } else { self.queries.len() as u32 }
    }
    /// The questions about the plan of a running statement.
    pub fn live_plans(&self) -> Vec<&str> {
        let asks = |sql: &&str| sql.starts_with("EXPLAIN") || sql.starts_with("SHOW ANALYZE");
        self.queries.iter().map(|(sql, ..)| sql.as_str()).filter(asks).collect()
    }
    pub fn finish(&mut self) -> SourceShutdown {
        self.closed += 1;
        self.generation = None;
        self.shutdown.unwrap_or(SourceShutdown::Quiescent)
    }

    pub fn with(replies: Vec<Result<Vec<Rec>>>) -> Self {
        Self { replies: replies.into(), generation: Some(1), ..Default::default() }
    }
    pub fn with_query_budget(mut self, limit: u32, initial_queries: u32) -> Self {
        self.query_limit = Some(limit);
        self.initial_queries = initial_queries;
        self
    }
    /// Native parameterized reads charge PREPARE and EXECUTE separately, including a cached PREPARE attempt.
    pub fn with_native_phases(mut self) -> Self {
        self.native_phases = true;
        self
    }
    fn charge(&mut self, phases: u32) -> Result<()> {
        for _ in 0..phases {
            if self.query_limit.is_some_and(|limit| self.recorded_count() >= limit) {
                return Err(CollectionStop::QueryLimit.error());
            }
            if self.native_phases {
                self.charged_phases += 1;
            }
        }
        Ok(())
    }
}

impl QueryRead for Read {
    fn connection_generation(&self) -> Option<u64> {
        self.generation
    }
    async fn read(&mut self, sql: &str, parameters: Vec<Value>, row_limit: usize) -> Result<Vec<Rec>> {
        let phases = if self.native_phases && !parameters.is_empty() { 2 } else { 1 };
        self.charge(phases)?;
        self.queries.push((sql.into(), parameters, row_limit));
        if self.change_generation_after == Some(self.queries.len()) {
            self.generation = self.generation.map(|generation| generation + 1);
        }
        let rows = self.replies.pop_front().expect("unexpected source SQL")?;
        Ok(rows.into_iter().map(|row| row.selected_by(sql)).collect())
    }
    async fn explain(&mut self, sql: &str) -> Result<Option<Rec>> {
        panic!("no script has a statement of an application to explain, and MySQL can't prepare anything else: {sql}")
    }
    fn queries_left(&self) -> u32 {
        self.query_limit.map_or(u32::MAX, |limit| limit.saturating_sub(self.recorded_count()))
    }
    async fn until_innodb_looks_again(&mut self) -> Result<bool> {
        self.waits.push(self.queries.len());
        Ok(!self.never_quiet)
    }
}

#[async_trait::async_trait]
impl culprit_protocol::SettledSession for Read {
    fn generation(&self) -> Option<u64> {
        self.connection_generation()
    }
    async fn settle_session(&mut self) -> SourceShutdown {
        self.finish()
    }
}

/// The scripted session never yields to a transport. An unexpected pending operation is a test failure.
#[cfg(test)]
pub fn complete<T>(future: impl std::future::Future<Output = T>) -> T {
    use std::{
        pin::pin,
        task::{Context, Poll, Waker},
    };
    match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("a scripted native read attempted to wait for I/O"),
    }
}

//! A session that answers with the rows a test wrote, so a declared read is tested beside its declaration, without a
//! driver or a server.
use super::{ReadError, ReadResult, SqlServerSession};
use crate::{row::NativeRow, sql_parameter::SqlParameter};
use culprit_protocol::{CollectionStop, SourceShutdown, text_query::ReadBinding};
use std::collections::VecDeque;

pub mod traced;

#[derive(Clone)]
pub struct Call {
    pub sql: String,
    pub parameters: Vec<SqlParameter>,
    pub limit: usize,
}

/// Gives its replies in the order they were written, and fails the test on one query too many.
pub struct FakeRead {
    replies: VecDeque<ReadResult<Vec<NativeRow>>>,
    pub calls: Vec<Call>,
    pub closed: u32,
    pub shutdown: SourceShutdown,
    pub pause_at: Option<usize>,
    query_limit: Option<u32>,
    generation: Option<u64>,
    generation_change_at: Option<u32>,
    binding: Option<Box<dyn ReadBinding>>,
}
impl FakeRead {
    pub fn admit_dispatch(&self) -> ReadResult<()> {
        if self.query_limit.is_some_and(|limit| self.calls.len() >= limit as usize) {
            return Err(ReadError::Stopped(CollectionStop::QueryLimit));
        }
        Ok(())
    }
    pub fn record_call(&mut self, sql: &str, parameters: Vec<SqlParameter>, limit: usize) {
        self.calls.push(Call { sql: sql.to_owned(), parameters, limit });
    }

    pub fn new(replies: Vec<ReadResult<Vec<NativeRow>>>) -> Self {
        Self {
            replies: replies.into(),
            calls: Vec::new(),
            closed: 0,
            shutdown: SourceShutdown::Quiescent,
            pause_at: None,
            query_limit: None,
            generation: None,
            generation_change_at: None,
            binding: None,
        }
    }
    pub fn pause_on_query(mut self, position: usize) -> Self {
        assert!(position > 0);
        self.pause_at = Some(position);
        self
    }
    pub fn with_generation(mut self, generation: u64) -> Self {
        self.generation = Some(generation);
        self
    }
    pub fn with_binding(mut self, binding: impl ReadBinding + 'static) -> Self {
        self.binding = Some(Box::new(binding));
        self
    }
    pub fn change_generation_at(mut self, query: u32) -> Self {
        self.generation_change_at = Some(query);
        self
    }
    pub fn with_query_limit(mut self, limit: u32) -> Self {
        self.query_limit = Some(limit);
        self
    }
}
#[async_trait::async_trait]
impl SqlServerSession for FakeRead {
    fn read_binding(&self) -> Option<&dyn ReadBinding> {
        self.binding.as_deref()
    }

    fn engine(&self) -> culprit_model::Engine {
        let roster = culprit_model::Roster::new([&culprit_mssql_portable::PROFILE], &[]).unwrap();
        roster.require(&crate::ID).unwrap()
    }
    async fn query(
        &mut self,
        sql: &str,
        parameters: Vec<SqlParameter>,
        row_limit: usize,
    ) -> ReadResult<Vec<NativeRow>> {
        self.admit_dispatch()?;
        self.record_call(sql, parameters, row_limit);
        if self.pause_at == Some(self.calls.len()) {
            std::future::pending::<()>().await;
        }
        self.replies.pop_front().expect("unexpected native resource read")
    }
    fn queries(&self) -> u32 {
        self.calls.len() as u32
    }
    fn connection_generation(&self) -> Option<u64> {
        self.generation.map(|value| value + u64::from(self.generation_change_at.is_some_and(|at| self.queries() >= at)))
    }
    async fn close(&mut self) -> SourceShutdown {
        self.closed += 1;
        self.shutdown
    }
}

/// A test lends its session to the reader, then looks at what the reader asked and whether it closed it.
#[async_trait::async_trait]
impl SqlServerSession for &mut FakeRead {
    fn read_binding(&self) -> Option<&dyn ReadBinding> {
        <FakeRead as SqlServerSession>::read_binding(self)
    }
    fn engine(&self) -> culprit_model::Engine {
        <FakeRead as SqlServerSession>::engine(self)
    }
    async fn query(
        &mut self,
        sql: &str,
        parameters: Vec<SqlParameter>,
        row_limit: usize,
    ) -> ReadResult<Vec<NativeRow>> {
        <FakeRead as SqlServerSession>::query(self, sql, parameters, row_limit).await
    }
    fn queries(&self) -> u32 {
        <FakeRead as SqlServerSession>::queries(self)
    }
    fn connection_generation(&self) -> Option<u64> {
        <FakeRead as SqlServerSession>::connection_generation(self)
    }
    async fn close(&mut self) -> SourceShutdown {
        <FakeRead as SqlServerSession>::close(self).await
    }
}

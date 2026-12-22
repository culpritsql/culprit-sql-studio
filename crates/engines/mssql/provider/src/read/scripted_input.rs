pub use culprit_mssql_knowledge::row::replace;
use culprit_mssql_knowledge::session::SqlServerSession;
pub(crate) mod traced;
use crate::{
    read::{NativeRead, Parameter, ReadResult},
    value::Rec,
};
use culprit_protocol::SourceShutdown;
use std::collections::VecDeque;
#[derive(Clone)]
pub struct Call {
    pub sql: String,
    pub parameters: Vec<Parameter>,
    pub limit: usize,
}
pub(crate) struct FakeRead {
    replies: VecDeque<ReadResult<Vec<Rec>>>,
    pub calls: Vec<Call>,
    pub closed: u32,
    pub shutdown: SourceShutdown,
    pub(crate) pause_at: Option<usize>,
    query_limit: Option<u32>,
    generation: Option<u64>,
    generation_change_at: Option<u32>,
    profile: Option<culprit_read::NativeProfileGuard>,
}
impl FakeRead {
    pub(crate) fn admit_dispatch(&self) -> ReadResult<()> {
        if self.query_limit.is_some_and(|limit| self.calls.len() >= limit as usize) {
            return Err(crate::read::ReadError::Stopped(culprit_protocol::CollectionStop::QueryLimit));
        }
        Ok(())
    }
    pub(crate) fn record_call(&mut self, sql: &str, parameters: Vec<Parameter>, limit: usize) {
        self.calls.push(Call { sql: sql.to_owned(), parameters, limit });
    }

    pub(crate) fn new(replies: Vec<ReadResult<Vec<Rec>>>) -> Self {
        Self {
            replies: replies.into(),
            calls: Vec::new(),
            closed: 0,
            shutdown: SourceShutdown::Quiescent,
            pause_at: None,
            query_limit: None,
            generation: None,
            generation_change_at: None,
            profile: None,
        }
    }
    #[cfg(test)]
    pub(crate) fn pause_on_query(mut self, position: usize) -> Self {
        assert!(position > 0);
        self.pause_at = Some(position);
        self
    }
    pub(crate) fn with_generation(mut self, generation: u64) -> Self {
        self.generation = Some(generation);
        self
    }
    #[cfg(test)]
    pub(crate) fn with_profile(mut self, profile: culprit_read::NativeProfileGuard) -> Self {
        self.profile = Some(profile);
        self
    }
    #[cfg(any(test, all(feature = "native-test-support", debug_assertions)))]
    pub(crate) fn change_generation_at(mut self, query: u32) -> Self {
        self.generation_change_at = Some(query);
        self
    }
    pub(crate) fn with_query_limit(mut self, limit: u32) -> Self {
        self.query_limit = Some(limit);
        self
    }
}
#[async_trait::async_trait]
impl SqlServerSession for FakeRead {
    fn read_binding(&self) -> Option<&dyn culprit_protocol::text_query::ReadBinding> {
        self.profile.as_ref().map(|guard| guard as &dyn culprit_protocol::text_query::ReadBinding)
    }

    fn engine(&self) -> culprit_model::Engine {
        crate::conn::standalone_owner()
    }
    async fn query(&mut self, sql: &str, parameters: Vec<Parameter>, row_limit: usize) -> ReadResult<Vec<Rec>> {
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

impl NativeRead for FakeRead {}

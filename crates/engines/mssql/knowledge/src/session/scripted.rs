//! A session that answers with the rows a test wrote, so a declared read is tested beside its declaration, without a
//! driver or a server.
use super::{ReadError, ReadResult, SqlServerSession, stops_remaining_reads};
use crate::{row::NativeRow, sql_parameter::SqlParameter};
use culprit_model::{
    Error, ErrorCode,
    error::{DatabaseCode, DatabaseFailure},
};
use culprit_protocol::{CollectionStop, NativeReadContext, SourceShutdown, recipes::ReadUse, text_query::ReadBinding};
use std::collections::VecDeque;

#[cfg(test)]
mod tests;
pub mod traced;

#[derive(Clone)]
pub struct Call {
    pub sql: String,
    pub parameters: Vec<SqlParameter>,
    pub limit: usize,
}

/// SQL Server refuses a statement with this error number, as the driver reports it.
pub fn refusal(code: ErrorCode, number: u32) -> ReadError {
    let class = if code == ErrorCode::PermissionDenied { DatabaseFailure::Permission } else { DatabaseFailure::Other };
    ReadError::Source(Error::database(code, class, Some(DatabaseCode::Number(number))))
}

/// The driver marks a complete answer by its type. In a script, the server's error number stands for one. The
/// connection can then serve the next statement unless the error also stops the whole read.
pub fn refused_only_this_statement(error: &ReadError) -> bool {
    let ReadError::Source(error) = error else { return false };
    let answered = error.diagnostic().and_then(|diagnostic| diagnostic.native_code()).is_some();
    answered && !stops_remaining_reads(error)
}

/// The connection a scripted session holds. It is lost by the same rule as the driver's.
#[derive(Default)]
pub struct Held {
    generation: Option<u64>,
    lost: bool,
    /// How many statements ran into a time limit on a session that a question holds until its end.
    late: u32,
    /// The driver asked for the state of the session after the first of them.
    checked: bool,
}
impl Held {
    pub fn new(generation: u64) -> Self {
        Self { generation: Some(generation), ..Self::default() }
    }
    pub fn generation(&self) -> Option<u64> {
        self.generation.filter(|_| !self.lost)
    }
    /// What the driver sent on its own.
    pub fn checks(&self) -> u32 {
        self.checked.into()
    }
    /// A read without a binding connects again. One with a binding stays with the connection it started on, and asks
    /// nothing more after the second statement that was too slow.
    pub fn before_query(&mut self, binding: Option<&dyn ReadBinding>) -> ReadResult<()> {
        if self.late > 1 {
            return Err(ReadError::Stopped(CollectionStop::TimedOut));
        }
        self.checked |= self.late == 1;
        if self.lost {
            if let Some(binding) = binding {
                binding.check_connection(None)?;
            }
            self.generation = self.generation.map(|lost| lost + 1);
            self.lost = false;
        }
        Ok(())
    }
    pub fn after_query<T>(&mut self, reply: &ReadResult<T>, binding: Option<&dyn ReadBinding>) {
        let Err(error) = reply else { return };
        if binding.is_some() && matches!(error, ReadError::Stopped(CollectionStop::TimedOut)) {
            self.late += 1;
        } else {
            self.lost = !refused_only_this_statement(error);
        }
    }
}

/// Refuses every connection but the first, as an admitted profile does. A question with one holds its session until its
/// end.
pub struct Pinned;
impl ReadBinding for Pinned {
    fn ensure_active(&self) -> culprit_model::Result<()> {
        Ok(())
    }
    fn check_connection(&self, generation: Option<u64>) -> culprit_model::Result<()> {
        if generation == Some(1) { Ok(()) } else { Err(CollectionStop::SourceChanged.error()) }
    }
    fn bind_native(&self, _: &NativeReadContext, _: Option<u64>) -> culprit_model::Result<()> {
        Ok(())
    }
    fn verify_final(&self, _: &NativeReadContext, _: Option<u64>) -> culprit_model::Result<()> {
        Ok(())
    }
}

/// Gives its replies in the order they were written, and fails the test on one query too many.
pub struct FakeRead {
    replies: VecDeque<ReadResult<Vec<NativeRow>>>,
    pub calls: Vec<Call>,
    /// What the load checks of this read told its session.
    pub passed_loads: Vec<culprit_model::MeasuredLoad>,
    uses: ReadUse,
    pub closed: u32,
    pub shutdown: SourceShutdown,
    pub pause_at: Option<usize>,
    query_limit: Option<u32>,
    held: Held,
    generation_change_at: Option<u32>,
    binding: Option<Box<dyn ReadBinding>>,
}
impl FakeRead {
    pub fn admit_dispatch(&self) -> ReadResult<()> {
        if self.query_limit.is_some_and(|limit| self.queries() >= limit) {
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
            passed_loads: Vec::new(),
            uses: ReadUse::EVERYTHING,
            closed: 0,
            shutdown: SourceShutdown::Quiescent,
            pause_at: None,
            query_limit: None,
            held: Held::new(1),
            generation_change_at: None,
            binding: None,
        }
    }
    /// The session of a read whose row says this.
    pub fn declaring(mut self, uses: ReadUse) -> Self {
        self.uses = uses;
        self
    }
    pub fn pause_on_query(mut self, position: usize) -> Self {
        assert!(position > 0);
        self.pause_at = Some(position);
        self
    }
    pub fn with_generation(mut self, generation: u64) -> Self {
        self.held = Held::new(generation);
        self
    }
    /// A session that never says which connection it holds.
    pub fn without_generation(mut self) -> Self {
        self.held = Held::default();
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
    fn declared_use(&self) -> ReadUse {
        self.uses
    }
    fn passed_loads(&mut self, loads: &[culprit_model::MeasuredLoad]) {
        self.passed_loads.extend(loads);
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
        self.held.before_query(self.binding.as_deref())?;
        self.admit_dispatch()?;
        self.record_call(sql, parameters, row_limit);
        if self.pause_at == Some(self.calls.len()) {
            std::future::pending::<()>().await;
        }
        let everybody = crate::activity::reads::roster::fixture::answer(sql, self.replies.front()).map(Ok);
        let reply = everybody.or_else(|| self.replies.pop_front()).expect("unexpected native resource read");
        self.held.after_query(&reply, self.binding.as_deref());
        reply
    }
    fn queries(&self) -> u32 {
        self.calls.len() as u32 + self.held.checks()
    }
    fn connection_generation(&self) -> Option<u64> {
        let changed = self.generation_change_at.is_some_and(|at| self.queries() >= at);
        self.held.generation().map(|value| value + u64::from(changed))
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
    fn declared_use(&self) -> ReadUse {
        <FakeRead as SqlServerSession>::declared_use(self)
    }
    fn passed_loads(&mut self, loads: &[culprit_model::MeasuredLoad]) {
        <FakeRead as SqlServerSession>::passed_loads(self, loads);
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

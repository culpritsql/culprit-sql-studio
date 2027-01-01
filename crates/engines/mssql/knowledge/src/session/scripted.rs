//! A session that answers with the rows a test wrote, so a declared read is tested beside its declaration, without a
//! driver or a server.
use super::{ReadError, ReadResult, SqlServerSession, stops_remaining_reads};
use crate::{row::NativeRow, sql_parameter::SqlParameter};
use culprit_model::{
    Error, ErrorCode,
    coverage::UnplacedAnswer,
    error::{DatabaseCode, DatabaseFailure},
};
use culprit_protocol::recipes::{ReadUse, WhenBusy};
use culprit_protocol::{CollectionStop, NativeReadContext, SourceShutdown, text_query::ReadBinding};
use std::{collections::VecDeque, time::Instant};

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

/// The clock of a server that only says what was written down. It stands still. So a read that goes by the time of its
/// answers asks for the same on every machine, however busy that is.
#[derive(Clone, Copy)]
pub struct StandingClock(Instant);
impl Default for StandingClock {
    fn default() -> Self {
        Self(Instant::now())
    }
}
impl StandingClock {
    pub fn now(self) -> Instant {
        self.0
    }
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
    fn bind_server(
        &self,
        _: &NativeReadContext,
        _: Option<&UnplacedAnswer>,
        _: Option<u64>,
    ) -> culprit_model::Result<()> {
        Ok(())
    }
    fn verify_server(
        &self,
        _: &NativeReadContext,
        _: Option<&UnplacedAnswer>,
        _: Option<u64>,
    ) -> culprit_model::Result<()> {
        Ok(())
    }
}

/// Gives its replies in the order they were written, and fails the test on one query too many.
pub struct FakeRead {
    replies: VecDeque<ReadResult<Vec<NativeRow>>>,
    pub calls: Vec<Call>,
    /// What the load checks of this read told its session.
    pub measured_loads: culprit_protocol::read_metrics::ReadLoads,
    uses: ReadUse,
    when_busy: WhenBusy,
    pub closed: u32,
    pub shutdown: SourceShutdown,
    pub pause_at: Option<usize>,
    query_limit: Option<u32>,
    answer_bytes: usize,
    held: Held,
    generation_change_at: Option<u32>,
    binding: Option<Box<dyn ReadBinding>>,
    /// The replies that a statement took beside its first one.
    joined: u32,
    clock: StandingClock,
}
impl FakeRead {
    /// How far the script is, counted in its replies. One statement can take several of them: the question which server
    /// it is has a reply about the server, one about its process and one about its database.
    pub fn position(&self) -> u32 {
        self.queries() + self.joined
    }
    fn pauses_after(&self, began: u32) -> bool {
        self.pause_at.is_some_and(|at| (began as usize + 1..=self.position() as usize).contains(&at))
    }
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
            measured_loads: Default::default(),
            uses: ReadUse::EVERYTHING,
            when_busy: WhenBusy::default(),
            closed: 0,
            shutdown: SourceShutdown::Quiescent,
            pause_at: None,
            query_limit: None,
            answer_bytes: usize::MAX,
            held: Held::new(1),
            generation_change_at: None,
            binding: None,
            joined: 0,
            clock: StandingClock::default(),
        }
    }
    /// The session of a read whose row says this.
    pub fn declaring(mut self, uses: ReadUse) -> Self {
        self.uses = uses;
        self
    }
    /// The session of a read that was put off for too long.
    pub fn going_anyway(mut self) -> Self {
        self.when_busy = WhenBusy::GoesAnyway;
        self
    }
    /// The statement that takes this reply of the script gets no answer.
    pub fn pause_on_query(mut self, position: usize) -> Self {
        assert!(position > 0);
        self.pause_at = Some(position);
        self
    }
    pub fn with_generation(mut self, generation: u64) -> Self {
        self.held = Held::new(generation);
        self
    }
    /// As the driver is before its first statement, which opens connection 1.
    pub fn before_it_connects(mut self) -> Self {
        self.held = Held { generation: Some(0), lost: true, ..Held::default() };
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
    /// The connection is another one as soon as the script gave this reply.
    pub fn change_generation_at(mut self, position: u32) -> Self {
        self.generation_change_at = Some(position);
        self
    }
    pub fn with_query_limit(mut self, limit: u32) -> Self {
        self.query_limit = Some(limit);
        self
    }
    /// As much as the driver takes in one answer.
    pub fn with_answer_limit(mut self, bytes: u32) -> Self {
        self.answer_bytes = bytes as usize;
        self
    }
}
/// The driver drops an answer that is too large as a whole.
fn within(answer_bytes: usize, rows: Vec<NativeRow>) -> ReadResult<Vec<NativeRow>> {
    if rows.iter().map(NativeRow::value_bytes).sum::<usize>() > answer_bytes {
        return Err(ReadError::Stopped(CollectionStop::ByteLimit));
    }
    Ok(rows)
}
#[async_trait::async_trait]
impl SqlServerSession for FakeRead {
    fn read_binding(&self) -> Option<&dyn ReadBinding> {
        self.binding.as_deref()
    }
    fn declared_use(&self) -> ReadUse {
        self.uses
    }
    fn when_busy(&self) -> WhenBusy {
        self.when_busy
    }
    fn measured_loads(&mut self, loads: culprit_protocol::read_metrics::ReadLoads) {
        self.measured_loads.record(loads);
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
        let began = self.position();
        self.record_call(sql, parameters, row_limit);
        if self.pauses_after(began) {
            std::future::pending::<()>().await;
        }
        let everybody = crate::activity::reads::roster::fixture::answer(sql, self.replies.front()).map(Ok);
        let reply = everybody.or_else(|| self.replies.pop_front()).expect("unexpected native resource read");
        let reply = reply.and_then(|rows| within(self.answer_bytes, rows));
        self.held.after_query(&reply, self.binding.as_deref());
        reply
    }
    /// Each result is the next reply. The batch ends at the first one that is an error.
    async fn query_results(
        &mut self,
        sql: &str,
        parameters: Vec<SqlParameter>,
        row_limits: &[usize],
    ) -> ReadResult<Vec<Vec<NativeRow>>> {
        self.held.before_query(self.binding.as_deref())?;
        self.admit_dispatch()?;
        let began = self.position();
        self.record_call(sql, parameters, row_limits.iter().sum());
        let left = self.replies.len();
        let next = |_: &usize| self.replies.pop_front().expect("unexpected result of a batch");
        let reply = row_limits.iter().map(next).collect::<ReadResult<Vec<_>>>();
        self.joined += (left - self.replies.len()).saturating_sub(1) as u32;
        if self.pauses_after(began) {
            std::future::pending::<()>().await;
        }
        self.held.after_query(&reply, self.binding.as_deref());
        reply
    }
    fn queries(&self) -> u32 {
        self.calls.len() as u32 + self.held.checks()
    }
    fn now(&self) -> Instant {
        self.clock.now()
    }
    fn connection_generation(&self) -> Option<u64> {
        let changed = self.generation_change_at.is_some_and(|at| self.position() >= at);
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
    fn when_busy(&self) -> WhenBusy {
        <FakeRead as SqlServerSession>::when_busy(self)
    }
    fn measured_loads(&mut self, loads: culprit_protocol::read_metrics::ReadLoads) {
        <FakeRead as SqlServerSession>::measured_loads(self, loads);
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
    async fn query_results(
        &mut self,
        sql: &str,
        parameters: Vec<SqlParameter>,
        row_limits: &[usize],
    ) -> ReadResult<Vec<Vec<NativeRow>>> {
        <FakeRead as SqlServerSession>::query_results(self, sql, parameters, row_limits).await
    }
    fn queries(&self) -> u32 {
        <FakeRead as SqlServerSession>::queries(self)
    }
    fn now(&self) -> Instant {
        <FakeRead as SqlServerSession>::now(self)
    }
    fn connection_generation(&self) -> Option<u64> {
        <FakeRead as SqlServerSession>::connection_generation(self)
    }
    async fn close(&mut self) -> SourceShutdown {
        <FakeRead as SqlServerSession>::close(self).await
    }
}

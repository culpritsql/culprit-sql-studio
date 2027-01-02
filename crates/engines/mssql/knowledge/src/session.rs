//! Driver-free contract between declared SQL Server reads and one owned native session.
//!
//! The driver controls transport, cancellation and observation. A reader sees the admitted profile,
//! typed parameters, strict rows and settlement of the original connection.
use crate::rights::database_right;
use crate::{
    row::{NativeRow, integer, invalid_data, text},
    sql_parameter::SqlParameter,
};
use culprit_model::{
    Error, ErrorCode, ErrorDetail, Result, SourceFailure,
    error::{DeclaredRight, ReadStep},
    time::canonical_time,
};
use culprit_protocol::{
    CollectionBudget, CollectionStop, CollectionSubject, activity::MissingReason, recipes::ReadUse,
};
use std::time::{Duration, Instant};

#[cfg(any(test, feature = "native-test-support"))]
pub mod scripted;

/// Maximum records a single point family may buffer on one session.
pub const MAX_BUFFERED_FAMILY_ROWS: usize = 10_000;

/// A complete bounded observation whose owner must be confirmed on the original session.
#[async_trait::async_trait]
pub trait FrozenDeclaration: Send + Sync {
    type Frame: Send;
    fn binding(&self) -> Option<&dyn culprit_protocol::text_query::ReadBinding> {
        None
    }
    /// Recheck authority before publishing a buffered page, even when no further query is required.
    fn check_lifetime<S: SqlServerSession>(&self, io: &S) -> Result<()> {
        if let Some(binding) = self.binding().or_else(|| io.read_binding()) {
            binding.check_connection(io.connection_generation())?;
        }
        Ok(())
    }
    async fn observe<S: SqlServerSession>(&mut self, io: &mut S) -> Result<Self::Frame>;
    async fn verify<S: SqlServerSession>(&self, io: &mut S) -> Result<bool>;
}

/// What the host knows when it opens a frozen read or a stream. The request says the rest.
pub struct Opening {
    pub subject: CollectionSubject,
    /// What the recipe may spend for this caller.
    pub budget: CollectionBudget,
    pub host: String,
    pub port: u16,
    pub approval: Option<crate::activity::profile::ActivityBinding>,
    /// The failures of the server that the reads before this one found.
    pub kept_failures: crate::native_failures::reads::KeptFailures,
}

/// A question that one frozen capture answers.
pub trait FrozenRequest: Send + 'static {
    type Capture: FrozenDeclaration + 'static;
    fn capture(self, opening: Opening) -> Result<Self::Capture>;
}

/// Bound arguments and transport cap of a single declared native stream.
pub struct StreamQuery {
    pub sql: String,
    pub parameters: Vec<SqlParameter>,
    pub row_limit: usize,
}

/// How long the statement that just drained took, and the whole capture so far.
#[derive(Clone, Copy)]
pub struct StreamTime {
    pub statement: Duration,
    pub capture: Duration,
}
impl StreamTime {
    /// What the capture still has of the time that it was given.
    pub fn left(self, budget: &CollectionBudget) -> Duration {
        Duration::from_millis(budget.total_timeout_ms.into()).saturating_sub(self.capture)
    }
}

/// A single bounded stream together with its layout, row decoder and final scope check.
#[async_trait::async_trait]
pub trait StreamDeclaration: Send + Sync {
    type Header: Send + Sync;
    type Row: Send;
    async fn describe<S: SqlServerSession>(&mut self, io: &mut S) -> Result<Self::Header>;
    /// An absent statement is a native not-applicable result, distinct from an empty stream.
    async fn begin<S: SqlServerSession>(&self, io: &mut S) -> Result<Option<StreamQuery>>;
    fn decode(&mut self, rows: &[NativeRow]) -> Result<Vec<Self::Row>>;
    /// Called only after a statement drains. If another one follows, it says how long the server rests before it. That
    /// one uses the original description and passes through admission again on the next demand.
    fn advance(&mut self, _time: StreamTime) -> Option<Duration> {
        None
    }
    async fn recheck<S: SqlServerSession>(
        &self,
        io: &mut S,
    ) -> Result<culprit_protocol::SnapshotRecheck<std::convert::Infallible>>;
}

/// Puts a stream on the session that will answer it.
pub trait StreamHolder<Header, Row> {
    type Held;
    fn hold(self, stream: impl StreamDeclaration<Header = Header, Row = Row> + 'static) -> Self::Held;
}

/// A question that one stream answers. The reads of a family share a header and a row, and each has a declaration.
pub trait StreamRequest {
    type Header: Send + Sync;
    type Row: Send;
    fn declare<H: StreamHolder<Self::Header, Self::Row>>(self, opening: Opening, holder: H) -> H::Held;
}

#[derive(Debug)]
pub enum ReadError {
    Source(Error),
    Stopped(CollectionStop),
}

impl From<Error> for ReadError {
    fn from(error: Error) -> Self {
        Self::Source(error)
    }
}

impl ReadError {
    pub fn into_error(self) -> Error {
        match self {
            Self::Source(error) => error,
            Self::Stopped(reason) => reason.error(),
        }
    }
    /// The stop this failure stands for, also when the error carries what first went wrong.
    pub fn stop(&self) -> Option<CollectionStop> {
        match self {
            Self::Stopped(reason) => Some(*reason),
            Self::Source(error) => match error.detail {
                Some(ErrorDetail::CollectionStopped(reason)) => Some(reason),
                _ => None,
            },
        }
    }
    pub fn is_unconfirmed(&self) -> bool {
        self.stop() == Some(CollectionStop::CancellationUnconfirmed)
    }
}

pub type ReadResult<T> = std::result::Result<T, ReadError>;

/// How long a statement of Culprit waits for a lock at most.
pub const LOCK_WAIT_MS: u32 = 2_000;

/// A part that doesn't wait for a lock sets the wait back to this for the rest of its batch. It is what a poll with a
/// limit of a second has. SQL Server forgets it when the batch ends.
pub const LOCK_WAIT_AFTER_A_GUARD_MS: u32 = 750;

/// SQL Server took up to 22 ms longer than the wait that it was given. The rest is for the way back.
const LOCK_WAIT_MARGIN_MS: u32 = 250;

/// How long a statement waits for a lock if Culprit cuts it off after `limit_ms`.
///
/// SQL Server has to give up first. Its answer costs one statement, but a cut ends the whole read.
pub fn lock_wait_ms(limit_ms: u32) -> u32 {
    limit_ms.saturating_sub(LOCK_WAIT_MARGIN_MS).max(limit_ms / 2).min(LOCK_WAIT_MS)
}

/// SQL Server gave up waiting for a lock. It refused one statement, and the next ones may need other objects.
const LOCK_TIMEOUT: u32 = 1222;

pub fn is_lock_timeout(error: &Error) -> bool {
    is_refusal(error, LOCK_TIMEOUT)
}

/// The statement needed a page of tempdb and got none. One that needs no page there still has an answer.
pub fn is_out_of_tempdb(error: &Error) -> bool {
    const NO_PAGE: [u32; 2] = [1101, 1105];
    NO_PAGE.into_iter().any(|number| is_refusal(error, number))
}

fn is_refusal(error: &Error, number: u32) -> bool {
    let code = error.diagnostic().and_then(|diagnostic| diagnostic.native_code());
    code == Some(culprit_model::error::DatabaseCode::Number(number))
}

/// Safety, ownership and whole-read budget failures forbid follow-up SQL. A completed source-specific error
/// remains an independent coverage gap. RowLimit can be a per-source overflow witness; the enclosing owner must
/// separately stop when its total snapshot row budget is exhausted.
pub fn stops_remaining_reads(error: &Error) -> bool {
    error.code == ErrorCode::Timeout && !is_lock_timeout(error)
        || matches!(error.code, ErrorCode::ConnectionFailed | ErrorCode::AuthFailed)
        || matches!(
            error.detail,
            Some(ErrorDetail::CollectionStopped(
                CollectionStop::Cancelled
                    | CollectionStop::CancellationUnconfirmed
                    | CollectionStop::TimedOut
                    | CollectionStop::QueryLimit
                    | CollectionStop::ByteLimit
                    | CollectionStop::PageLimit
                    | CollectionStop::Pressure
                    | CollectionStop::PressureUnavailable
                    | CollectionStop::SourceChanged
            ))
        )
}

/// What an error of one query costs the question that it belongs to.
pub fn missing_reason(error: Error) -> Result<MissingReason> {
    MissingReason::of(error, |error| !stops_remaining_reads(error))
}

/// `rights` are those that a login needs for this one source.
pub fn source_failure(
    source: String,
    error: Error,
    rights: &[DeclaredRight],
) -> Result<culprit_model::StateSourceCoverage> {
    let stopped = CollectionStop::from_error(&error);
    if stops_remaining_reads(&error) {
        return Err(error);
    }
    let failure = SourceFailure::of(&error, rights);
    let coverage = culprit_model::StateSourceCoverage::unavailable(source, failure, Some(stopped));
    Ok(coverage.with_refused_answer(&error))
}

#[async_trait::async_trait]
pub trait SqlServerSession: Send {
    /// The original approval that the driver checks before dispatch on this session.
    fn read_binding(&self) -> Option<&dyn culprit_protocol::text_query::ReadBinding> {
        None
    }

    /// Report original-socket work to the transport's accounting owner when observation is enabled.
    fn observe_session_work(&mut self, _observation: crate::session_work::Observation) {}
    /// What the read on this session adds to, as its row says. The check of the load goes by it. A session around another
    /// one asks that one, and a read without a row uses everything.
    fn declared_use(&self) -> ReadUse;
    /// Whether the check of the load may refuse this read. A session around another one asks that one.
    fn when_busy(&self) -> culprit_protocol::recipes::WhenBusy {
        Default::default()
    }
    /// Forward observed loads, including shortages of resources this read does not use.
    fn measured_loads(&mut self, _loads: culprit_protocol::read_metrics::ReadLoads) {}
    /// The next statements belong to this part of the read. An early end then names the part it stopped in.
    fn begin_step(&mut self, _step: ReadStep) {}
    fn engine(&self) -> culprit_model::Engine;
    async fn query(&mut self, sql: &str, parameters: Vec<SqlParameter>, row_limit: usize)
    -> ReadResult<Vec<NativeRow>>;
    /// One dispatch, with a row limit per result. The statement timeout and the page byte budget apply to
    /// the entire batch, so collecting several related results cannot extend either allowance.
    ///
    /// All results or none: an error, a missing result or one too many ends the batch. Callers use [`results`].
    async fn query_results(
        &mut self,
        _sql: &str,
        _parameters: Vec<SqlParameter>,
        _row_limits: &[usize],
    ) -> ReadResult<Vec<Vec<NativeRow>>> {
        Err(Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported")).into())
    }
    fn queries(&self) -> u32;
    /// The clock of a read that has to end by itself. A server in a test has its own, and a session around another one asks
    /// that one.
    fn now(&self) -> Instant {
        Instant::now()
    }
    /// Currently owned transport generation, not the last acquisition counter. None before first acquisition,
    /// after retirement/return, or when ownership is uncertain. An unsettled original task retains its owner;
    /// callers must still await that task and source completion. This is no native server/counter identity.
    fn connection_generation(&self) -> Option<u64> {
        None
    }
    /// Only then may a read go on after a statement that ran into its time limit. The driver keeps a session for that when
    /// SQL Server has confirmed the stop.
    fn still_holds(&self, connection: Option<u64>) -> bool {
        culprit_protocol::slow_source::is_same_session(connection, self.connection_generation())
    }
    async fn close(&mut self) -> culprit_protocol::SourceShutdown;
}

/// The answers of one batch, each at the place of its question. A result that is missing is an error and never an empty
/// answer.
pub async fn results<const N: usize>(
    io: &mut impl SqlServerSession,
    sql: &str,
    parameters: Vec<SqlParameter>,
    row_limits: [usize; N],
) -> ReadResult<[Vec<NativeRow>; N]> {
    let results = io.query_results(sql, parameters, &row_limits).await?;
    results.try_into().map_err(|_| ReadError::Stopped(CollectionStop::InvalidPage))
}

/// Consecutive native reads share a stop condition. Passing an unpolled future
/// allows the series to skip dispatch entirely after cancellation or owner loss.
#[derive(Default)]
pub(crate) struct ReadSeries {
    stopped: Option<Error>,
}

impl ReadSeries {
    pub fn stopped(&self) -> bool {
        self.stopped.is_some()
    }

    pub async fn read<T>(&mut self, pending: impl Future<Output = Result<T>>) -> Result<T> {
        if let Some(error) = &self.stopped {
            return Err(error.clone());
        }
        let result = pending.await;
        if let Err(error) = &result
            && stops_remaining_reads(error)
        {
            self.stopped = Some(error.clone());
        }
        result
    }
}

/// Adapt the engine session's close fence to the lower read contract.
struct ReadSettlement<'a, R>(&'a mut R);

#[async_trait::async_trait]
impl<R: SqlServerSession> culprit_protocol::SettledSession for ReadSettlement<'_, R> {
    fn generation(&self) -> Option<u64> {
        self.0.connection_generation()
    }

    async fn settle_session(&mut self) -> culprit_protocol::SourceShutdown {
        self.0.close().await
    }
}

pub(crate) async fn settle(reader: &mut impl SqlServerSession) -> culprit_protocol::SourceShutdown {
    culprit_protocol::SettledSession::settle_session(&mut ReadSettlement(reader)).await
}

/// An unsettled session cannot publish evidence, even if its query already returned rows.
pub async fn finish<T>(reader: &mut impl SqlServerSession, result: Result<T>) -> Result<T> {
    culprit_protocol::confirm_shutdown(settle(reader).await, result)
}

const APPLICATION_ROWS: usize = 10_000;

pub async fn rows<R: SqlServerSession>(reader: &mut R, sql: &str) -> Result<Vec<NativeRow>> {
    bounded_rows(reader, sql, vec![], APPLICATION_ROWS).await
}

/// Reserve one lookahead row so that a partial result is never published as a complete read.
pub async fn bounded_rows(
    reader: &mut impl SqlServerSession,
    sql: &str,
    parameters: Vec<SqlParameter>,
    limit: usize,
) -> Result<Vec<NativeRow>> {
    let lookahead = limit.checked_add(1).ok_or_else(|| CollectionStop::RowLimit.error())?;
    let rows = reader.query(sql, parameters, lookahead).await.map_err(ReadError::into_error)?;
    if rows.len() > limit {
        return Err(CollectionStop::RowLimit.error());
    }
    Ok(rows)
}
pub async fn one<R: SqlServerSession>(reader: &mut R, sql: &str) -> Result<NativeRow> {
    let rows = reader.query(sql, vec![], 2).await.map_err(ReadError::into_error)?;
    crate::row::only(&rows).cloned()
}

/// Whether a statement that was stopped left a transaction open. Its own reply can't say this, because the rest of it is
/// thrown away unread.
pub const TRANSACTION_COUNT: &str = "SELECT /* culprit */ @@TRANCOUNT AS open_transactions";

pub const CLOCK: &str = concat!(
    r#"SELECT /* culprit */ CONVERT(varchar(40),SYSUTCDATETIME(),127)+'Z' AS observed_at,
 "#,
    database_right!("'VIEW DEFINITION'"),
    r#" AS metadata_visibility"#
);

pub async fn clock<R: SqlServerSession>(reader: &mut R) -> Result<(String, bool)> {
    let rows = reader.query(CLOCK, vec![], 1).await.map_err(ReadError::into_error)?;
    let row = rows.first().ok_or_else(invalid_data)?;
    Ok((canonical_time(&text(row, "observed_at")?)?, integer(row, "metadata_visibility")? == 1))
}

#[cfg(test)]
mod tests;

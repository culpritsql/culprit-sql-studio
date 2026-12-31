#[cfg(test)]
mod admission_prerequisites;
mod after_stop;
use after_stop::AfterStop;
pub(crate) mod connection_work;
mod frozen;
pub(crate) use frozen::FrozenReader;
#[cfg(test)]
mod fixture_dispatch_tests;
#[cfg(any(test, feature = "native-test-support"))]
pub(crate) mod measurement;
#[cfg(test)]
mod native_tests;
mod output;
pub(crate) mod qualification;
#[cfg(test)]
mod refusal_tests;
#[cfg(test)]
mod results_tests;
pub(crate) mod session_work;
pub(crate) mod steps;
#[cfg(test)]
mod stopped_tests;
pub(crate) use output::ReadBatch;
use output::{AnswerLimits, Output, Results};
use std::{sync::Arc, time::Duration};

use culprit_driver_stream::{RetentionControl, next_stream_batch, session::StreamingCursor};
#[cfg(test)]
use culprit_model::ErrorCode;
use culprit_model::{
    Error, Result,
    error::{DatabaseFailure, StoppedRead, StoppedStatement, TimeLimit},
};
use culprit_mssql_knowledge::capture_recipes::CaptureRead;
pub(crate) use culprit_mssql_knowledge::session::SqlServerSession;
#[cfg(any(test, feature = "native-test-support"))]
pub(crate) use culprit_mssql_knowledge::session::one;
use culprit_mssql_knowledge::session::{LOCK_WAIT_MS, lock_wait_ms, stops_remaining_reads};
pub(crate) use culprit_mssql_knowledge::session::{ReadError, ReadResult};
use culprit_protocol::{
    CollectionBudget, CollectionStop,
    recipes::{ReadUse, WhenBusy},
};
use culprit_read::{Connecting, Ended, until_ended};
use futures_util::TryStreamExt;
use tiberius::{Query, QueryItem};

use crate::{
    conn::{MsClient, Pool},
    failure::Failure,
    stop,
    value::Rec,
};

#[cfg(test)]
use crate::value::Val;

pub(crate) use culprit_mssql_knowledge::sql_parameter::SqlParameter as Parameter;

pub(crate) fn bind_parameter<'a>(query: &mut Query<'a>, parameter: &'a Parameter) {
    match parameter {
        Parameter::Integer(value) => query.bind(*value),
        Parameter::Text(value) => query.bind(value.as_str()),
        Parameter::Binary8(value) => query.bind(value.as_slice()),
        Parameter::NullInteger => query.bind(None::<i64>),
        Parameter::NullText => query.bind(None::<&str>),
    }
}

/// The connection comes back with the answer whenever it can serve another statement.
type OwnedRead = tokio::task::JoinHandle<(Option<MsClient>, ReadResult<Results>)>;

// These observational handles follow one dispatched read; their existing finish/drop owners stay unchanged.
struct ReadObservations {
    metrics: crate::read_metrics::Metrics,
    template: Option<String>,
    connection_phase: Option<culprit_read::ReadConnectionPhaseGuard>,
}

struct ReadQuery {
    sql: String,
    parameters: Vec<Parameter>,
    limits: AnswerLimits,
    output: Output,
    admission: Option<Arc<qualification::Admission>>,
    profile: Option<culprit_read::NativeProfileGuard>,
}

enum QueryDispatch {
    Monitoring,
    #[cfg(any(test, feature = "native-test-support"))]
    OwnedApplication,
}
impl ReadQuery {
    fn new(
        sql: &str,
        parameters: Vec<Parameter>,
        limits: AnswerLimits,
        output: Output,
        dispatch: QueryDispatch,
        lock_wait_ms: u32,
    ) -> Self {
        let sql = match dispatch {
            QueryDispatch::Monitoring => {
                let batch = crate::statement_origin::monitoring_batch(sql);
                // Every read is a call of its own, so the session has its own wait back afterwards.
                if lock_wait_ms == LOCK_WAIT_MS { batch } else { format!("SET LOCK_TIMEOUT {lock_wait_ms};\n{batch}") }
            }
            #[cfg(any(test, feature = "native-test-support"))]
            QueryDispatch::OwnedApplication => sql.into(),
        };
        Self { sql, parameters, limits, output, admission: None, profile: None }
    }
}

/// What a session knows about a read that ended early.
#[derive(Default)]
pub(crate) struct SessionEnd {
    /// The last statement, if it failed.
    pub(crate) statement: Option<StoppedStatement>,
    /// The last statement, if it ended well. It is the one to name when its answer was refused.
    pub(crate) answered: Option<StoppedStatement>,
    pub(crate) limit: Option<TimeLimit>,
    /// How long it took to get a connection, or to fail at that. None when none was needed.
    pub(crate) connecting: Option<Duration>,
    pub(crate) connected: bool,
}

/// The transport owner also accounts for client work and captures the final native observation.
#[async_trait::async_trait]
pub(crate) trait NativeRead: SqlServerSession {
    fn source_metrics(&self) -> Option<crate::SourceReadMetrics> {
        None
    }
    fn session_end(&self) -> SessionEnd {
        SessionEnd::default()
    }
    /// Final independent measurement belongs to the successful cancellable finish path, never cleanup.
    async fn finish_measurement(&mut self) -> ReadResult<()> {
        Ok(())
    }
}

#[async_trait::async_trait]
pub(crate) trait NativeStreamRead: NativeRead {
    async fn begin_read(&mut self, query: culprit_mssql_knowledge::session::StreamQuery) -> ReadResult<()> {
        self.begin_stream(&query.sql, query.parameters, query.row_limit).await
    }
    async fn begin_stream(&mut self, sql: &str, parameters: Vec<Parameter>, row_limit: usize) -> ReadResult<()>;
    async fn next_batch(&mut self) -> ReadResult<ReadBatch>;
}

#[cfg(all(feature = "native-test-support", debug_assertions))]
pub(crate) mod scripted;
#[cfg(any(test, feature = "native-test-support"))]
impl NativeRead for culprit_mssql_knowledge::session::scripted::FakeRead {}
#[cfg(any(test, feature = "native-test-support"))]
impl NativeRead for culprit_mssql_knowledge::session::scripted::traced::TracedRead {}

pub(crate) struct ReadSession {
    /// Kept after the connection is lost.
    identity: Option<culprit_mssql_knowledge::lost_read::SessionIdentity>,
    #[cfg(all(feature = "native-test-support", debug_assertions))]
    script: Option<scripted::Session>,
    pool: Arc<Pool>,
    client: Option<MsClient>,
    budget: CollectionBudget,
    time: culprit_read::ReadTime,
    /// Which limit the running statement would run into first, and the one that ended the read before another began.
    next_limit: TimeLimit,
    hit_limit: Option<TimeLimit>,
    /// The new connection that a statement needed last, also when it came to nothing.
    connecting: Option<Connecting>,
    connected_after: Option<Duration>,
    queries: u32,
    active: Option<OwnedRead>,
    /// Whether somebody waits for that connection, or stopped waiting before it was there.
    acquiring: bool,
    cancellation_confirmed: bool,
    admission_closed: bool,
    after_stop: AfterStop,
    metrics: crate::read_metrics::Metrics,
    streaming: Option<StreamingCursor<Rec>>,
    connection_generation: u64,
    connection_work: Option<culprit_read::ReadConnectionRecorder>,
    first_query_attempt: Option<culprit_read::ReadConnectionAttemptRecorder>,
    native_work: session_work::SessionWork,
    admission: Option<Arc<qualification::Admission>>,
    session_setup: Option<qualification::SetupWork>,
    profile: Option<culprit_read::NativeProfileGuard>,
    uses: ReadUse,
    when_busy: WhenBusy,
    observation: Option<culprit_read::ReaderObservation<crate::ReaderWork>>,
    /// Whoever no longer wants the read waits until this session is closed.
    unanswered: culprit_read::Unanswered,
}

impl ReadSession {
    pub(crate) const SESSION_SETUP_QUERIES: u32 = 1;

    /// Reserve the owned session's SET batch from the same source allowance before native acquisition.
    pub(crate) fn budget_after_setup(mut budget: CollectionBudget) -> Result<CollectionBudget> {
        budget.max_queries = budget
            .max_queries
            .checked_sub(Self::SESSION_SETUP_QUERIES)
            .filter(|remaining| *remaining > 0)
            .ok_or_else(|| CollectionStop::QueryLimit.error())?;
        budget.validate()?;
        Ok(budget)
    }

    /// The session of a declared read, and what the read may spend. Its row says both.
    pub(crate) fn declared(
        pool: Arc<Pool>,
        read: &CaptureRead,
        requested: &CollectionBudget,
        profile: Option<culprit_read::NativeProfileGuard>,
    ) -> Result<(Self, CollectionBudget)> {
        let budget = crate::capture_budgets::of(read, requested);
        let session = Self::bounded_collection(pool, requested, budget.clone(), profile)?;
        Ok((session.answering(read), budget))
    }

    /// The check of the load on this session goes by what the row of this read says that it uses of the server.
    pub(crate) fn answering(mut self, read: &CaptureRead) -> Self {
        self.uses = read.uses.added();
        self
    }

    pub(crate) fn bounded_collection(
        pool: Arc<Pool>,
        requested: &CollectionBudget,
        bounded: CollectionBudget,
        profile: Option<culprit_read::NativeProfileGuard>,
    ) -> Result<Self> {
        let budget = crate::capture_budgets::approved(profile.is_some(), requested, bounded)?;
        Self::collection_with_profile(pool, budget, profile)
    }

    /// Collection limits include the held session's possible initial SET batch. This reservation is not a
    /// measured query or a new allowance on reuse; ordinary/manual readers retain their existing semantics.
    pub(crate) fn collection_with_profile(
        pool: Arc<Pool>,
        budget: CollectionBudget,
        profile: Option<culprit_read::NativeProfileGuard>,
    ) -> Result<Self> {
        let session = Self::collection(pool, budget)?;
        Ok(match profile {
            Some(profile) => session.with_profile(profile),
            None => session,
        })
    }

    pub(crate) fn collection(pool: Arc<Pool>, budget: CollectionBudget) -> Result<Self> {
        budget.validate()?;
        let mut owner = Self::new(pool, Self::budget_after_setup(budget)?);
        owner.connection_work = Some(Default::default());
        owner.when_busy = owner.pool.when_busy();
        Ok(owner)
    }

    /// Shared native leaf profiles count their reader work. Add the one setup slot only at collection's
    /// boundary, then intersect the original caller again so a small caller cannot fund additional work.
    pub(crate) fn budget_including_setup(
        requested: &CollectionBudget,
        mut reader_budget: CollectionBudget,
    ) -> CollectionBudget {
        reader_budget.max_queries = reader_budget.max_queries.saturating_add(Self::SESSION_SETUP_QUERIES);
        reader_budget.intersection(requested)
    }

    pub(crate) fn application(pool: Arc<Pool>) -> Self {
        Self::new(pool, Self::application_budget())
    }
    pub(crate) fn application_budget() -> CollectionBudget {
        culprit_mssql_knowledge::scan::application_budget()
    }
    pub(crate) fn new(pool: Arc<Pool>, budget: CollectionBudget) -> Self {
        let observation = pool.observation.as_ref().map(|observer| observer.reader_started(pool.engine()));
        let observed = observation.is_some();
        let grammar = pool.engine().grammar();
        Self {
            #[cfg(all(feature = "native-test-support", debug_assertions))]
            script: pool.script.as_ref().map(scripted::Slot::claim),
            time: culprit_read::ReadTime::new(&budget, pool.sessions.clone()),
            pool,
            identity: None,
            client: None,
            budget,
            next_limit: TimeLimit::Statement,
            hit_limit: None,
            connecting: None,
            connected_after: None,
            queries: 0,
            active: None,
            acquiring: false,
            cancellation_confirmed: true,
            admission_closed: false,
            after_stop: AfterStop::default(),
            metrics: crate::read_metrics::Metrics::with_grammar(grammar),
            streaming: None,
            connection_generation: 0,
            connection_work: observed.then(Default::default),
            first_query_attempt: None,
            native_work: session_work::SessionWork::default(),
            admission: None,
            profile: None,
            // As long as it answers no declared read.
            uses: ReadUse::EVERYTHING,
            when_busy: WhenBusy::default(),
            session_setup: observed.then(qualification::SetupWork::observation),
            observation,
            unanswered: culprit_read::Unanswered::begin(),
        }
    }

    pub(crate) fn with_profile(mut self, profile: culprit_read::NativeProfileGuard) -> Self {
        self.session_setup = Some(qualification::SetupWork::for_profile(profile.clone()));
        self.profile = Some(profile);
        self
    }

    fn observe_work(&self) {
        let Some(observer) = &self.observation else {
            return;
        };
        let work = crate::ReaderWork {
            source: self.source_metrics(),
            setup: self.session_setup.as_ref().map(qualification::SetupWork::snapshot),
        };
        (observer.checkpoint)(self.queries, Some(work));
    }

    fn client_metrics(&self) -> Option<culprit_protocol::read_metrics::ClientReadMetrics> {
        let mut client = self.metrics.snapshot()?;
        client.connection_work = self.connection_work.as_ref().and_then(|work| work.snapshot()).map(Box::new);
        Some(client)
    }

    pub(crate) fn source_metrics(&self) -> Option<crate::SourceReadMetrics> {
        Some(crate::SourceReadMetrics::unqualified(self.client_metrics()?, self.native_work.snapshot()))
    }

    pub(crate) fn queries(&self) -> u32 {
        self.queries
    }

    fn end(&self) -> SessionEnd {
        let (statement, asked) = self.metrics.stopped().unzip();
        let timed_out = asked.flatten() == Some(CollectionStop::TimedOut);
        SessionEnd {
            statement,
            answered: self.metrics.answered(),
            limit: self.hit_limit.or(timed_out.then_some(self.next_limit)),
            connecting: self.connected_after.or_else(|| self.connecting.as_ref().and_then(Connecting::took)),
            connected: self.connected_after.is_some(),
        }
    }

    fn owned_connection_generation(&self) -> Option<u64> {
        #[cfg(all(feature = "native-test-support", debug_assertions))]
        if let Some(script) = &self.script {
            return script.generation();
        }
        (self.connection_generation > 0
            && self.cancellation_confirmed
            && !self.acquiring
            && (self.client.is_some() || self.active.is_some()))
        .then_some(self.connection_generation)
    }

    pub(crate) async fn query(
        &mut self,
        sql: &str,
        parameters: Vec<Parameter>,
        row_limit: usize,
    ) -> std::result::Result<Vec<Rec>, ReadError> {
        self.query_with_dispatch(sql, parameters, row_limit, QueryDispatch::Monitoring).await
    }
    #[cfg(any(test, feature = "native-test-support"))]
    pub(crate) async fn owned_application_probe(
        &mut self,
        probe: &crate::test_support::query_store_probes::OwnedApplicationProbe,
    ) -> ReadResult<Vec<Rec>> {
        if !probe.authorizes_pool(&self.pool) {
            return Err(ReadError::Stopped(CollectionStop::InvalidPage));
        }
        self.query_with_dispatch(probe.sql(), vec![], 1, QueryDispatch::OwnedApplication).await
    }
    async fn query_with_dispatch(
        &mut self,
        sql: &str,
        parameters: Vec<Parameter>,
        row_limit: usize,
        dispatch: QueryDispatch,
    ) -> ReadResult<Vec<Rec>> {
        #[cfg(all(feature = "native-test-support", debug_assertions))]
        if self.script.is_some() {
            let query = scripted::Question::Statement(row_limit);
            return self.scripted_query(sql, parameters, query).await.map(|rows| rows.into_iter().flatten().collect());
        }
        self.prove_no_transaction().await?;
        self.run(sql, parameters, row_limit, dispatch).await
    }
    pub(crate) async fn query_results(
        &mut self,
        sql: &str,
        parameters: Vec<Parameter>,
        row_limits: &[usize],
    ) -> ReadResult<Vec<Vec<Rec>>> {
        #[cfg(all(feature = "native-test-support", debug_assertions))]
        if self.script.is_some() {
            return self.scripted_query(sql, parameters, scripted::Question::Batch(row_limits)).await;
        }
        self.prove_no_transaction().await?;
        let limits = AnswerLimits::of_batch(row_limits, self.budget.page_bytes);
        let answer = self.answer(sql, parameters, limits, QueryDispatch::Monitoring).await?;
        answer.of_batch(row_limits.len())
    }
    async fn run(
        &mut self,
        sql: &str,
        parameters: Vec<Parameter>,
        row_limit: usize,
        dispatch: QueryDispatch,
    ) -> ReadResult<Vec<Rec>> {
        let limits = AnswerLimits::of_statement(row_limit, self.budget.page_bytes);
        self.answer(sql, parameters, limits, dispatch).await.map(Results::of_statement)
    }
    async fn answer(
        &mut self,
        sql: &str,
        parameters: Vec<Parameter>,
        limits: AnswerLimits,
        dispatch: QueryDispatch,
    ) -> ReadResult<Results> {
        let owner = self.start(sql, parameters, limits, Output::buffered(), dispatch).await?;
        culprit_read::until_settled(self.finish_active(), owner).await
    }
    pub(crate) async fn begin_stream(
        &mut self,
        sql: &str,
        parameters: Vec<Parameter>,
        row_limit: usize,
    ) -> ReadResult<()> {
        if self.streaming.is_some() {
            return Err(ReadError::Stopped(CollectionStop::CancellationUnconfirmed));
        }
        if self.after_stop != AfterStop::Nothing {
            return Err(ReadError::Stopped(CollectionStop::TimedOut));
        }
        let (output, receiver) = Output::streaming(self.budget.page_rows as usize, self.budget.page_bytes as usize);
        #[cfg(all(feature = "native-test-support", debug_assertions))]
        if self.script.is_some() {
            let (owner, generation) =
                self.start_scripted_stream(sql, parameters, row_limit, self.budget.total_bytes as usize, output)?;
            self.streaming = Some(StreamingCursor::new(owner, receiver, generation));
            return Ok(());
        }
        let limits = AnswerLimits::of_statement(row_limit, self.budget.total_bytes);
        let owner = self.start(sql, parameters, limits, output, QueryDispatch::Monitoring).await?;
        self.streaming = Some(StreamingCursor::new(owner, receiver, Some(self.connection_generation)));
        Ok(())
    }
    pub(crate) async fn next_batch(&mut self) -> ReadResult<ReadBatch> {
        next_stream_batch!(
            self.streaming,
            self.finish_active().await.map(|_| ()),
            ReadError::Stopped(CollectionStop::InvalidPage)
        )
    }
    async fn start(
        &mut self,
        sql: &str,
        parameters: Vec<Parameter>,
        limits: AnswerLimits,
        output: Output,
        dispatch: QueryDispatch,
    ) -> ReadResult<tokio::sync::oneshot::Sender<()>> {
        let acquire_timeout = self.admit()?;
        let client = match self.client.take() {
            Some(client) => client,
            None => self.acquire(acquire_timeout).await?,
        };
        let timeout = self.remaining_statement_time()?;
        if let Some(profile) = &self.profile
            && let Err(error) = profile.check_connection(Some(self.connection_generation))
        {
            self.client = Some(client);
            return Err(ReadError::Source(error));
        }
        let (owner, cancelled) = tokio::sync::oneshot::channel::<()>();
        // The task owns the socket until result completion or Attention acknowledgement/disconnect. Dropping the
        // caller requests cancellation instead of dropping a future while leaving SQL work running on the server.
        let wait = lock_wait_ms(self.budget.statement_timeout_ms);
        #[cfg(all(feature = "native-test-support", debug_assertions))]
        let reworded = self.pool.reworded.map(|reword| reword(sql));
        #[cfg(all(feature = "native-test-support", debug_assertions))]
        let sql = reworded.as_deref().unwrap_or(sql);
        let mut query = ReadQuery::new(sql, parameters, limits, output, dispatch, wait);
        query.admission = self.admission.clone();
        query.profile = self.profile.clone();
        let transport = self.pool.transport_owner();
        let template = self.metrics.begin(sql);
        let connection_phase = self.first_query_attempt.take().map(|attempt| {
            attempt.phase(
                culprit_protocol::ReadConnectionStage::FirstQuery,
                Some(culprit_model::plan::digest(sql.as_bytes())),
            )
        });
        self.active = Some(tokio::spawn(read_owned(
            client,
            query,
            timeout,
            cancelled,
            transport,
            ReadObservations { metrics: self.metrics.clone(), template, connection_phase },
        )));
        Ok(owner)
    }
    async fn finish_active(&mut self) -> ReadResult<Results> {
        #[cfg(all(feature = "native-test-support", debug_assertions))]
        if self.script.as_ref().is_some_and(scripted::Session::has_active) {
            return self.finish_scripted_active().await;
        }
        let joined = self.active.as_mut().expect("the session owns its task").await;
        self.active.take();
        let (client, result) =
            joined.unwrap_or_else(|_| (None, Err(ReadError::Stopped(CollectionStop::CancellationUnconfirmed))));
        if result.as_ref().is_err_and(ReadError::is_unconfirmed) {
            self.cancellation_confirmed = false;
            self.pool.mark_uncertain();
        }
        self.client = client;
        if self.client.is_none() {
            self.session_ended(&result);
        } else if result.as_ref().is_err_and(|error| error.stop() == Some(CollectionStop::TimedOut)) {
            self.after_stop = self.after_stop.stopped_at(self.next_limit);
        }
        self.observe_work();
        result
    }

    fn session_ended<T>(&self, result: &ReadResult<T>) {
        if let (Some(profile), Err(cause)) = (&self.profile, result) {
            match cause {
                ReadError::Source(error) => profile.session_ended(error),
                ReadError::Stopped(reason) => profile.session_ended(&reason.error()),
            }
        }
    }

    fn admit(&mut self) -> ReadResult<Duration> {
        self.pool.ensure_available().map_err(|_| ReadError::Stopped(CollectionStop::CancellationUnconfirmed))?;
        if self.acquiring && !self.left_a_statement() {
            return Err(ReadError::Stopped(CollectionStop::Cancelled));
        }
        self.cancellation_confirmed &= !self.acquiring;
        if self.active.is_some() {
            return Err(ReadError::Stopped(CollectionStop::CancellationUnconfirmed));
        }
        #[cfg(all(feature = "native-test-support", debug_assertions))]
        if self.script.as_ref().is_some_and(scripted::Session::has_active) {
            return Err(ReadError::Stopped(CollectionStop::CancellationUnconfirmed));
        }
        if !self.cancellation_confirmed {
            return Err(ReadError::Stopped(CollectionStop::CancellationUnconfirmed));
        }
        if self.admission_closed {
            return Err(ReadError::Stopped(CollectionStop::InvalidPage));
        }
        if self.after_stop == AfterStop::Ended {
            return Err(ReadError::Stopped(CollectionStop::TimedOut));
        }
        if let Some(profile) = &self.profile {
            profile.check_connection(self.owned_connection_generation()).map_err(ReadError::Source)?;
        }
        if self.queries >= self.budget.max_queries {
            return Err(ReadError::Stopped(CollectionStop::QueryLimit));
        }
        let remaining = self.remaining_total_time()?;
        if let Some(admission) = &self.admission {
            admission.start().map_err(ReadError::Stopped)?;
        }
        self.queries += 1;
        self.observe_work();
        Ok(remaining)
    }
    async fn acquire(&mut self, timeout: Duration) -> ReadResult<MsClient> {
        // A dropped acquire may have sent the settings of the session. Without a returned driver there is no
        // acknowledgement channel, so close/admission must retain the uncertainty instead of starting replacement work.
        let generation =
            self.connection_generation.checked_add(1).ok_or(ReadError::Stopped(CollectionStop::QueryLimit))?;
        self.acquiring = true;
        let connecting = self.pool.connecting();
        self.connecting = Some(connecting.clone());
        self.connected_after = None;
        if self.admission.is_some() && self.session_setup.is_none() {
            self.acquiring = false;
            return Err(ReadError::Stopped(CollectionStop::SourceChanged));
        }
        let attempt = self.connection_work.as_ref().map(|work| work.begin());
        let phase = attempt.as_ref().map(|attempt| attempt.phase(culprit_protocol::ReadConnectionStage::Acquire, None));
        let before = self.time.remaining();
        let acquisition = self.pool.get_observed(self.session_setup.as_ref(), attempt.as_ref(), &connecting);
        // The settings that were sent to a new session are answered even if nobody wants the read any more.
        let unanswered = &self.unanswered;
        let nothing_sent = async {
            unanswered.stop_asked().await;
            if connecting.may_run() {
                std::future::pending().await
            }
        };
        let mut stop = CollectionStop::TimedOut;
        let result = tokio::select! {
            biased;
            result = self.time.limit(timeout, acquisition) => result,
            () = nothing_sent => { stop = CollectionStop::Cancelled; None }
        };
        self.acquiring = false;
        let result = match result {
            Some(Ok(client)) => {
                self.connected_after = Some(before.saturating_sub(self.time.remaining()));
                self.identity = client.identity().cloned();
                self.connection_generation = generation;
                self.native_work.generation(generation);
                if let Some(attempt) = &attempt {
                    attempt.acquired(generation);
                }
                self.first_query_attempt = attempt;
                Ok(client)
            }
            Some(Err(error)) => Err(ReadError::Source(error)),
            None if connecting.may_run() => {
                self.cancellation_confirmed = false;
                self.pool.mark_uncertain();
                Err(self.out_of_time())
            }
            None => {
                if stop == CollectionStop::TimedOut {
                    self.hit_limit = Some(TimeLimit::Capture);
                }
                Err(ReadError::Source(self.pool.give_up(&connecting, stop).await))
            }
        };
        if let Some(phase) = phase {
            phase.finish(connection_work::outcome(&result));
        }
        result
    }

    /// Whether the caller stopped waiting for a new connection after its first statement was sent.
    fn left_a_statement(&self) -> bool {
        self.acquiring && self.connecting.as_ref().is_some_and(Connecting::may_run)
    }

    /// The whole read has used up its time before the next statement.
    fn out_of_time(&mut self) -> ReadError {
        self.hit_limit = Some(TimeLimit::Capture);
        ReadError::Stopped(CollectionStop::TimedOut)
    }

    fn remaining_total_time(&mut self) -> ReadResult<Duration> {
        let timeout = self.time.remaining();
        if timeout.is_zero() { Err(self.out_of_time()) } else { Ok(timeout) }
    }

    fn remaining_statement_time(&mut self) -> ReadResult<Duration> {
        let (total, statement) =
            (self.remaining_total_time()?, Duration::from_millis(self.budget.statement_timeout_ms.into()));
        self.next_limit = if statement <= total { TimeLimit::Statement } else { TimeLimit::Capture };
        Ok(total.min(statement))
    }

    pub(crate) fn session_identity(&self) -> Option<&culprit_mssql_knowledge::lost_read::SessionIdentity> {
        self.identity.as_ref()
    }

    pub(crate) async fn close(&mut self) -> culprit_protocol::SourceShutdown {
        // Settlement can be interrupted and resumed. The session stops accepting work before the first await.
        self.admission_closed = true;
        #[cfg(all(feature = "native-test-support", debug_assertions))]
        if self.script.is_some() && self.streaming.is_some() {
            self.cancellation_confirmed = false;
        }
        self.settle_native().await;
        #[cfg(all(feature = "native-test-support", debug_assertions))]
        if let Some(script) = &mut self.script
            && script.close().await == culprit_protocol::SourceShutdown::Unconfirmed
        {
            self.cancellation_confirmed = false;
        }
        // A session with a stopped statement served its own question. No other one gets it.
        if let Some(client) = self.client.take()
            && self.cancellation_confirmed
            && self.after_stop == AfterStop::Nothing
        {
            self.pool.put(client);
        }
        if !self.cancellation_confirmed {
            self.pool.mark_uncertain();
        }
        let shutdown = self.pool.source_shutdown();
        self.native_work.close(shutdown, self.connection_generation);
        self.observe_work();
        if let Some(observer) = self.observation.take() {
            (observer.settle)(shutdown);
        }
        shutdown
    }

    async fn settle_native(&mut self) {
        // Release both the cancellation sender and any blocked channel delivery before joining the native owner.
        self.streaming.take();
        if self.left_a_statement() {
            self.cancellation_confirmed = false;
        } else if self.acquiring {
            self.pool.nothing_sent().await;
        }
        self.acquiring = false;
        #[cfg(all(feature = "native-test-support", debug_assertions))]
        if self.script.as_ref().is_some_and(scripted::Session::has_active) {
            let _ = self.finish_scripted_active().await;
        }
        if self.active.is_some() {
            // Keep the handle in this owner across await: cancelling close must not admit replacement SQL.
            // finish_active records shutdown uncertainty; the return value is represented by SourceShutdown below.
            let _ = self.finish_active().await;
        }
    }

    pub(crate) async fn finish<T>(&mut self, result: Result<T>) -> Result<T> {
        culprit_mssql_knowledge::session::finish(self, result).await
    }

    /// For a read that no capture belongs to. `asked` is what its caller knows, and the session adds the statement.
    pub(crate) async fn finish_located<T>(&mut self, result: Result<T>, asked: StoppedRead) -> Result<T> {
        let result = self.finish(result).await;
        let SessionEnd { statement, answered, limit, .. } = self.end();
        let refused = result.as_ref().err().is_some_and(|error| error.refused_answer().is_some());
        let statement = statement.or(answered.filter(|_| refused));
        culprit_read::locate_stop(result, Some(StoppedRead { statement, limit, ..asked }))
    }
}

impl Drop for ReadSession {
    fn drop(&mut self) {
        self.observe_work();
        #[cfg(all(feature = "native-test-support", debug_assertions))]
        if self.script.as_ref().is_some_and(scripted::Session::pending) {
            self.pool.mark_uncertain();
        }
        if self.left_a_statement() || self.active.is_some() || !self.cancellation_confirmed {
            self.pool.mark_uncertain();
        }
    }
}

#[async_trait::async_trait]
impl SqlServerSession for ReadSession {
    fn read_binding(&self) -> Option<&dyn culprit_protocol::text_query::ReadBinding> {
        self.profile.as_ref().map(|guard| guard as &dyn culprit_protocol::text_query::ReadBinding)
    }

    fn observe_session_work(&mut self, observation: session_work::Observation) {
        self.native_work.observe(observation);
    }

    fn declared_use(&self) -> ReadUse {
        self.uses
    }

    fn when_busy(&self) -> WhenBusy {
        self.when_busy
    }

    fn measured_loads(&mut self, loads: culprit_protocol::read_metrics::ReadLoads) {
        self.metrics.measured_loads(loads);
    }

    fn engine(&self) -> culprit_model::Engine {
        self.pool.engine()
    }

    async fn query(&mut self, sql: &str, parameters: Vec<Parameter>, row_limit: usize) -> ReadResult<Vec<Rec>> {
        ReadSession::query(self, sql, parameters, row_limit).await
    }
    async fn query_results(
        &mut self,
        sql: &str,
        parameters: Vec<Parameter>,
        row_limits: &[usize],
    ) -> ReadResult<Vec<Vec<Rec>>> {
        ReadSession::query_results(self, sql, parameters, row_limits).await
    }
    fn queries(&self) -> u32 {
        self.queries()
    }
    #[cfg(all(feature = "native-test-support", debug_assertions))]
    fn now(&self) -> std::time::Instant {
        self.script.as_ref().map_or_else(std::time::Instant::now, |script| script.clock.now())
    }
    fn connection_generation(&self) -> Option<u64> {
        self.owned_connection_generation()
    }
    async fn close(&mut self) -> culprit_protocol::SourceShutdown {
        ReadSession::close(self).await
    }
}

impl NativeRead for ReadSession {
    fn source_metrics(&self) -> Option<crate::SourceReadMetrics> {
        ReadSession::source_metrics(self)
    }
    fn session_end(&self) -> SessionEnd {
        self.end()
    }
}

#[async_trait::async_trait]
impl NativeStreamRead for ReadSession {
    async fn begin_stream(&mut self, sql: &str, parameters: Vec<Parameter>, row_limit: usize) -> ReadResult<()> {
        ReadSession::begin_stream(self, sql, parameters, row_limit).await
    }
    async fn next_batch(&mut self) -> ReadResult<ReadBatch> {
        ReadSession::next_batch(self).await
    }
}

pub(crate) enum ReadOutcome {
    Completed(Results),
    QuiescentStop(CollectionStop),
    /// SQL Server's complete answer is this error.
    Refused(Error),
    NeedsAttention(ReadError),
}

async fn finish_or_interrupt<E: Into<Failure<ReadError>>>(
    work: impl std::future::Future<Output = std::result::Result<Results, E>>,
    timeout: Duration,
    mut cancelled: tokio::sync::oneshot::Receiver<()>,
    retention: RetentionControl,
    progress: &crate::read_metrics::Progress,
) -> ReadOutcome {
    let stopping = || {
        retention.discard();
        progress.rows.load(std::sync::atomic::Ordering::Relaxed) > 0
    };
    match until_ended(work, timeout, &mut cancelled, stopping).await {
        Ended::Itself(Ok(answer)) => ReadOutcome::Completed(answer),
        Ended::Itself(Err(failure)) => match failure.into() {
            Failure::Refused(error) => ReadOutcome::Refused(error),
            Failure::Unsettled(error) => ReadOutcome::NeedsAttention(error),
        },
        // No new request starts, and cancelled rows are never accepted as a page.
        Ended::Unsent(reason) | Ended::Stopped(reason, Some(Ok(_))) => ReadOutcome::QuiescentStop(reason),
        Ended::Stopped(reason, _) => ReadOutcome::NeedsAttention(ReadError::Stopped(reason)),
    }
}

/// Nobody confirmed that the statement stopped. The record still says what went wrong first.
fn unconfirmed(cause: ReadError) -> ReadError {
    let error = CollectionStop::CancellationUnconfirmed.error();
    let database = |kind| culprit_model::error::FailureClass::Database { kind, code: None };
    ReadError::Source(match cause {
        ReadError::Source(cause) => error.with_diagnostic_from(&cause),
        ReadError::Stopped(CollectionStop::TimedOut) => error.with_class(database(DatabaseFailure::Timeout)),
        ReadError::Stopped(CollectionStop::Cancelled) => error.with_class(database(DatabaseFailure::Cancelled)),
        ReadError::Stopped(_) => error,
    })
}

async fn read_owned(
    mut client: MsClient,
    query: ReadQuery,
    timeout: Duration,
    cancelled: tokio::sync::oneshot::Receiver<()>,
    transport: Option<Arc<dyn culprit_protocol::connection::ConnectionTransport>>,
    observations: ReadObservations,
) -> (Option<MsClient>, ReadResult<Results>) {
    // An SSH route must outlive the caller until Attention acknowledgement or disconnect.
    let _transport = transport;
    let ReadObservations { metrics, template, connection_phase } = observations;
    let started = std::time::Instant::now();
    let progress = Arc::new(crate::read_metrics::Progress::default());
    let retention = query.output.retention_control();
    let holds_session = query.profile.is_some();
    let outcome = if query.profile.as_ref().is_some_and(|profile| profile.ensure_active().is_err()) {
        ReadOutcome::QuiescentStop(CollectionStop::SourceChanged)
    } else {
        finish_or_interrupt(read(&mut client, query, progress.clone()), timeout, cancelled, retention, &progress).await
    };
    let mut accounting = crate::read_metrics::requested(&outcome);
    let (client, result) = match outcome {
        ReadOutcome::Completed(answer) => (Some(client), Ok(answer)),
        ReadOutcome::QuiescentStop(reason) => {
            let keep = holds_session && reason == CollectionStop::TimedOut && stop::confirmed(&mut client).await;
            (keep.then_some(client), Err(ReadError::Stopped(reason)))
        }
        ReadOutcome::NeedsAttention(error) if progress.drained.load(std::sync::atomic::Ordering::Relaxed) => {
            (None, Err(error))
        }
        ReadOutcome::Refused(error) => {
            // The answer proves that the statement ended. The connection serves the next one only once it also
            // confirms the stop.
            let keep = !stops_remaining_reads(&error) && stop::confirmed(&mut client).await;
            (keep.then_some(client), Err(ReadError::Source(error)))
        }
        ReadOutcome::NeedsAttention(error) => {
            if stop::confirmed(&mut client).await {
                let keep = holds_session && matches!(error, ReadError::Stopped(CollectionStop::TimedOut));
                (keep.then_some(client), Err(error))
            } else {
                (None, Err(unconfirmed(error)))
            }
        }
    };
    accounting.failed = result.is_err();
    accounting.unconfirmed = result.as_ref().is_err_and(ReadError::is_unconfirmed);
    metrics.finish(template.as_deref(), started.elapsed(), &progress, &accounting);
    if let Some(phase) = connection_phase {
        phase.finish(connection_work::outcome(&result));
    }
    (client, result)
}

async fn read(
    client: &mut MsClient,
    request: ReadQuery,
    progress: Arc<crate::read_metrics::Progress>,
) -> std::result::Result<Results, Failure<ReadError>> {
    let ReadQuery { sql, parameters, mut limits, mut output, admission, profile: _ } = request;
    let mut query = Query::new(&sql);
    for parameter in &parameters {
        bind_parameter(&mut query, parameter);
    }
    let mut stream = query.query(&mut **client).await?;
    while let Some(item) = stream.try_next().await? {
        match item {
            QueryItem::Metadata(_) => {
                limits.begin_result()?;
                output.result_begins();
            }
            QueryItem::Row(row) => {
                // Hand the socket to Attention at a complete row boundary. Reading on until
                // the grace timer expires can drop the decoder partway through the next row.
                if output.discarding() {
                    return Err(ReadError::Stopped(CollectionStop::Cancelled).into());
                }
                limits.row_started()?;
                let row = crate::value::from_owned_tds(row);
                progress.row_arrived();
                let row_bytes = row.value_bytes();
                progress.bytes.fetch_add(row_bytes as u64, std::sync::atomic::Ordering::Relaxed);
                if let Some(admission) = &admission {
                    admission.charge(row_bytes).map_err(ReadError::Stopped)?;
                }
                limits.charge_values(row_bytes)?;
                output.push(row, row_bytes).await?;
            }
        }
    }
    // Final delivery may still face consumer backpressure, but the database statement is now fully drained.
    progress.drained.store(true, std::sync::atomic::Ordering::Relaxed);
    Ok(output.finish().await)
}

pub(crate) use culprit_mssql_knowledge::row::invalid_data;
#[cfg(any(test, feature = "native-test-support"))]
pub(crate) use culprit_mssql_knowledge::row::{
    boolean, integer, optional_boolean, optional_counter, optional_integer, optional_signed_integer, optional_text,
    signed_integer, text,
};

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_read::{DRAIN_GRACE, STREAMING_DRAIN_GRACE};
    use tokio::time::Instant;

    #[test]
    fn live_scan_sessions_share_query_store_limits_and_bound_resource_history_independently() {
        use culprit_mssql_knowledge::{resources::reads::history::MAX_RETAINED_SAMPLES, scan::ScanSessions};

        let pool = Arc::new(Pool::new(tiberius::Config::new(), None));
        let provider = crate::test_support::scan_provider(pool.clone(), "fixture.invalid", 1433);
        let scan = crate::collect::Scan(&provider);
        let interactive = crate::query_store::reader::open(pool.clone());
        let expected = CollectionBudget { total_timeout_ms: 120_000, ..scan.application().budget.clone() };
        expected.validate().unwrap();
        assert_eq!(scan.query_store().session().budget, expected);
        assert_eq!(interactive.session().budget, expected);
        assert_eq!(scan.operations().budget, expected);

        let history = scan.resource_history();
        history.budget.validate().unwrap();
        assert_eq!(history.budget.max_queries, 1);
        assert_eq!(history.budget.max_snapshot_rows, MAX_RETAINED_SAMPLES);
        assert_eq!(history.budget.total_timeout_ms, 10_000);
        assert_eq!(pool.source_shutdown(), culprit_protocol::SourceShutdown::Quiescent);
    }

    struct StalledLogin {
        pool: Arc<Pool>,
        accepted: tokio::sync::oneshot::Receiver<()>,
        release: tokio::sync::oneshot::Sender<()>,
        server: tokio::task::JoinHandle<()>,
    }
    async fn stalled_login() -> StalledLogin {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (accepted, entered) = tokio::sync::oneshot::channel();
        let (release, released) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let _ = accepted.send(());
            let _ = released.await;
            drop(socket);
        });
        let mut config = tiberius::Config::new();
        config.host("127.0.0.1");
        config.port(port);
        config.authentication(tiberius::AuthMethod::sql_server("fixture", "fixture-password"));
        StalledLogin { pool: Arc::new(Pool::new(config, None)), accepted: entered, release, server }
    }
    #[test]
    fn collection_requires_a_source_slot_after_setup_without_changing_ordinary_reader_semantics() {
        let pool = Arc::new(Pool::new(tiberius::Config::new(), None));
        let budget = CollectionBudget { max_queries: 1, ..Default::default() };
        let Err(error) = ReadSession::collection(pool.clone(), budget) else { panic!("no source allowance") };
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::QueryLimit);
        assert_eq!(pool.source_shutdown(), culprit_protocol::SourceShutdown::Quiescent);
        for maximum in [0, CollectionBudget::upper_limits().max_queries + 1] {
            let budget = CollectionBudget { max_queries: maximum, ..Default::default() };
            assert!(ReadSession::collection(pool.clone(), budget).is_err(), "invalid original totals cannot heal");
        }
        let budget = CollectionBudget { max_queries: 1, ..Default::default() };
        let mut ordinary = ReadSession::new(pool, budget);
        assert!(ordinary.admit().is_ok());
        assert_eq!(ordinary.queries(), 1, "ordinary reader-only allowances remain explicit");
        let load = culprit_model::MeasuredLoad {
            scope: culprit_model::MeasurementScope::Server,
            resource: culprit_model::LimitedResource::Cpu,
        };
        ordinary.measured_loads(culprit_protocol::read_metrics::ReadLoads::passed(vec![load]));
        let recorded = ordinary.source_metrics().unwrap().client.measured_loads.passed;
        assert_eq!(recorded, [load], "its load check says what it measured");
        assert_eq!(ordinary.declared_use(), ReadUse::EVERYTHING, "it answers no declared read");
    }

    #[test]
    fn only_the_reads_of_the_collector_go_past_a_busy_server_and_only_until_the_next_one_is_told_otherwise() {
        let pool = Arc::new(Pool::new(tiberius::Config::new(), None));
        let collected = || ReadSession::collection(pool.clone(), CollectionBudget::default()).unwrap().when_busy();
        assert_eq!(collected(), WhenBusy::WaitsForRoom);
        pool.next_read_when_busy(WhenBusy::GoesAnyway);
        assert_eq!(collected(), WhenBusy::GoesAnyway);
        assert_eq!(ReadSession::application(pool.clone()).when_busy(), WhenBusy::WaitsForRoom);
        pool.next_read_when_busy(WhenBusy::WaitsForRoom);
        assert_eq!(collected(), WhenBusy::WaitsForRoom);
    }

    #[test]
    fn collection_profile_totals_intersect_the_original_caller_and_reserve_setup_once() {
        for maximum in [1, 2, 11, 12, 13] {
            let caller = CollectionBudget { max_queries: maximum, ..Default::default() };
            let native = culprit_mssql_knowledge::scan::areas::request_memory::bounded_budget(&caller);
            let total = ReadSession::budget_including_setup(&caller, native);
            assert_eq!(total.max_queries, maximum.min(12));
            let rebound = ReadSession::budget_including_setup(
                &total,
                culprit_mssql_knowledge::scan::areas::request_memory::bounded_budget(&total),
            );
            assert_eq!(rebound, total, "repeated recipe/source clamping cannot renew the setup allowance");
            if maximum > 1 {
                let reader =
                    ReadSession::collection(Arc::new(Pool::new(tiberius::Config::new(), None)), total).unwrap();
                assert_eq!(reader.budget.max_queries, maximum.min(12) - ReadSession::SESSION_SETUP_QUERIES);
                assert_eq!(reader.queries(), 0);
                assert!(reader.source_metrics().is_none_or(|metrics| {
                    metrics.client.templates.is_empty()
                        && metrics.client.active_tasks == 0
                        && metrics.client.untracked_tasks == 0
                }));
            }
        }
    }

    #[tokio::test]
    async fn unused_collection_reservation_does_not_invent_native_setup_work_or_renew_on_close() {
        let pool = Arc::new(Pool::new(tiberius::Config::new(), None));
        let mut reader =
            ReadSession::collection(pool, CollectionBudget { max_queries: 2, ..Default::default() }).unwrap();
        assert_eq!(reader.queries(), 0);
        assert!(reader.source_metrics().is_none_or(|metrics| {
            metrics.client.templates.is_empty()
                && metrics.client.active_tasks == 0
                && metrics.client.untracked_tasks == 0
        }));
        assert_eq!(reader.close().await, culprit_protocol::SourceShutdown::Quiescent);
        assert_eq!(reader.close().await, culprit_protocol::SourceShutdown::Quiescent);
        assert_eq!(reader.queries(), 0);
        assert!(reader.source_metrics().is_none_or(|metrics| {
            metrics.client.templates.is_empty()
                && metrics.client.active_tasks == 0
                && metrics.client.untracked_tasks == 0
        }));
        assert_eq!(reader.budget.max_queries, 1);
    }

    #[tokio::test]
    async fn a_login_that_nobody_waits_for_any_more_admits_the_next_collection() {
        let mut fixture = stalled_login().await;
        let mut original =
            ReadSession::collection(fixture.pool.clone(), CollectionBudget { max_queries: 2, ..Default::default() })
                .unwrap();
        {
            let query = original.query("SELECT 1", vec![], 1);
            tokio::pin!(query);
            tokio::select! {
                _=tokio::time::sleep(Duration::from_secs(2))=>panic!("loopback login was not reached"),
                _=&mut fixture.accepted=>{},
                _=&mut query=>panic!("the stalled login cannot finish a source query"),
            }
        }
        assert!(matches!(original.admit(), Err(ReadError::Stopped(CollectionStop::Cancelled))), "its caller has left");
        assert_eq!(original.close().await, culprit_protocol::SourceShutdown::Quiescent);
        let budget =
            CollectionBudget { max_queries: 2, statement_timeout_ms: 80, total_timeout_ms: 80, ..Default::default() };
        let mut replacement = ReadSession::collection(fixture.pool, budget).unwrap();
        let refused = replacement.query("SELECT 2", vec![], 1).await.unwrap_err();
        assert_eq!(refused.stop(), Some(CollectionStop::NoConnection), "it tried a login of its own");
        assert_eq!(replacement.close().await, culprit_protocol::SourceShutdown::Quiescent);
        let _ = fixture.release.send(());
        fixture.server.await.unwrap();
    }

    #[tokio::test]
    async fn timing_out_during_login_leaves_nothing_on_the_server() {
        let fixture = stalled_login().await;
        let budget = CollectionBudget { statement_timeout_ms: 20, total_timeout_ms: 20, ..Default::default() };
        let mut session = ReadSession::new(fixture.pool, budget);
        let error = session.query("SELECT 1", vec![], 1).await.unwrap_err();
        assert_eq!(error.stop(), Some(CollectionStop::NoConnection));
        assert!(matches!(session.admit(), Err(ReadError::Stopped(CollectionStop::TimedOut))));
        assert_eq!(session.close().await, culprit_protocol::SourceShutdown::Quiescent);
        let _ = fixture.release.send(());
        fixture.server.await.unwrap();
    }
    #[tokio::test]
    async fn login_uses_remaining_total_timeout_rather_than_short_statement_timeout() {
        let fixture = stalled_login().await;
        let budget = CollectionBudget { statement_timeout_ms: 15, total_timeout_ms: 80, ..Default::default() };
        let started = Instant::now();
        let mut session = ReadSession::new(fixture.pool, budget);
        let error = session.query("SELECT 1", vec![], 1).await.unwrap_err();
        assert_eq!(error.stop(), Some(CollectionStop::NoConnection));
        assert!(
            started.elapsed() >= Duration::from_millis(50),
            "connection acquisition must not abort at the 15 ms statement timeout while total_timeout_ms remains"
        );
        let end = session.session_end();
        assert_eq!((end.limit, end.connected), (Some(TimeLimit::Capture), false));
        assert!(end.connecting.unwrap() >= Duration::from_millis(50) && end.statement.is_none());
        assert_eq!(session.close().await, culprit_protocol::SourceShutdown::Quiescent);
        let _ = fixture.release.send(());
        fixture.server.await.unwrap();
    }
    #[tokio::test]
    async fn a_session_tells_its_last_answered_statement_from_one_that_failed() {
        let pool = stalled_login().await.pool;
        let session = ReadSession::new(pool, CollectionBudget::default());
        let named = |session: &ReadSession| {
            let end = session.session_end();
            let id = |statement: Option<StoppedStatement>| statement.map(|statement| statement.template_id);
            (id(end.statement), id(end.answered))
        };
        assert_eq!(named(&session), (None, None));
        let ran = |sql, failed| {
            let id = session.metrics.begin(sql);
            let outcome = culprit_read::ReadTaskOutcome { failed, ..Default::default() };
            session.metrics.finish(id.as_deref(), Duration::from_millis(3), &Default::default(), &outcome);
            id
        };
        let first = ran("SELECT 1", false);
        assert_eq!(named(&session), (None, first));
        let second = ran("SELECT 2", true);
        assert_eq!(named(&session), (second, None));
        let third = ran("SELECT 3", false);
        assert_eq!(named(&session), (None, third));
    }
    #[tokio::test]
    async fn dropping_a_read_during_login_leaves_nothing_on_the_server() {
        let mut fixture = stalled_login().await;
        let mut session = ReadSession::new(fixture.pool, CollectionBudget::default());
        {
            let query = session.query("SELECT 1", vec![], 1);
            tokio::pin!(query);
            tokio::select! {
                _=tokio::time::sleep(Duration::from_secs(2))=>panic!("loopback login was not reached"),
                _=&mut fixture.accepted=>{},
                _=&mut query=>panic!("the stalled login cannot finish a query"),
            }
        }
        assert_eq!(session.close().await, culprit_protocol::SourceShutdown::Quiescent);
        let _ = fixture.release.send(());
        fixture.server.await.unwrap();
    }
    #[tokio::test]
    async fn a_refused_dial_is_not_confused_with_lost_native_login_or_setup_work() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let mut config = tiberius::Config::new();
        config.host("127.0.0.1");
        config.port(port);
        let pool = Arc::new(Pool::new(config, None));
        let mut reader = ReadSession::application(pool.clone());
        assert!(reader.query("SELECT 1", vec![], 1).await.is_err());
        assert_eq!(reader.close().await, culprit_protocol::SourceShutdown::Quiescent);
        assert_eq!(pool.source_shutdown(), culprit_protocol::SourceShutdown::Quiescent);
    }
    fn session() -> ReadSession {
        ReadSession::new(
            Arc::new(Pool::new(tiberius::Config::new(), None)),
            CollectionBudget { max_queries: 1, ..CollectionBudget::default() },
        )
    }
    #[tokio::test]
    async fn a_closed_reader_with_spare_budget_cannot_take_another_connection() {
        let mut reader = session();
        assert_eq!(reader.close().await, culprit_protocol::SourceShutdown::Quiescent);
        let sql = "SELECT /* culprit */ 1";
        assert!(matches!(reader.query(sql, vec![], 1).await, Err(ReadError::Stopped(CollectionStop::InvalidPage))));
        assert!(matches!(
            reader.begin_stream(sql, vec![], 1).await,
            Err(ReadError::Stopped(CollectionStop::InvalidPage))
        ));
        assert!(matches!(
            reader.query_results(sql, vec![], &[1, 1]).await,
            Err(ReadError::Stopped(CollectionStop::InvalidPage))
        ));
        assert_eq!(reader.queries(), 0);
        assert!(reader.owned_connection_generation().is_none());
        assert_eq!(reader.close().await, culprit_protocol::SourceShutdown::Quiescent);
    }

    #[tokio::test]
    async fn interrupted_close_keeps_the_owned_task_until_its_shutdown_outcome_is_recorded() {
        for (stop, expected) in [
            (CollectionStop::Cancelled, culprit_protocol::SourceShutdown::Quiescent),
            (CollectionStop::CancellationUnconfirmed, culprit_protocol::SourceShutdown::Unconfirmed),
        ] {
            let mut session = session();
            let (release, waiting) = tokio::sync::oneshot::channel::<()>();
            session.active = Some(tokio::spawn(async move {
                waiting.await.unwrap();
                (None, Err(ReadError::Stopped(stop)))
            }));
            let mut closing = Box::pin(session.close());
            assert!(matches!(futures_util::poll!(closing.as_mut()), std::task::Poll::Pending));
            drop(closing);
            assert!(session.active.is_some());
            assert!(matches!(session.admit(), Err(ReadError::Stopped(CollectionStop::CancellationUnconfirmed))));
            assert_eq!(session.queries(), 0);
            release.send(()).unwrap();
            assert_eq!(session.close().await, expected);
            assert!(session.active.is_none());
            if expected == culprit_protocol::SourceShutdown::Unconfirmed {
                assert!(matches!(session.admit(), Err(ReadError::Stopped(CollectionStop::CancellationUnconfirmed))));
            }
        }
    }

    #[tokio::test]
    async fn one_reader_losing_shutdown_proof_blocks_every_other_reader_in_the_provider() {
        let pool = Arc::new(Pool::new(tiberius::Config::new(), None));
        let mut owner = ReadSession::application(pool.clone());
        let mut already_open = ReadSession::application(pool.clone());
        let connecting = pool.connecting();
        assert!(connecting.reached(culprit_read::ConnectionStep::SettingUp));
        (owner.connecting, owner.acquiring) = (Some(connecting), true);
        drop(owner);
        for reader in [&mut already_open, &mut ReadSession::application(pool.clone())] {
            assert!(matches!(
                reader.query("SELECT 1", vec![], 1).await,
                Err(ReadError::Stopped(CollectionStop::CancellationUnconfirmed))
            ));
            assert_eq!(
                reader.queries(),
                0,
                "shared uncertainty blocks before native admission or connection acquisition"
            );
            assert_eq!(reader.close().await, culprit_protocol::SourceShutdown::Unconfirmed);
        }
        assert!(pool.get_observed(None, None, &pool.connecting()).await.is_err());
        assert_eq!(pool.source_shutdown(), culprit_protocol::SourceShutdown::Unconfirmed);
    }

    #[test]
    fn exhausted_budget_or_uncertain_work_never_admits_another_native_read() {
        let mut session = session();
        assert!(session.admit().is_ok());
        assert!(matches!(session.admit(), Err(ReadError::Stopped(CollectionStop::QueryLimit))));
        session.cancellation_confirmed = false;
        assert!(matches!(session.admit(), Err(ReadError::Stopped(CollectionStop::CancellationUnconfirmed))));
        assert_eq!(session.queries(), 1);
    }
    #[test]
    fn an_expired_deadline_is_rejected_before_connection_acquisition() {
        let mut session = session();
        let budget = CollectionBudget { total_timeout_ms: 0, ..Default::default() };
        session.time = culprit_read::ReadTime::new(&budget, Default::default());
        assert!(matches!(session.admit(), Err(ReadError::Stopped(CollectionStop::TimedOut))));
        assert_eq!(session.queries(), 0);
    }
    #[tokio::test(start_paused = true)]
    async fn cancellation_before_start_never_polls_the_native_request() {
        let (owner, cancelled) = tokio::sync::oneshot::channel();
        drop(owner);
        let outcome = finish_or_interrupt::<ReadError>(
            async { panic!("a cancelled request must never start") },
            Duration::from_secs(5),
            cancelled,
            RetentionControl::default(),
            &Default::default(),
        )
        .await;
        assert!(matches!(outcome, ReadOutcome::QuiescentStop(CollectionStop::Cancelled)));
    }

    #[tokio::test(start_paused = true)]
    async fn an_inflight_read_can_finish_without_dropping_its_decoder_on_cancellation() {
        let (owner, cancelled) = tokio::sync::oneshot::channel();
        let completed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let done = completed.clone();
        let work = async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            done.store(true, std::sync::atomic::Ordering::SeqCst);
            Ok(Results::default())
        };
        tokio::spawn(async {
            tokio::time::sleep(Duration::from_millis(10)).await;
            drop(owner);
        });
        let outcome = finish_or_interrupt::<ReadError>(
            work,
            Duration::from_secs(5),
            cancelled,
            RetentionControl::default(),
            &Default::default(),
        )
        .await;
        assert!(completed.load(std::sync::atomic::Ordering::SeqCst));
        assert!(matches!(outcome, ReadOutcome::QuiescentStop(CollectionStop::Cancelled)));
    }

    #[tokio::test(start_paused = true)]
    async fn a_stalled_read_only_gets_a_bounded_drain_grace() {
        let (owner, cancelled) = tokio::sync::oneshot::channel();
        tokio::spawn(async {
            tokio::time::sleep(Duration::from_millis(10)).await;
            drop(owner);
        });
        let started = Instant::now();
        let outcome = finish_or_interrupt::<ReadError>(
            std::future::pending(),
            Duration::from_secs(5),
            cancelled,
            RetentionControl::default(),
            &Default::default(),
        )
        .await;
        assert!(matches!(outcome, ReadOutcome::NeedsAttention(ReadError::Stopped(CollectionStop::Cancelled))));
        assert_eq!(started.elapsed(), Duration::from_millis(10) + DRAIN_GRACE);
    }

    #[tokio::test(start_paused = true)]
    async fn a_partially_delivered_response_can_drain_but_never_turn_a_timeout_into_success() {
        let progress = crate::read_metrics::Progress::default();
        let timeout = Duration::from_secs(1);
        for remaining in [Duration::from_millis(400), Duration::from_secs(2)] {
            let (_owner, cancelled) = tokio::sync::oneshot::channel();
            let work = async {
                progress.rows.store(1, std::sync::atomic::Ordering::Relaxed);
                tokio::time::sleep(timeout + remaining).await;
                Ok(Results::default())
            };
            let start = Instant::now();
            let outcome =
                finish_or_interrupt::<ReadError>(work, timeout, cancelled, RetentionControl::default(), &progress)
                    .await;
            assert_eq!(start.elapsed(), timeout + remaining.min(STREAMING_DRAIN_GRACE));
            if remaining < STREAMING_DRAIN_GRACE {
                assert!(matches!(outcome, ReadOutcome::QuiescentStop(CollectionStop::TimedOut)));
            } else {
                assert!(matches!(outcome, ReadOutcome::NeedsAttention(ReadError::Stopped(CollectionStop::TimedOut))));
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_late_protocol_error_preserves_an_earlier_owner_cancellation_without_inventing_one() {
        for request_cancellation in [false, true] {
            let (owner, cancelled) = tokio::sync::oneshot::channel();
            let mut owner = Some(owner);
            let cancellation = if request_cancellation {
                let owner = owner.take().unwrap();
                Some(tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    drop(owner);
                }))
            } else {
                None
            };
            let work = async {
                tokio::time::sleep(Duration::from_millis(50)).await;
                Err(ReadError::Source(Error::new(ErrorCode::QueryFailed, "private-late-protocol-error-canary")))
            };
            let outcome = finish_or_interrupt(
                work,
                Duration::from_secs(5),
                cancelled,
                RetentionControl::default(),
                &Default::default(),
            )
            .await;
            let accounting = crate::read_metrics::requested(&outcome);
            assert_eq!(accounting.stop_cause, request_cancellation.then_some(CollectionStop::Cancelled));
            assert_eq!(accounting.cancelled, request_cancellation);
            if let Some(cancellation) = cancellation {
                cancellation.await.unwrap();
            }
            drop(owner);
        }
    }
}

#[cfg(test)]
mod acquisition_tests;

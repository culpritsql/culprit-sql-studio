//! One owner for bounded native reads. Caller cancellation never abandons a response mid-protocol.
pub mod application;
mod owned;
pub(crate) mod response;
use crate::connect::{CONNECT_TIMEOUT, Connector, SessionLimits};
pub use application::ApplicationReadScope;
use culprit_driver_stream::{RowOutput, next_stream_batch, session::StreamingCursor};
use culprit_model::Result;
use culprit_pgwire::{
    Login, WireClient,
    rows::{IdleReader, Row},
};
use culprit_protocol::{
    CollectionBudget, CollectionStop, SourceShutdown, read_metrics::ClientReadMetrics, slow_source,
};
use culprit_read::{Connecting, ConnectionStep, ReadBatch, ReadMetricsRecorder, ReaderObservation, SettledSession};
use response::{ReadOutput, ReadRows};
use std::{
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};
use tokio::{task::JoinHandle, time::Instant};
use tokio_postgres::Client;

pub(crate) struct CompletedRead {
    client: Option<Client>,
    result: NativeResult<ReadRows>,
    confirmed: bool,
}
/// Error metadata travels with this exact owned response, never a previous query or a localized message.
#[derive(Debug)]
pub struct NativeReadFailure {
    pub error: culprit_model::Error,
    pub sql_state: Option<tokio_postgres::error::SqlState>,
    /// Whether the server had already sent rows.
    pub rows_arrived: bool,
}
pub type NativeResult<T> = std::result::Result<T, NativeReadFailure>;
impl From<culprit_model::Error> for NativeReadFailure {
    fn from(error: culprit_model::Error) -> Self {
        Self { error, sql_state: None, rows_arrived: false }
    }
}
impl From<tokio_postgres::Error> for NativeReadFailure {
    fn from(error: tokio_postgres::Error) -> Self {
        let sql_state = error.as_db_error().map(|error| error.code().clone());
        Self { error: crate::connect::map_read_error(error), sql_state, rows_arrived: false }
    }
}

pub use culprit_protocol::text_query::{ArrayParameter, QueryRead, query, query_bounded, query_one};

pub(crate) fn array_value(values: &ArrayParameter) -> &(dyn tokio_postgres::types::ToSql + Sync) {
    match values {
        ArrayParameter::Text(values) => values,
        ArrayParameter::Signed(values) => values,
    }
}

/// Borrowed interactive reads expose no ownership or shutdown claim.
pub struct BorrowedQuery<'a, C>(pub &'a C);

#[async_trait::async_trait]
impl QueryRead for BorrowedQuery<'_, WireClient> {
    async fn query(&mut self, sql: &str, row_limit: usize) -> Result<Vec<Row>> {
        crate::rows::checked_query(self.0, sql, row_limit).await
    }
    async fn batch_execute(&mut self, sql: &str) -> Result<()> {
        WireClient::batch_execute(self.0, sql).await.map_err(crate::connect::map_read_error)
    }
    async fn query_array_rows(&mut self, sql: &str, values: ArrayParameter, limit: usize) -> Result<Vec<Row>> {
        let rows = self.0.query_array(sql, array_value(&values)).await.map_err(crate::connect::map_read_error)?;
        response::text_projection(rows, limit).await
    }
}
#[cfg(any(test, feature = "native-test-support"))]
#[async_trait::async_trait]
impl QueryRead for BorrowedQuery<'_, Client> {
    async fn query(&mut self, sql: &str, row_limit: usize) -> Result<Vec<Row>> {
        crate::rows::checked_query(self.0, sql, row_limit).await
    }
    async fn batch_execute(&mut self, sql: &str) -> Result<()> {
        Client::batch_execute(self.0, &culprit_pgwire::rows::tagged(sql)).await.map_err(crate::connect::map_read_error)
    }
    async fn query_array_rows(&mut self, sql: &str, values: ArrayParameter, limit: usize) -> Result<Vec<Row>> {
        let rows = self
            .0
            .query_raw(culprit_pgwire::rows::tagged(sql).as_str(), [array_value(&values)])
            .await
            .map_err(crate::connect::map_read_error)?;
        response::text_projection(rows, limit).await
    }
}
#[async_trait::async_trait]
pub trait NativeRead: culprit_protocol::text_query::MeteredQuery {
    fn metrics(&self) -> Option<ClientReadMetrics>;
    /// Which statement ended the read. None when the session keeps no account of its statements.
    fn stopped_read(&self) -> Option<culprit_model::error::StoppedRead>;
    async fn close(&mut self) -> SourceShutdown;
}

#[cfg(feature = "native-test-support")]
#[async_trait::async_trait]
impl NativeRead for culprit_protocol::text_query::scripted::Reader {
    fn metrics(&self) -> Option<culprit_protocol::read_metrics::ClientReadMetrics> {
        None
    }
    fn stopped_read(&self) -> Option<culprit_model::error::StoppedRead> {
        None
    }
    async fn close(&mut self) -> SourceShutdown {
        self.closed = true;
        if self.unconfirmed { SourceShutdown::Unconfirmed } else { SourceShutdown::Quiescent }
    }
}

/// The same setup statement is sent to the server and bound into a declared read.
pub fn telemetry_setup(budget: &CollectionBudget) -> String {
    let mut setup = crate::connect::session_setup(SessionLimits {
        statement_timeout: Duration::from_millis(budget.statement_timeout_ms.into()),
        own_statements: true,
    });
    setup.push_str(
                    "; SET max_parallel_workers_per_gather = 0 /* culprit */; SET work_mem = '4MB' /* culprit */; SET extra_float_digits = 3 /* culprit */",
                );
    setup
}

pub struct ReadSession {
    connector: Connector,
    client: Option<Client>,
    streaming: Option<StreamingCursor<Row>>,
    active: Option<JoinHandle<CompletedRead>>,
    budget: CollectionBudget,
    /// After this time the server ends a statement itself. The connection of this session is set up with it, and a read can
    /// lower it later.
    server_limit: Duration,
    /// It can say as late as this that it has ended one. Only a server that waits for others needs longer than its limit.
    server_answers_after: Duration,
    time: culprit_read::ReadTime,
    queries: u32,
    /// The connection that is being opened or set up. It stays here if the caller stops waiting for it.
    connecting: Option<Connecting>,
    initialized: bool,
    setup: SessionSetup,
    application_scope: Option<ApplicationReadScope>,
    profile: Option<culprit_read::NativeProfileGuard>,
    closed: bool,
    fence: culprit_read::ReadFence,
    metrics: ReadMetricsRecorder,
    notices: Option<std::sync::Arc<std::sync::atomic::AtomicU64>>,
    /// Hangs up on a server that doesn't get ready.
    driver: Option<tokio::task::AbortHandle>,
    observation: Option<ReaderObservation<ClientReadMetrics>>,
    connection_work: Option<culprit_read::ReadConnectionRecorder>,
    first_query_attempt: Option<culprit_read::ReadConnectionAttemptRecorder>,
    connection_generation: u64,
    /// What the server said to the last login.
    login: Login,
    /// Why this session couldn't connect. Every later read gets the same answer, without another login.
    refused: Option<culprit_model::Error>,
    /// Whether it opens another connection after a statement that has stopped.
    continues: bool,
    /// Whether it has sent a batch. That is how a read opens a transaction block.
    may_be_in_a_block: bool,
    /// Whoever no longer wants the read waits until this session is closed.
    _unanswered: culprit_read::Unanswered,
}
#[derive(Clone, Copy)]
enum SessionSetup {
    Telemetry,
    Application(SessionLimits),
}
impl ReadSession {
    pub fn owner(&self) -> culprit_model::Engine {
        self.connector.owner()
    }

    pub fn new(connector: Connector, budget: CollectionBudget) -> Self {
        let grammar = connector.owner().grammar();
        let fence = connector.fence.clone();
        let observation = connector.observation.as_ref().map(|observer| observer.reader_started(connector.owner()));
        let (connection_work, sessions) = (Some(Default::default()), connector.sessions.clone());
        Self {
            connector,
            client: None,
            streaming: None,
            active: None,
            time: culprit_read::ReadTime::new(&budget, sessions),
            server_limit: Duration::from_millis(budget.statement_timeout_ms.into()),
            server_answers_after: Duration::ZERO,
            budget,
            queries: 0,
            connecting: None,
            initialized: false,
            setup: SessionSetup::Telemetry,
            application_scope: None,
            profile: None,
            closed: false,
            fence,
            metrics: ReadMetricsRecorder::with_grammar(grammar),
            notices: None,
            driver: None,
            observation,
            connection_work,
            first_query_attempt: None,
            connection_generation: 0,
            login: Login::default(),
            refused: None,
            continues: false,
            may_be_in_a_block: false,
            _unanswered: culprit_read::Unanswered::begin(),
        }
    }
    /// For a caller that checks by itself which server the next connection reaches.
    pub fn continuing_after_a_stop(mut self) -> Self {
        self.continues = true;
        self
    }
    /// Normal acquisition keeps its existing native SET batch and per-query retention; only the explicitly
    /// application scope supplies the shared query and time allowance.
    pub fn application(connector: Connector, limits: SessionLimits, scope: ApplicationReadScope) -> Self {
        let budget = CollectionBudget {
            max_queries: application::APPLICATION_QUERY_LIMIT,
            page_bytes: culprit_model::limits::MAX_RESULT_BYTES as u32,
            statement_timeout_ms: limits.statement_timeout.as_millis() as u32,
            total_timeout_ms: application::APPLICATION_DURATION.as_millis() as u32,
            ..CollectionBudget::default()
        };
        let mut reader = Self::new(connector, budget);
        reader.setup = SessionSetup::Application(limits);
        reader.application_scope = Some(scope);
        reader.continuing_after_a_stop()
    }
    pub fn with_profile(mut self, profile: culprit_read::NativeProfileGuard) -> Self {
        self.connector.set_profile(profile.clone());
        self.profile = Some(profile);
        self
    }
    fn observe_work(&self) {
        if let Some(observer) = &self.observation {
            (observer.checkpoint)(self.queries, self.metrics());
        }
    }
    fn setup_sql(&self) -> String {
        self.connector.policy().with_own_setting(match self.setup {
            SessionSetup::Application(limits) => crate::connect::session_setup(limits),
            SessionSetup::Telemetry => telemetry_setup(&self.budget),
        })
    }
    pub fn under_scope(mut self, scope: ApplicationReadScope) -> Self {
        self.application_scope = Some(scope);
        self
    }
    pub async fn finish<T>(mut self, result: Result<T>) -> Result<T> {
        let value = culprit_protocol::confirm_shutdown(self.close().await, result)?;
        if let Some(scope) = &self.application_scope {
            scope.finish()?;
        }
        Ok(value)
    }
    /// How much of its time the read has used.
    pub fn elapsed(&self) -> Duration {
        self.time.elapsed()
    }
    fn remaining(&self) -> Result<Duration> {
        Ok(self.remaining_total()?.min(Duration::from_millis(self.budget.statement_timeout_ms.into())))
    }
    /// How long a statement may take until this session stops it. The server gets a little more time to do that itself:
    /// then nobody sent a request to stop it that could still arrive late, and the session goes on.
    fn statement_time(&self) -> Result<Duration> {
        let own = Duration::from_millis(self.budget.statement_timeout_ms.into());
        let most = if own < self.server_limit {
            own
        } else {
            slow_source::until_the_server_ends_it(self.server_limit.max(self.server_answers_after))
        };
        Ok(self.remaining_total()?.min(most))
    }
    /// The end of its own time, or of the operation that it belongs to.
    fn deadline(&self) -> Instant {
        let own = self.time.end();
        self.application_scope.as_ref().map_or(own, |scope| own.min(scope.deadline))
    }
    fn remaining_total(&self) -> Result<Duration> {
        let time = self.deadline().saturating_duration_since(Instant::now());
        if time.is_zero() { Err(CollectionStop::TimedOut.error()) } else { Ok(time) }
    }
    async fn initialize(&mut self) -> Result<()> {
        self.settle_abandoned().await;
        if !self.initialized {
            let setup = self.setup_sql();
            self.execute(&setup, 0).await?;
            // Only after its setup can the session say which time limit it has.
            let client = self.client.as_ref().ok_or_else(|| CollectionStop::SourceChanged.error())?;
            let session = IdleReader { client, suffix: self.connector.policy().statement_suffix };
            let limit = self.remaining()?;
            // A caller that gives up meanwhile leaves this statement running.
            let connecting = self.connector.connecting();
            if !connecting.reached(ConnectionStep::SettingUp) {
                return Err(CollectionStop::Cancelled.error());
            }
            self.connecting = Some(connecting);
            let written = self.time.limit(limit, self.connector.write_down(&session, &self.login)).await;
            self.connecting = None;
            let Some(written) = written else {
                self.fence.mark_uncertain();
                return Err(CollectionStop::CancellationUnconfirmed.error());
            };
            written?;
            self.initialized = true;
        }
        Ok(())
    }
    pub async fn begin_stream(&mut self, sql: &str, row_limit: usize) -> Result<()> {
        self.begin_stream_dispatch(sql, row_limit, owned::ReadDispatch::Simple).await
    }

    pub async fn begin_array_stream(&mut self, sql: &str, values: ArrayParameter, row_limit: usize) -> Result<()> {
        self.begin_stream_dispatch(sql, row_limit, owned::ReadDispatch::Array(values)).await
    }

    async fn begin_stream_dispatch(
        &mut self,
        sql: &str,
        row_limit: usize,
        dispatch: owned::ReadDispatch,
    ) -> Result<()> {
        self.initialize().await?;
        let (output, receiver) = RowOutput::streaming(self.budget.page_rows as usize, self.budget.page_bytes as usize);
        let owner = self
            .start_dispatch(sql, row_limit, self.budget.total_bytes as usize, ReadOutput::Text(output), dispatch)
            .await
            .map_err(|failure| failure.error)?;
        self.streaming = Some(StreamingCursor::new(owner, receiver, Some(self.connection_generation)));
        Ok(())
    }
    pub async fn next_batch(&mut self) -> Result<ReadBatch<Row>> {
        next_stream_batch!(
            self.streaming,
            self.finish_active().await.map(|_| ()).map_err(|failure| failure.error),
            CollectionStop::InvalidPage.error()
        )
    }
    async fn acquire(&mut self) -> Result<Client> {
        let timeout = self.remaining_total()?;
        let connecting = self.connector.connecting();
        self.connecting = Some(connecting.clone());
        let attempt = self.connection_work.as_ref().map(|work| work.begin());
        let phase = attempt.as_ref().map(|attempt| attempt.phase(culprit_protocol::ReadConnectionStage::Acquire, None));
        if let Some(attempt) = &attempt {
            attempt.connection_use(culprit_protocol::ReadConnectionUse::FreshConnection);
        }
        self.observe_work();
        let dial = async {
            let session = self.connector.dial().await?;
            let login = session.login().await;
            Ok((session, login))
        };
        let result = self.time.limit(timeout, dial).await;
        self.connecting = None;
        let result = match result {
            Some(result) => result.map(|(session, login)| {
                self.login = login;
                self.connection_generation = self.connection_generation.saturating_add(1);
                if let Some(attempt) = &attempt {
                    attempt.acquired(self.connection_generation);
                }
                let (client, notices, driver) = session.into_reader();
                (self.notices, self.driver) = (Some(notices), Some(driver));
                client
            }),
            None => {
                self.connector.nothing_sent().await;
                Err(connecting.given_up(CollectionStop::TimedOut))
            }
        };
        if let Some(phase) = phase {
            phase.finish(match &result {
                Ok(_) => culprit_protocol::ReadConnectionOutcome::Completed,
                Err(error) => culprit_protocol::ReadConnectionOutcome::from_error(error),
            });
        }
        match &result {
            Ok(_) => self.first_query_attempt = attempt,
            Err(error) => self.refused = Some(error.clone()),
        }
        self.observe_work();
        result
    }
    /// Native notices can mean a distributed reader skipped a node. No server-controlled text is retained.
    pub fn notices(&self) -> u64 {
        self.notices.as_ref().map_or(0, |count| count.load(Ordering::SeqCst))
    }
    async fn start_dispatch(
        &mut self,
        sql: &str,
        row_limit: usize,
        byte_limit: usize,
        output: ReadOutput,
        dispatch: owned::ReadDispatch,
    ) -> NativeResult<tokio::sync::oneshot::Sender<()>> {
        self.admit()?;
        let client = match self.client.take() {
            Some(client) => client,
            None => self.acquire().await?,
        };
        let timeout = self.statement_time()?;
        if let Some(profile) = &self.profile
            && let Err(error) = profile.check_connection(Some(self.connection_generation))
        {
            self.client = Some(client);
            return Err(error.into());
        }
        self.queries += 1;
        let (owner, cancellation) = tokio::sync::oneshot::channel();
        let template = self.metrics.begin(sql);
        let connection_phase = self.first_query_attempt.take().map(|attempt| {
            attempt.phase(
                culprit_protocol::ReadConnectionStage::FirstQuery,
                Some(culprit_model::plan::digest(sql.as_bytes())),
            )
        });
        self.observe_work();
        self.active = Some(tokio::spawn(
            owned::ReadTask {
                client,
                driver: self.driver.clone(),
                connector: self.connector.clone(),
                request: owned::ReadRequest {
                    before: self.connector.policy().before_each_read.filter(|_| self.initialized),
                    sql: sql.to_owned(),
                    row_limit,
                    byte_limit,
                    timeout,
                    server_limit: self.server_limit,
                    deadline: self.deadline(),
                    dispatch,
                    profile: self.profile.clone(),
                },
                metrics: self.metrics.clone(),
                template,
                fence: self.fence.clone(),
                connection_phase,
            }
            .run(output, cancellation),
        ));

        Ok(owner)
    }
    async fn execute(&mut self, sql: &str, row_limit: usize) -> Result<Vec<Row>> {
        self.execute_text(sql, row_limit).await.map_err(|failure| failure.error)
    }
    async fn execute_text(&mut self, sql: &str, row_limit: usize) -> NativeResult<Vec<Row>> {
        let failure = match self.execute_once(sql, row_limit).await {
            Err(failure) if self.may_send_again(&failure) => failure,
            result => return result,
        };
        // It is another query of this read, and has only the time that the read has left.
        self.execute_once(sql, row_limit).await.map_err(|again| {
            // The first error says what happened, unless nobody knows whether the second statement still runs.
            if self.fence.is_uncertain() { again } else { failure }
        })
    }
    /// A read of the collector has a counted number of queries, all of them planned, and the next poll asks again. In a
    /// block that has failed the server refuses every statement, so there it would only cost a query.
    fn may_send_again(&self, failure: &NativeReadFailure) -> bool {
        let state = failure.sql_state.as_ref().map(tokio_postgres::error::SqlState::code);
        let has_room = self.queries < self.budget.max_queries
            && self.application_scope.as_ref().is_none_or(ApplicationReadScope::has_room);
        self.continues
            && has_room
            && !self.may_be_in_a_block
            && self.initialized
            && self.client.is_some()
            && !failure.rows_arrived
            && state.is_some_and(|state| self.connector.policy().once_more_after.contains(&state))
    }
    async fn execute_once(&mut self, sql: &str, row_limit: usize) -> NativeResult<Vec<Row>> {
        let owner = self
            .start_dispatch(
                sql,
                row_limit,
                self.budget.page_bytes as usize,
                ReadOutput::Text(RowOutput::buffered()),
                owned::ReadDispatch::Simple,
            )
            .await?;
        let result = culprit_read::until_settled(self.finish_active(), owner).await;
        match result? {
            ReadRows::Text(rows) => Ok(rows),
            ReadRows::Native(_) => Err(CollectionStop::InvalidPage.error().into()),
        }
    }
    pub async fn query_with_state(&mut self, sql: &str, row_limit: usize) -> NativeResult<Vec<Row>> {
        self.initialize().await?;
        self.execute_text(sql, row_limit).await
    }
    pub async fn query_text_array(
        &mut self,
        sql: &str,
        values: Vec<String>,
        row_limit: usize,
    ) -> Result<Vec<tokio_postgres::Row>> {
        let output = ReadOutput::Native(RowOutput::buffered());
        match self.execute_array(sql, ArrayParameter::Text(values), row_limit, output).await? {
            ReadRows::Native(rows) => Ok(rows),
            ReadRows::Text(_) => Err(CollectionStop::InvalidPage.error()),
        }
    }

    async fn execute_array(
        &mut self,
        sql: &str,
        parameter: ArrayParameter,
        row_limit: usize,
        output: ReadOutput,
    ) -> Result<ReadRows> {
        self.initialize().await?;
        let owner = self
            .start_dispatch(
                sql,
                row_limit,
                self.budget.page_bytes as usize,
                output,
                owned::ReadDispatch::Array(parameter),
            )
            .await
            .map_err(|failure| failure.error)?;
        let result = culprit_read::until_settled(self.finish_active(), owner).await;
        result.map_err(|failure| failure.error)
    }
    fn admit(&self) -> Result<()> {
        if self.closed || self.active.is_some() || self.fence.is_uncertain() {
            return Err(CollectionStop::CancellationUnconfirmed.error());
        }
        if let Some(abandoned) = &self.connecting {
            return Err(abandoned.given_up(CollectionStop::Cancelled));
        }
        if let Some(refused) = &self.refused {
            return Err(refused.clone());
        }
        if let Some(scope) = &self.application_scope {
            scope.ensure_available()?;
        }
        let held = self.connection_generation();
        if let Some(profile) = &self.profile {
            profile.check_connection(held)?;
        }
        if self.connection_generation != 0 && held.is_none() {
            self.may_reconnect()?;
        }
        if self.queries >= self.budget.max_queries {
            return Err(CollectionStop::QueryLimit.error());
        }
        self.remaining_total()?;
        if let Some(scope) = &self.application_scope {
            scope.start()?;
        }
        Ok(())
    }
    /// A caller with a deadline of its own can give up on a read. Its statement was asked to stop then, and the next
    /// read waits for the end of it. A cursor stays with whoever reads from it.
    async fn settle_abandoned(&mut self) {
        if self.continues && self.profile.is_none() && self.streaming.is_none() && self.active.is_some() {
            let _ = self.finish_active().await;
        }
    }
    /// An application session goes on after a statement that has stopped: ReadyForQuery on its own response proved
    /// that nothing of it still runs. It opens another connection, because a late CancelRequest could still hit the
    /// old one. Collector reads and profiled reads describe one connection from start to end, so they never get
    /// another. Neither does a session whose connection was lost between two statements.
    fn may_reconnect(&self) -> Result<()> {
        if !self.continues || self.profile.is_some() || !self.connection_ended() {
            return Err(CollectionStop::SourceChanged.error());
        }
        // With less time than a login may take, a slow one would look like a server that accepts no connection.
        if self.remaining_total()? < CONNECT_TIMEOUT {
            return Err(CollectionStop::TimedOut.error());
        }
        Ok(())
    }
    async fn finish_active(&mut self) -> NativeResult<ReadRows> {
        let completed = self.active.as_mut().expect("a native read is owned").await;
        self.active.take();
        let result = match completed {
            Ok(completed) if completed.confirmed => {
                if completed.client.is_none() {
                    self.initialized = false;
                }
                self.client = completed.client;
                completed.result
            }
            completed => {
                self.fence.mark_uncertain();
                let result = completed.map_or_else(
                    |_| Err(CollectionStop::InvalidPage.error()),
                    |completed| completed.result.map_err(|cause| cause.error),
                );
                culprit_protocol::confirm_shutdown(SourceShutdown::Unconfirmed, result).map_err(Into::into)
            }
        };
        if self.client.is_none()
            && let (Some(profile), Err(cause)) = (&self.profile, &result)
        {
            profile.session_ended(&cause.error);
        }
        result
    }
}
#[async_trait::async_trait]
impl QueryRead for ReadSession {
    fn connection_generation(&self) -> Option<u64> {
        let held = self.active.is_some() || self.client.as_ref().is_some_and(|client| !client.is_closed());
        (held && !self.closed && !self.fence.is_uncertain() && self.connection_generation > 0)
            .then_some(self.connection_generation)
    }
    fn connection_ended(&self) -> bool {
        self.connection_generation != 0 && self.client.is_none() && self.active.is_none()
    }
    async fn server_version(&mut self) -> Result<Option<String>> {
        self.initialize().await?;
        Ok(self.login.server_version.clone())
    }
    fn server_may_answer_after(&mut self, most: Duration) {
        self.server_answers_after = most;
    }
    async fn query(&mut self, sql: &str, row_limit: usize) -> Result<Vec<Row>> {
        self.initialize().await?;
        self.execute(sql, row_limit).await
    }
    async fn batch_execute(&mut self, sql: &str) -> Result<()> {
        self.may_be_in_a_block = true;
        self.query(sql, culprit_model::limits::MAX_RESULT_ROWS).await.map(drop)
    }
    async fn query_array_rows(&mut self, sql: &str, values: ArrayParameter, row_limit: usize) -> Result<Vec<Row>> {
        match self.execute_array(sql, values, row_limit, ReadOutput::Text(RowOutput::buffered())).await? {
            ReadRows::Text(rows) => Ok(rows),
            ReadRows::Native(_) => Err(CollectionStop::InvalidPage.error()),
        }
    }
}

impl culprit_protocol::text_query::MeteredQuery for ReadSession {
    fn queries(&self) -> u32 {
        self.queries
    }
}

#[async_trait::async_trait]
impl NativeRead for ReadSession {
    fn metrics(&self) -> Option<ClientReadMetrics> {
        let mut metrics = self.metrics.snapshot()?;
        metrics.connection_work = self.connection_work.as_ref().and_then(|work| work.snapshot()).map(Box::new);
        Some(metrics)
    }
    fn stopped_read(&self) -> Option<culprit_model::error::StoppedRead> {
        let most = Duration::from_millis(self.budget.statement_timeout_ms.into());
        Some(self.metrics.stopped_read(Some(most)))
    }
    async fn close(&mut self) -> SourceShutdown {
        self.closed = true;
        self.streaming.take();
        match self.connecting.take() {
            Some(abandoned) if abandoned.may_run() => self.fence.mark_uncertain(),
            Some(_) => self.connector.nothing_sent().await,
            None => {}
        }
        if self.active.is_some() {
            let _ = self.finish_active().await;
        }
        self.client.take();
        let shutdown = self.fence.shutdown();
        self.observe_work();
        if let Some(observer) = self.observation.take() {
            (observer.settle)(shutdown);
        }
        shutdown
    }
}
impl culprit_protocol::text_query::TimedQuery for ReadSession {
    fn shorten_statements(&mut self, most: Duration) {
        let most = u32::try_from(most.as_millis()).unwrap_or(u32::MAX);
        self.budget.statement_timeout_ms = self.budget.statement_timeout_ms.min(most);
    }
    fn server_stops_after(&mut self, most: Duration) {
        self.shorten_statements(most);
        self.server_limit = self.server_limit.min(most);
    }
}
impl Drop for ReadSession {
    fn drop(&mut self) {
        self.observe_work();
        if self.active.is_some() || self.connecting.as_ref().is_some_and(Connecting::may_run) {
            self.fence.mark_uncertain();
        }
        // Dropping a JoinHandle detaches the owned task. Its caller token requests cancellation, and the task keeps
        // both the client and SSH/TLS route until protocol completion or an explicitly unconfirmed shutdown.
    }
}

#[async_trait::async_trait]
impl SettledSession for ReadSession {
    async fn settle_session(&mut self) -> SourceShutdown {
        NativeRead::close(self).await
    }
}

#[cfg(test)]
mod acquisition_tests;

#[cfg(any(test, feature = "native-test-support"))]
pub mod native_acceptance;

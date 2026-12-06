//! One owner for bounded native reads. Caller cancellation never abandons a response mid-protocol.
pub mod application;
mod owned;
pub(crate) mod response;
use crate::connect::{Connector, SessionLimits};
pub use application::ApplicationReadScope;
use culprit_core::{
    Result,
    telemetry::{CollectionBudget, CollectionStop, ReadMetricsRecorder, ReadWorkMetrics, SourceShutdown},
};
use culprit_pgwire::{WireClient, rows::Row};
use culprit_read::{ReadBatch, RowOutput, SettledSession, StreamingCursor, next_stream_batch};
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
    pub error: culprit_core::Error,
    pub sql_state: Option<tokio_postgres::error::SqlState>,
}
pub type NativeResult<T> = std::result::Result<T, NativeReadFailure>;
impl From<culprit_core::Error> for NativeReadFailure {
    fn from(error: culprit_core::Error) -> Self {
        Self { error, sql_state: None }
    }
}
impl From<tokio_postgres::Error> for NativeReadFailure {
    fn from(error: tokio_postgres::Error) -> Self {
        let sql_state = error.as_db_error().map(|error| error.code().clone());
        Self { error: crate::connect::map_error(error), sql_state }
    }
}

/// A single array argument sent separately from the statement template.
pub enum ArrayParameter {
    Text(Vec<String>),
    Signed(Vec<i64>),
}

impl ArrayParameter {
    pub(crate) fn value(&self) -> &(dyn tokio_postgres::types::ToSql + Sync) {
        match self {
            Self::Text(values) => values,
            Self::Signed(values) => values,
        }
    }
}

#[async_trait::async_trait]
pub trait QueryRead: Send {
    /// A held reader-local transport generation, never a native server/member identity.
    fn connection_generation(&self) -> Option<u64> {
        None
    }
    async fn query(&mut self, sql: &str, row_limit: usize) -> Result<Vec<Row>>;
    async fn query_with_state(&mut self, sql: &str, row_limit: usize) -> NativeResult<Vec<Row>> {
        self.query(sql, row_limit).await.map_err(NativeReadFailure::from)
    }
    async fn batch_execute(&mut self, sql: &str) -> Result<()> {
        self.query(sql, culprit_core::limits::MAX_RESULT_ROWS).await.map(|_| ())
    }
    async fn query_array_rows(&mut self, _sql: &str, _values: ArrayParameter, _row_limit: usize) -> Result<Vec<Row>> {
        Err(culprit_core::Error::new(culprit_core::ErrorCode::Unsupported, culprit_core::t!("collection.unsupported")))
    }
    async fn query_text_array(
        &mut self,
        _sql: &str,
        _values: Vec<String>,
        _row_limit: usize,
    ) -> Result<Vec<tokio_postgres::Row>> {
        Err(culprit_core::Error::new(culprit_core::ErrorCode::Unsupported, culprit_core::t!("collection.unsupported")))
    }
}
/// Borrowed interactive reads expose no ownership or shutdown claim.
#[async_trait::async_trait]
impl QueryRead for &WireClient {
    async fn query(&mut self, sql: &str, row_limit: usize) -> Result<Vec<Row>> {
        crate::rows::checked_query(*self, sql, row_limit).await
    }
    async fn query_with_state(&mut self, sql: &str, row_limit: usize) -> NativeResult<Vec<Row>> {
        crate::rows::checked_query_with_state(*self, sql, row_limit).await
    }
    async fn batch_execute(&mut self, sql: &str) -> Result<()> {
        WireClient::batch_execute(self, sql).await.map_err(crate::connect::map_error)
    }
    async fn query_array_rows(&mut self, sql: &str, values: ArrayParameter, limit: usize) -> Result<Vec<Row>> {
        let rows = self.query_array(sql, values.value()).await.map_err(crate::connect::map_error)?;
        response::text_projection(rows, limit).await
    }
    async fn query_text_array(
        &mut self,
        sql: &str,
        values: Vec<String>,
        _row_limit: usize,
    ) -> Result<Vec<tokio_postgres::Row>> {
        WireClient::query(self, sql, &[&values]).await.map_err(crate::connect::map_error)
    }
}
#[cfg(any(test, feature = "native-test-support"))]
#[async_trait::async_trait]
impl QueryRead for &Client {
    async fn query(&mut self, sql: &str, row_limit: usize) -> Result<Vec<Row>> {
        crate::rows::checked_query(*self, sql, row_limit).await
    }
    async fn query_with_state(&mut self, sql: &str, row_limit: usize) -> NativeResult<Vec<Row>> {
        crate::rows::checked_query_with_state(*self, sql, row_limit).await
    }
    async fn batch_execute(&mut self, sql: &str) -> Result<()> {
        Client::batch_execute(self, &culprit_pgwire::rows::tagged(sql)).await.map_err(crate::connect::map_error)
    }
    async fn query_array_rows(&mut self, sql: &str, values: ArrayParameter, limit: usize) -> Result<Vec<Row>> {
        let rows = self
            .query_raw(culprit_pgwire::rows::tagged(sql).as_str(), [values.value()])
            .await
            .map_err(crate::connect::map_error)?;
        response::text_projection(rows, limit).await
    }
    async fn query_text_array(
        &mut self,
        sql: &str,
        values: Vec<String>,
        _row_limit: usize,
    ) -> Result<Vec<tokio_postgres::Row>> {
        Client::query(self, culprit_pgwire::rows::tagged(sql).as_str(), &[&values])
            .await
            .map_err(crate::connect::map_error)
    }
}
#[async_trait::async_trait]
pub trait NativeRead: QueryRead {
    fn queries(&self) -> u32;
    fn metrics(&self) -> Option<ReadWorkMetrics>;
    async fn close(&mut self) -> SourceShutdown;
}

pub struct ReadSession {
    connector: Connector,
    client: Option<Client>,
    streaming: Option<StreamingCursor<Row>>,
    active: Option<JoinHandle<CompletedRead>>,
    budget: CollectionBudget,
    deadline: Instant,
    queries: u32,
    acquiring: bool,
    initialized: bool,
    setup: SessionSetup,
    application_scope: Option<ApplicationReadScope>,
    profile: Option<culprit_core::read_adapter::SourceProfileGuard>,
    closed: bool,
    fence: culprit_read::ReadFence,
    metrics: ReadMetricsRecorder,
    notices: Option<std::sync::Arc<std::sync::atomic::AtomicU64>>,
    observation: Option<culprit_core::ProviderReaderObservation>,
    connection_work: Option<culprit_core::telemetry::ReadConnectionRecorder>,
    first_query_attempt: Option<culprit_core::telemetry::ReadConnectionAttemptRecorder>,
    connection_generation: u64,
}
#[derive(Clone, Copy)]
enum SessionSetup {
    Telemetry,
    Application(SessionLimits),
}
impl ReadSession {
    pub fn owner(&self) -> culprit_core::ResolvedEngine {
        self.connector.owner()
    }

    pub fn new(connector: Connector, budget: CollectionBudget) -> Self {
        let grammar = connector.owner().grammar();
        let fence = connector.fence.clone();
        let observation =
            connector.observation.is_observed().then(|| connector.observation.reader(connector.owner().id()));
        if let Some(observer) = &observation {
            observer.setup_included();
        }
        let connection_work = Some(Default::default());
        Self {
            connector,
            client: None,
            streaming: None,
            active: None,
            deadline: Instant::now() + Duration::from_millis(budget.total_timeout_ms.into()),
            budget,
            queries: 0,
            acquiring: false,
            initialized: false,
            setup: SessionSetup::Telemetry,
            application_scope: None,
            profile: None,
            closed: false,
            fence,
            metrics: ReadMetricsRecorder::with_grammar(grammar),
            notices: None,
            observation,
            connection_work,
            first_query_attempt: None,
            connection_generation: 0,
        }
    }
    /// Normal acquisition keeps its existing native SET batch and per-query retention; only the explicitly
    /// application scope supplies the shared query and time allowance.
    pub fn application(connector: Connector, limits: SessionLimits, scope: ApplicationReadScope) -> Self {
        let budget = CollectionBudget {
            max_queries: application::APPLICATION_QUERY_LIMIT,
            page_bytes: culprit_core::limits::MAX_RESULT_BYTES as u32,
            statement_timeout_ms: limits.statement_timeout.as_millis() as u32,
            total_timeout_ms: application::APPLICATION_DURATION.as_millis() as u32,
            ..CollectionBudget::default()
        };
        let mut reader = Self::new(connector, budget);
        reader.deadline = scope.deadline;
        reader.setup = SessionSetup::Application(limits);
        reader.application_scope = Some(scope);
        reader
    }
    pub fn with_profile(mut self, profile: culprit_core::read_adapter::SourceProfileGuard) -> Self {
        self.connector.set_profile(profile.clone());
        self.profile = Some(profile);
        self
    }
    fn observe_work(&self) {
        if let Some(observer) = &self.observation {
            observer.checkpoint(self.queries, self.metrics());
        }
    }
    fn setup_sql(&self) -> String {
        match self.setup {
            SessionSetup::Application(limits) => crate::connect::session_setup(limits),
            SessionSetup::Telemetry => {
                let mut setup = crate::connect::session_setup(SessionLimits {
                    statement_timeout: Duration::from_millis(self.budget.statement_timeout_ms.into()),
                    catalog_path: true,
                });
                setup.push_str(
                    "; SET max_parallel_workers_per_gather = 0 /* culprit */; SET work_mem = '4MB' /* culprit */; SET extra_float_digits = 3 /* culprit */",
                );
                setup
            }
        }
    }
    pub fn under_scope(mut self, scope: ApplicationReadScope) -> Self {
        self.deadline = self.deadline.min(scope.deadline);
        self.application_scope = Some(scope);
        self
    }
    pub async fn finish<T>(mut self, result: Result<T>) -> Result<T> {
        if self.close().await == SourceShutdown::Unconfirmed {
            return Err(CollectionStop::CancellationUnconfirmed.error());
        }
        match result {
            Ok(value) => {
                if let Some(scope) = &self.application_scope {
                    scope.finish()?;
                }
                Ok(value)
            }
            Err(error) => Err(error),
        }
    }
    fn remaining(&self) -> Result<Duration> {
        let time = self
            .deadline
            .saturating_duration_since(Instant::now())
            .min(Duration::from_millis(self.budget.statement_timeout_ms.into()));
        if time.is_zero() { Err(CollectionStop::TimedOut.error()) } else { Ok(time) }
    }
    fn remaining_total(&self) -> Result<Duration> {
        let time = self.deadline.saturating_duration_since(Instant::now());
        if time.is_zero() { Err(CollectionStop::TimedOut.error()) } else { Ok(time) }
    }
    async fn initialize(&mut self) -> Result<()> {
        if !self.initialized {
            let setup = self.setup_sql();
            self.execute(&setup, 0).await?;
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
        self.acquiring = true;
        let attempt = self.connection_work.as_ref().map(|work| work.begin());
        let phase =
            attempt.as_ref().map(|attempt| attempt.phase(culprit_core::telemetry::ReadConnectionStage::Acquire, None));
        if let Some(attempt) = &attempt {
            attempt.connection_use(culprit_core::telemetry::ReadConnectionUse::FreshConnection);
        }
        self.observe_work();
        let result = tokio::time::timeout(timeout, self.connector.connect_unconfigured()).await;
        self.acquiring = false;
        let result = match result {
            Ok(result) => result.map(|session| {
                self.connection_generation = self.connection_generation.saturating_add(1);
                if let Some(attempt) = &attempt {
                    attempt.acquired(self.connection_generation);
                }
                let (client, notices) = session.into_reader();
                self.notices = Some(notices);
                client
            }),
            Err(_) => {
                self.fence.mark_uncertain();
                Err(CollectionStop::CancellationUnconfirmed.error())
            }
        };
        if let Some(phase) = phase {
            phase.finish(match &result {
                Ok(_) => culprit_core::telemetry::ReadConnectionOutcome::Completed,
                Err(error) => culprit_core::telemetry::ReadConnectionOutcome::from_error(error),
            });
        }
        if result.is_ok() {
            self.first_query_attempt = attempt;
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
        let timeout = self.remaining()?;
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
                culprit_core::telemetry::ReadConnectionStage::FirstQuery,
                Some(culprit_core::telemetry::digest(sql.as_bytes())),
            )
        });
        self.observe_work();
        self.active = Some(tokio::spawn(
            owned::ReadTask {
                client,
                connector: self.connector.clone(),
                request: owned::ReadRequest {
                    sql: sql.to_owned(),
                    row_limit,
                    byte_limit,
                    timeout,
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
        let owner = self
            .start_dispatch(
                sql,
                row_limit,
                self.budget.page_bytes as usize,
                ReadOutput::Text(RowOutput::buffered()),
                owned::ReadDispatch::Simple,
            )
            .await?;
        let result = self.finish_active().await;
        drop(owner);
        match result? {
            ReadRows::Text(rows) => Ok(rows),
            ReadRows::Native(_) => Err(CollectionStop::InvalidPage.error().into()),
        }
    }
    async fn execute_with_state(&mut self, sql: &str, row_limit: usize) -> NativeResult<Vec<Row>> {
        self.initialize().await?;
        self.execute_text(sql, row_limit).await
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
        let result = self.finish_active().await;
        drop(owner);
        result.map_err(|failure| failure.error)
    }
    fn admit(&self) -> Result<()> {
        if self.closed || self.acquiring || self.active.is_some() || self.fence.is_uncertain() {
            return Err(CollectionStop::CancellationUnconfirmed.error());
        }
        if let Some(scope) = &self.application_scope {
            scope.ensure_available()?;
        }
        if let Some(profile) = &self.profile {
            profile.check_connection(self.client.as_ref().map(|_| self.connection_generation))?;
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
    async fn finish_active(&mut self) -> NativeResult<ReadRows> {
        let completed = self.active.as_mut().expect("a native read is owned").await;
        self.active.take();
        match completed {
            Ok(completed) if completed.confirmed => {
                if completed.client.is_none() {
                    self.initialized = false;
                    // An interrupted normal session is retired, never replaced by a new login or a late cancel race.
                    self.closed |= self.application_scope.is_some();
                }
                self.client = completed.client;
                completed.result
            }
            _ => {
                self.fence.mark_uncertain();
                Err(CollectionStop::CancellationUnconfirmed.error().into())
            }
        }
    }
}
#[async_trait::async_trait]
impl QueryRead for ReadSession {
    fn connection_generation(&self) -> Option<u64> {
        (self.connection_generation > 0).then_some(self.connection_generation)
    }
    async fn query(&mut self, sql: &str, row_limit: usize) -> Result<Vec<Row>> {
        self.initialize().await?;
        self.execute(sql, row_limit).await
    }
    async fn query_with_state(&mut self, sql: &str, row_limit: usize) -> NativeResult<Vec<Row>> {
        self.execute_with_state(sql, row_limit).await
    }
    async fn query_array_rows(&mut self, sql: &str, values: ArrayParameter, row_limit: usize) -> Result<Vec<Row>> {
        match self.execute_array(sql, values, row_limit, ReadOutput::Text(RowOutput::buffered())).await? {
            ReadRows::Text(rows) => Ok(rows),
            ReadRows::Native(_) => Err(CollectionStop::InvalidPage.error()),
        }
    }
    async fn query_text_array(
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
}

/// A declaration's hard SQL cap can hide the lookahead row at the largest budget.
pub fn check_declaration_limit(rows: usize, requested: usize) -> Result<()> {
    let maximum = CollectionBudget::upper_limits().max_snapshot_rows as usize;
    if requested >= maximum && rows >= maximum {
        return Err(CollectionStop::RowLimit.error());
    }
    Ok(())
}

pub async fn query(reader: &mut (impl QueryRead + ?Sized), sql: &str) -> Result<Vec<Row>> {
    reader.query(sql, culprit_core::limits::MAX_RESULT_ROWS).await
}
pub async fn query_one(reader: &mut (impl QueryRead + ?Sized), sql: &str) -> Result<Option<Row>> {
    let mut rows = reader.query(sql, 2).await?;
    if rows.len() > 1 {
        return Err(CollectionStop::InvalidPage.error());
    }
    Ok(rows.pop())
}
pub async fn query_bounded(
    reader: &mut (impl QueryRead + ?Sized),
    sql: &str,
    limit: usize,
) -> Result<(Vec<Row>, bool)> {
    let mut rows = reader.query(sql, limit.saturating_add(1)).await?;
    let truncated = rows.len() > limit;
    rows.truncate(limit);
    Ok((rows, truncated))
}
#[async_trait::async_trait]
impl NativeRead for ReadSession {
    fn queries(&self) -> u32 {
        self.queries
    }
    fn metrics(&self) -> Option<ReadWorkMetrics> {
        let mut metrics = self.metrics.snapshot()?;
        metrics.connection_work = self.connection_work.as_ref().and_then(|work| work.snapshot()).map(Box::new);
        Some(metrics.into())
    }
    async fn close(&mut self) -> SourceShutdown {
        self.closed = true;
        self.streaming.take();
        if self.acquiring {
            self.fence.mark_uncertain();
        }
        if self.active.is_some() {
            let _ = self.finish_active().await;
        }
        self.client.take();
        let shutdown = if self.fence.is_uncertain() { SourceShutdown::Unconfirmed } else { SourceShutdown::Quiescent };
        self.observe_work();
        if let Some(observer) = self.observation.take() {
            observer.finish(shutdown);
        }
        shutdown
    }
}
impl Drop for ReadSession {
    fn drop(&mut self) {
        self.observe_work();
        if self.acquiring || self.active.is_some() {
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

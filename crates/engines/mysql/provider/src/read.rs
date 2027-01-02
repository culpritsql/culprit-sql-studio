//! Bounded native ownership. Snapshot/Live projections and telemetry share source queries over this interface.
pub(crate) mod accounting;
mod innodb_copy;
#[cfg(any(test, feature = "native-test-support"))]
pub(crate) mod native_acceptance;
#[cfg(test)]
mod native_tests;
mod owned;
pub(crate) use innodb_copy::CopyReads;
pub(crate) use owned::{AUTOCOMMIT, StatementKind, VERSION};
#[cfg(any(test, feature = "native-test-support"))]
pub(crate) mod test_support;
use accounting::Accounting;

use crate::rows::Value;
use crate::{
    connect::{Connector, Scope},
    rows::Rec,
};
use culprit_driver_stream::{RowOutput, next_stream_batch, session::StreamingCursor};
use culprit_model::Result;
use culprit_mysql_knowledge::reads::{
    innodb_copy::WAITS_AT_MOST,
    server_lists::{self, ServerLists},
};
use culprit_protocol::read_metrics::ClientReadMetrics;
use culprit_protocol::{
    CollectionBudget, CollectionStop, ReadConnectionOutcome, ReadConnectionStage, ReadConnectionUse, SourceShutdown,
};
use culprit_read::{
    Connecting, ReadBatch, ReadConnectionAttemptRecorder, ReadConnectionRecorder, ReadMetricsRecorder, ReadProgress,
    ReadTaskOutcome, ReadTime, SessionRecord, SettledSession, confirm_shutdown,
};
use mysql_async::{Conn, prelude::Queryable};
use std::{
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    sync::{mpsc, oneshot},
    task::JoinHandle,
};

pub(crate) use culprit_mysql_knowledge::reads::session::QueryRead;

/// A caller retaining provisional native evidence also owns proof that its session finished.
#[async_trait::async_trait]
pub(crate) trait OwnedRead: QueryRead {
    fn query_count(&self) -> u32;
    fn read_metrics(&self) -> Option<ClientReadMetrics>;
    /// Which statement ended the read. None when the session keeps no account of its statements.
    fn stopped_read(&self) -> Option<culprit_model::error::StoppedRead>;
    async fn close(&mut self) -> SourceShutdown;
}

/// Provisional evidence is usable only after its native owner confirms that no work remains.
pub(crate) async fn confirmed_result<R: OwnedRead, T>(reader: &mut R, result: Result<T>) -> Result<T> {
    confirm_shutdown(reader.close().await, result)
}

/// Test reads share layouts and decoders on a connection the test owns.
#[cfg(test)]
pub(crate) struct Borrowed<'a>(pub(crate) &'a mut Conn);

#[cfg(test)]
impl QueryRead for Borrowed<'_> {
    fn connection_generation(&self) -> Option<u64> {
        None
    }
    async fn explain(&mut self, sql: &str) -> Result<Option<Rec>> {
        match self.0.exec_first::<mysql_async::Row, _, _>(crate::rows::tagged(sql), ()).await {
            Ok(row) => row.map(crate::rows::decode_row).transpose(),
            Err(mysql_async::Error::Server(error)) if error.code == 1295 => {
                let mut rows = self.read(sql, vec![], 1).await?;
                Ok(rows.pop())
            }
            Err(error) => Err(crate::connect::map_explain_error(error)),
        }
    }
    async fn read(&mut self, sql: &str, parameters: Vec<Value>, row_limit: usize) -> Result<Vec<Rec>> {
        let progress = ReadProgress::default();
        let (limits, _) = mpsc::channel(1);
        let request = owned::Request {
            sql: sql.into(),
            parameters,
            row_limit,
            byte_limit: culprit_model::limits::MAX_RESULT_BYTES,
            prepared: false,
        };
        if request.parameters.is_empty() {
            let result =
                self.0.query_iter(crate::rows::tagged(sql)).await.map_err(crate::connect::map_statement_error)?;
            owned::drain(result, &request, &progress, limits, RowOutput::buffered())
                .await
                .map_err(crate::connect::map_statement_error)?
        } else {
            let result = self
                .0
                .exec_iter(crate::rows::tagged(sql), crate::rows::wire_parameters(&request.parameters))
                .await
                .map_err(crate::connect::map_statement_error)?;
            owned::drain(result, &request, &progress, limits, RowOutput::buffered())
                .await
                .map_err(crate::connect::map_statement_error)?
        }
    }
    fn queries_left(&self) -> u32 {
        u32::MAX
    }
    async fn until_innodb_looks_again(&mut self) -> Result<bool> {
        tokio::time::sleep(culprit_mysql_knowledge::reads::innodb_copy::RENEWED_AFTER).await;
        Ok(true)
    }
}

pub(super) struct Peer {
    client: Conn,
    control: Conn,
    initialized: bool,
    recorded: Option<culprit_protocol::lost_read::RecordedSession>,
}
pub(super) struct Reply<T = Vec<Rec>> {
    peer: Option<Peer>,
    result: Result<T>,
    shutdown: SourceShutdown,
}
pub struct ReadSession {
    connector: Arc<Connector>,
    scope: Scope,
    peer: Option<Peer>,
    active: Option<JoinHandle<Reply>>,
    /// How far the active read got.
    connecting: Connecting,
    streaming: Option<StreamingCursor<Rec>>,
    accounting: Accounting,
    observation: Option<culprit_read::StatementSettlement>,
    closed: bool,
    lists: ServerLists,
    /// Whoever no longer wants the read waits until this session is closed.
    _unanswered: culprit_read::Unanswered,
}
impl ReadSession {
    /// Manual scans collect several independent source groups. Their total work is bounded here, and every query
    /// uses the same native owner as scheduled collection. SQL/plan enrichment stays an explicit scan choice.
    pub(crate) fn application(connector: Arc<Connector>, scope: Scope) -> Self {
        Self::application_window(connector, scope, Duration::ZERO)
    }
    pub(crate) fn application_window(connector: Arc<Connector>, scope: Scope, window: Duration) -> Self {
        Self::new(connector, culprit_read::application_budget(window), scope)
    }
    pub(crate) fn new(connector: Arc<Connector>, budget: CollectionBudget, scope: Scope) -> Self {
        let mut accounting = Accounting::new(budget, connector.sessions.clone());
        let observation = connector.observation.as_ref().map(|observer| {
            let receipt = observer.reader_started(connector.owner);
            accounting.observation = Some(receipt.checkpoint);
            receipt.settle
        });
        accounting.connection_work = Some(Default::default());
        let connecting = connector.connecting();
        Self {
            connector,
            scope,
            peer: None,
            active: None,
            connecting,
            streaming: None,
            closed: false,
            lists: ServerLists::default(),
            accounting,
            observation,
            _unanswered: culprit_read::Unanswered::begin(),
        }
    }
    async fn start(&mut self, request: owned::Request, output: RowOutput<Rec>) -> Result<oneshot::Sender<()>> {
        self.connector.fence.ensure_available()?;
        self.connector.check_profile()?;
        if self.closed || self.active.is_some() {
            return Err(CollectionStop::InvalidPage.error());
        }
        self.accounting.remaining()?;
        if self.query_count() >= self.accounting.budget.max_queries {
            return Err(CollectionStop::QueryLimit.error());
        }
        let (owner, cancellation) = oneshot::channel();
        self.connecting = self.connector.connecting();
        self.active = Some(tokio::spawn(
            owned::Task {
                peer: self.peer.take(),
                connector: self.connector.clone(),
                scope: self.scope,
                operation: owned::Rows { request, output },
                accounting: self.accounting.clone(),
                connecting: self.connecting.clone(),
            }
            .run(cancellation),
        ));
        Ok(owner)
    }
    /// The original client belongs to the streaming task or its unacknowledged reply until native EOF.
    /// This preserves acquisition continuity only; it never proves response completion or admits another read.
    pub(crate) fn snapshot_generation(&self) -> Option<u64> {
        let Some(stream) = &self.streaming else { return self.connection_generation() };
        if self.closed || self.active.is_none() || self.peer.is_some() || self.connector.fence.is_uncertain() {
            return None;
        }
        stream.generation().filter(|generation| Some(*generation) == self.accounting.connection_generation())
    }
    pub(crate) fn elapsed(&self) -> Duration {
        self.accounting.time.elapsed()
    }
    pub(crate) async fn begin_stream(&mut self, sql: &str, parameters: Vec<Value>, row_limit: usize) -> Result<()> {
        let generation = self.connection_generation();
        let budget = &self.accounting.budget;
        let (output, receiver) = RowOutput::streaming(budget.page_rows as usize, budget.page_bytes as usize);
        let request = owned::Request {
            sql: sql.into(),
            parameters,
            row_limit,
            byte_limit: budget.total_bytes as usize,
            prepared: false,
        };
        let owner = self.start(request, output).await?;
        self.streaming = Some(StreamingCursor::new(owner, receiver, generation));
        Ok(())
    }
    pub(crate) async fn next_batch(&mut self) -> Result<ReadBatch<Rec>> {
        next_stream_batch!(self.streaming, self.finish_active().await.map(|_| ()), CollectionStop::InvalidPage.error())
    }
    async fn finish_active(&mut self) -> Result<Vec<Rec>> {
        let reply = self.active.as_mut().ok_or_else(|| CollectionStop::InvalidPage.error())?.await;
        self.active.take();
        let result = match reply {
            Ok(reply) if reply.shutdown == SourceShutdown::Quiescent => {
                self.peer = reply.peer;
                reply.result
            }
            reply => {
                self.connector.fence.mark_uncertain();
                let result = reply.map_or_else(|_| Err(CollectionStop::InvalidPage.error()), |reply| reply.result);
                confirm_shutdown(SourceShutdown::Unconfirmed, result)
            }
        };
        if self.peer.is_none()
            && let (Some(profile), Err(cause)) = (self.connector.profile(), &result)
        {
            profile.guard.session_ended(cause);
        }
        result
    }
    pub(crate) fn query_count(&self) -> u32 {
        self.accounting.query_count()
    }
    pub(crate) fn read_metrics(&self) -> Option<ClientReadMetrics> {
        self.accounting.snapshot()
    }
    pub(crate) async fn close(&mut self) -> SourceShutdown {
        self.closed = true;
        self.streaming.take();
        if self.active.is_some() {
            let _ = self.finish_active().await;
        }
        if let Some(peer) = self.peer.take() {
            peer.close().await;
        }
        let shutdown = self.connector.source_shutdown();
        self.accounting.publish();
        if let Some(observer) = self.observation.take() {
            observer(shutdown);
        }
        shutdown
    }
    pub(crate) async fn finish<T: Send>(self, result: Result<T>) -> Result<T> {
        SettledSession::finish(self, result).await
    }
}
impl ReadSession {
    async fn read_once(&mut self, sql: String, parameters: Vec<Value>, row_limit: usize) -> Result<Vec<Rec>> {
        let request = owned::Request {
            sql,
            parameters,
            row_limit,
            byte_limit: self.accounting.budget.page_bytes as usize,
            prepared: false,
        };
        let owner = self.start(request, RowOutput::buffered()).await?;
        culprit_read::until_settled(self.finish_active(), owner).await
    }
}
#[async_trait::async_trait]
impl SettledSession for ReadSession {
    fn generation(&self) -> Option<u64> {
        self.connection_generation()
    }
    async fn settle_session(&mut self) -> SourceShutdown {
        ReadSession::close(self).await
    }
}
impl QueryRead for ReadSession {
    fn connection_generation(&self) -> Option<u64> {
        (!self.closed && self.peer.is_some() && self.active.is_none() && !self.connector.fence.is_uncertain())
            .then(|| self.accounting.connection_generation())
            .flatten()
    }
    async fn explain(&mut self, sql: &str) -> Result<Option<Rec>> {
        let request = owned::Request {
            sql: sql.into(),
            parameters: vec![],
            row_limit: 1,
            byte_limit: self.accounting.budget.page_bytes as usize,
            prepared: true,
        };
        let owner = self.start(request, RowOutput::buffered()).await?;
        let result = culprit_read::until_settled(self.finish_active(), owner).await;
        result.map(|mut rows| rows.pop())
    }
    async fn read(&mut self, sql: &str, parameters: Vec<Value>, row_limit: usize) -> Result<Vec<Rec>> {
        let form = self.lists.form(sql, Instant::now()).into_owned();
        let mut answer = self.read_once(form, parameters.clone(), row_limit).await;
        if let Err(error) = &answer
            && let Some(other) = self.lists.other_form(sql, error, Instant::now())
        {
            answer = self.read_once(other, parameters, row_limit).await;
        }
        answer.map_err(server_lists::without_the_text)
    }
    fn queries_left(&self) -> u32 {
        self.accounting.queries_left()
    }
    fn lists_are_refused(&self) -> bool {
        self.lists.are_refused()
    }
    async fn until_innodb_looks_again(&mut self) -> Result<bool> {
        let at_most = self.accounting.time.remaining().min(WAITS_AT_MOST);
        Ok(self.connector.innodb_copy.until_renewed(at_most).await)
    }
}

#[async_trait::async_trait]
impl OwnedRead for ReadSession {
    fn query_count(&self) -> u32 {
        ReadSession::query_count(self)
    }
    fn read_metrics(&self) -> Option<ClientReadMetrics> {
        ReadSession::read_metrics(self)
    }
    fn stopped_read(&self) -> Option<culprit_model::error::StoppedRead> {
        Some(self.accounting.stopped_read())
    }
    async fn close(&mut self) -> SourceShutdown {
        ReadSession::close(self).await
    }
}
impl Drop for ReadSession {
    fn drop(&mut self) {
        self.accounting.publish();
        // The detached native task retains the clients and route. Releasing the query token asks it to retire;
        // missing proof permanently fences the connector rather than admitting a replacement query. A task that hadn't
        // sent anything yet sends nothing from here on.
        if self.active.is_some() && self.connecting.leave().may_run() {
            self.connector.fence.mark_uncertain();
        }
    }
}
impl Peer {
    const DISCONNECT_TIMEOUT: Duration = Duration::from_secs(1);

    async fn close(self) {
        let timeout = Self::DISCONNECT_TIMEOUT;
        let _ = tokio::join!(
            tokio::time::timeout(timeout, self.client.disconnect()),
            tokio::time::timeout(timeout, self.control.disconnect())
        );
    }
}

#[cfg(test)]
pub(crate) fn preview_lifecycle_timeout(setup: Duration) -> Duration {
    setup
        + culprit_model::limits::PREVIEW_TIMEOUT
        + owned::STATEMENT_GRACE
        + owned::ACKNOWLEDGEMENT_TIMEOUT
        + Peer::DISCONNECT_TIMEOUT
}

/// Run a statement a person started.
pub(crate) async fn statement(
    connector: Arc<Connector>,
    sql: String,
    limit: usize,
    kind: owned::StatementKind,
) -> Result<culprit_model::interactive::ResultSet> {
    until_settled(connector, owned::Statement { sql, limit, kind, setting: None }, None).await
}

/// The server's one-row answer to an `EXPLAIN`. `measured`: it runs the statement, in a read-only transaction.
pub(crate) async fn explain(
    connector: Arc<Connector>,
    request: impl FnOnce(&Connector) -> Result<String> + Send + Sync + 'static,
    measured: bool,
) -> Result<Option<Rec>> {
    until_settled(connector, owned::Explain { request, measured }, None).await
}

pub(crate) async fn preview(
    connector: Arc<Connector>,
    sql: String,
    limit: usize,
    permit: tokio::sync::SemaphorePermit<'static>,
) -> Result<culprit_model::interactive::ResultSet> {
    let preview = owned::Statement { sql, limit, kind: owned::StatementKind::Preview, setting: None };
    until_settled(connector, preview, Some(permit)).await.map_err(preview_error)
}

/// Run an operation in a task that keeps its connections until the server answers or confirms that it stopped.
/// Dropping the caller cancels the work on the server. Nobody waits for the proof then, so this provider stays closed,
/// unless no statement had been sent yet. A caller who asks for a stop waits for the proof.
async fn until_settled<O: owned::Operation + 'static>(
    connector: Arc<Connector>,
    operation: O,
    permit: Option<tokio::sync::SemaphorePermit<'static>>,
) -> Result<O::Output> {
    if let Some(observer) = &connector.observation {
        observer.untracked_enrichment();
    }
    let connecting = connector.connecting();
    let caller = connector.fence.start_connecting(&connecting)?;
    let (owner, cancellation) = oneshot::channel();
    let language = culprit_model::i18n::LanguageContext::current();
    let task = tokio::spawn(async move {
        let _permit = permit;
        language.run_async(settled_work(connector, connecting, None, operation, cancellation)).await
    });
    let reply =
        culprit_read::until_settled(task, owner).await.map_err(|_| CollectionStop::CancellationUnconfirmed.error())?;
    caller.complete(reply.shutdown);
    reply.result
}

async fn settled_work<O: owned::Operation>(
    connector: Arc<Connector>,
    connecting: Connecting,
    peer: Option<Peer>,
    operation: O,
    cancellation: oneshot::Receiver<()>,
) -> Reply<O::Output> {
    let budget = CollectionBudget {
        statement_timeout_ms: culprit_model::limits::OBSERVE_TIMEOUT.as_millis() as u32,
        ..Default::default()
    };
    let accounting = Accounting::new(budget, connector.sessions.clone());
    let task = owned::Task { connector, peer, scope: Scope::Database, operation, accounting, connecting };
    let mut reply = task.run(cancellation).await;
    if let Some(peer) = reply.peer.take() {
        peer.close().await;
    }
    reply
}

fn preview_error(error: culprit_model::Error) -> culprit_model::Error {
    match CollectionStop::from_error(&error) {
        CollectionStop::CancellationUnconfirmed => culprit_model::Error::new(
            culprit_model::ErrorCode::Timeout,
            culprit_model::t!("provider.mysql.preview.cancel_unconfirmed"),
        )
        .with_detail(culprit_model::ErrorDetail::CollectionStopped(CollectionStop::CancellationUnconfirmed)),
        _ => error,
    }
}

#[cfg(test)]
pub(crate) async fn preview_with_clients(
    connector: Arc<Connector>,
    client: Conn,
    control: Conn,
    sql: &str,
    limit: usize,
    setting: &str,
    cancellation: oneshot::Receiver<()>,
) -> Result<culprit_model::interactive::ResultSet> {
    let kind = owned::StatementKind::Preview;
    let preview = owned::Statement { sql: sql.into(), limit, kind, setting: Some(setting.into()) };
    let peer = Peer { client, control, initialized: true, recorded: None };
    let connecting = connector.connecting();
    settled_work(connector, connecting, Some(peer), preview, cancellation).await.result.map_err(preview_error)
}

#[cfg(test)]
mod acquisition_tests;

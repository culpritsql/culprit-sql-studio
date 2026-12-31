use super::*;
use crate::{
    cancellation,
    connect::{Flavor, SESSION_SETUP, Session, SetupLine, map_statement_error},
};
use culprit_model::statement_end::{LeftBehind, PersonsStatement};
use culprit_mysql_knowledge::{lost_read, reads::innodb_copy};
use culprit_protocol::lost_read::{RecordedSession, SessionJournal, StatementKind as SentKind};
use culprit_read::{Connecting, ConnectionStep, ReadWork};
use mysql_async::{QueryResult, prelude::Protocol};
use std::{
    future::{Future, poll_fn},
    sync::atomic::AtomicBool,
};

pub(crate) use culprit_mysql_knowledge::reads::session::VERSION_SQL as VERSION;
pub(crate) const AUTOCOMMIT: &str = "SET SESSION autocommit = 1";
pub(super) const ACKNOWLEDGEMENT_TIMEOUT: Duration = culprit_model::limits::STOP_CONFIRMATION_TIMEOUT;
/// How long after the server's own limit Culprit cancels a statement itself.
pub(super) const STATEMENT_GRACE: Duration = Duration::from_millis(250);
const READ_ONLY: &str = "START TRANSACTION READ ONLY";
/// The server can't prepare this statement (some versions can't prepare every EXPLAIN).
const CANNOT_PREPARE: u32 = 1295;

pub(super) struct Request {
    pub sql: String,
    pub parameters: Vec<Value>,
    pub row_limit: usize,
    pub byte_limit: usize,
    pub prepared: bool,
}
pub(super) struct Task<O> {
    pub peer: Option<Peer>,
    pub connector: Arc<Connector>,
    pub scope: Scope,
    pub operation: O,
    pub accounting: Accounting,
    /// Its caller has a copy, and knows from it whether anything was sent.
    pub connecting: Connecting,
}
#[async_trait::async_trait]
pub(super) trait Operation: Send + Sync {
    type Output: Send;
    /// A person's statement runs on servers that refuse the optional session settings, and can return large values.
    fn person_started(&self) -> bool {
        false
    }
    async fn execute(self, client: &mut Conn, phase: &mut Phase<'_>, connector: &Connector) -> Result<Self::Output>;
}
pub(super) struct Rows {
    pub request: Request,
    pub output: RowOutput<Rec>,
}
#[async_trait::async_trait]
impl Operation for Rows {
    type Output = Vec<Rec>;
    async fn execute(self, client: &mut Conn, phase: &mut Phase<'_>, _connector: &Connector) -> Result<Self::Output> {
        phase.rows(client, &self.request, self.output).await
    }
}
impl<O: Operation> Task<O> {
    pub(super) async fn run(mut self, mut cancellation: oneshot::Receiver<()>) -> Reply<O::Output> {
        if let Err(error) = self.connector.check_profile() {
            return Reply { peer: self.peer.take(), result: Err(error), shutdown: SourceShutdown::Quiescent };
        }
        let work = match self.connector.fence.start_work() {
            Ok(work) => work,
            Err(error) => return Reply { peer: None, result: Err(error), shutdown: SourceShutdown::Unconfirmed },
        };
        let mut shutdown = SourceShutdown::Quiescent;
        let mut interrupted = false;
        let peer = match self.peer.take() {
            Some(peer) => Ok(peer),
            None => self.acquire(&work, &mut cancellation, &mut shutdown).await,
        };
        let mut peer = match peer {
            Ok(peer) if !self.connecting.reached(ConnectionStep::SettingUp) => {
                if let Some(journal) = self.connector.sessions.journal().filter(|_| !peer.initialized) {
                    journal.nothing_sent().await;
                }
                peer.close().await;
                work.complete(shutdown);
                return Reply { peer: None, result: Err(CollectionStop::Cancelled.error()), shutdown };
            }
            Ok(peer) => peer,
            Err(error) => {
                work.complete(shutdown);
                return Reply { peer: None, result: Err(error), shutdown };
            }
        };
        let marker = marker();
        let mut phase = Phase {
            control: &mut peer.control,
            cancellation: &mut cancellation,
            marker: &marker,
            connection_id: peer.client.id(),
            accounting: &self.accounting,
            shutdown: &mut shutdown,
            interrupted: &mut interrupted,
            profile: self.connector.profile().map(|profile| &profile.guard),
            innodb_copy: &self.connector.innodb_copy,
            recorded: self.connector.sessions.journal().zip(peer.recorded.clone()),
        };
        let result = async {
            if !peer.initialized {
                initialize(&mut peer.client, &self.connector, self.scope, self.operation.person_started(), &mut phase)
                    .await?;
                if let Some(journal) = self.connector.sessions.journal() {
                    peer.recorded = name_of(&mut peer.client, &self.connector, &mut phase).await?;
                    journal.opened(peer.recorded.clone()).await?;
                    phase.recorded = Some(journal).zip(peer.recorded.clone());
                }
                peer.initialized = true;
            }
            self.operation.execute(&mut peer.client, &mut phase, &self.connector).await
        }
        .await;
        // A drained native ERR (for example an optional source denied by permissions) still leaves a synchronized
        // client. Interrupted clients are always discarded, even after a confirmed cancellation.
        let keep = !interrupted && shutdown == SourceShutdown::Quiescent;
        let peer = if keep {
            Some(peer)
        } else {
            peer.close().await;
            None
        };
        work.complete(shutdown);
        Reply { peer, result, shutdown }
    }
    async fn connect(&self, control: bool, work: &ReadWork) -> Result<Conn> {
        self.connector.check_profile()?;
        let attempt = self.accounting.connection_work.as_ref().map(|work| work.begin());
        let phase = attempt.as_ref().map(|attempt| attempt.phase(ReadConnectionStage::Acquire, None));
        if let Some(attempt) = &attempt {
            attempt.connection_use(ReadConnectionUse::FreshConnection);
        }
        self.accounting.publish();
        let result = if control {
            self.connector.open_session(Session::Control, work).await
        } else if !self.operation.person_started() {
            self.connector.open_session(Session::Read, work).await
        } else {
            self.connector.open_session(Session::Person, work).await
        };
        if result.is_ok() {
            self.accounting.acquired(attempt.as_ref());
        }
        let result = match result {
            Ok(connection) => match self.connector.check_profile() {
                Ok(()) => Ok(connection),
                Err(error) => {
                    let _ = connection.disconnect().await;
                    Err(error)
                }
            },
            Err(error) => Err(error),
        };
        if let Some(phase) = phase {
            phase.finish(match &result {
                Ok(_) => ReadConnectionOutcome::Completed,
                Err(error) => ReadConnectionOutcome::from_error(error),
            });
        }
        self.accounting.publish();
        result
    }
    async fn acquire(
        &self,
        work: &ReadWork,
        cancellation: &mut oneshot::Receiver<()>,
        shutdown: &mut SourceShutdown,
    ) -> Result<Peer> {
        // Both raw connections perform handshake only, so giving them up leaves no statement behind and closes their
        // sockets. Every SQL setup statement below is an owned phase.
        // The control route remains owned even if a caller disappears during original-response retirement.
        let timeout = self.accounting.remaining()?;
        let journal = self.connector.sessions.journal();
        if let Some(journal) = &journal {
            journal.opening().await?;
        }
        let connecting = &self.connecting;
        let connect = async {
            let client = self.connect(false, work).await?;
            // No read runs on this one, so nobody has to ask about it later.
            let control = self.connect(true, work).await?;
            Ok(Peer { client, control, initialized: false, recorded: None })
        };
        let result = tokio::select! {
            biased;
            _ = cancellation => Err(connecting.given_up(CollectionStop::Cancelled)),
            result = self.accounting.time.limit(timeout, connect) =>
                result.unwrap_or_else(|| Err(connecting.given_up(CollectionStop::TimedOut))),
        };
        if result.is_err() {
            *shutdown = connecting.shutdown();
            if let Some(journal) = &journal {
                journal.nothing_sent().await;
            }
        }
        result
    }
}

fn marker() -> String {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let epoch = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_nanos();
    format!(
        "{} /* read:{:x}-{epoch:x}-{:x} */",
        crate::connect::TAG,
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    )
}

pub(super) struct Phase<'a> {
    control: &'a mut Conn,
    cancellation: &'a mut oneshot::Receiver<()>,
    marker: &'a str,
    connection_id: u32,
    accounting: &'a Accounting,
    shutdown: &'a mut SourceShutdown,
    interrupted: &'a mut bool,
    profile: Option<&'a culprit_read::NativeProfileGuard>,
    innodb_copy: &'a CopyReads,
    /// Who the connection is, for an operation that writes that down.
    recorded: Option<(Arc<dyn SessionJournal>, RecordedSession)>,
}
impl Phase<'_> {
    /// The same connection and shutdown state under another time limit.
    fn with_accounting<'b>(&'b mut self, accounting: &'b Accounting) -> Phase<'b> {
        Phase {
            control: self.control,
            cancellation: self.cancellation,
            marker: self.marker,
            connection_id: self.connection_id,
            accounting,
            shutdown: self.shutdown,
            interrupted: self.interrupted,
            profile: self.profile,
            innodb_copy: self.innodb_copy,
            recorded: self.recorded.clone(),
        }
    }
    /// The record says what is sent before it is sent.
    async fn sending(&self, kind: SentKind) -> Result<()> {
        match &self.recorded {
            Some((journal, session)) => journal.sending(session, kind).await,
            None => Ok(()),
        }
    }
    async fn optional_setup(&mut self, client: &mut Conn, sql: String) -> Result<()> {
        match self.setup(client, sql).await {
            Err(error) if self.goes_on_after(&error) => Ok(()),
            result => result,
        }
    }
    /// The server only refused this statement, and nothing else happened to the session.
    fn goes_on_after(&self, error: &culprit_model::Error) -> bool {
        *self.shutdown == SourceShutdown::Quiescent
            && !*self.interrupted
            && error.code != culprit_model::ErrorCode::Timeout
    }
    async fn setup_line(&mut self, client: &mut Conn, line: &SetupLine) -> Result<()> {
        match (self.setup(client, line.sql.into()).await, line.unmarked) {
            (Err(error), Some(unmarked)) if self.goes_on_after(&error) => self.setup(client, unmarked.into()).await,
            (result, _) => result,
        }
    }
    async fn run<T: Send>(
        &mut self,
        sql: &str,
        work: impl Future<Output = mysql_async::Result<Result<T>>>,
        mut limits: mpsc::Receiver<CollectionStop>,
        progress: &ReadProgress,
        retention: culprit_driver_stream::RetentionControl,
    ) -> Result<T> {
        if let Some(profile) = self.profile {
            profile.ensure_active()?;
        }
        self.accounting.admit()?;
        let timeout = self.accounting.remaining()?;
        let template = self.accounting.metrics.begin(sql);
        let _reading = innodb_copy::is_read_by(sql).then(|| self.innodb_copy.reading());
        let started_at = std::time::Instant::now();
        let started = AtomicBool::new(false);
        tokio::pin!(work);
        let response = poll_fn(|cx| {
            started.store(true, Ordering::Release);
            work.as_mut().poll(cx)
        });
        tokio::pin!(response);
        let completed = tokio::select! {
            biased;
            _ = &mut *self.cancellation => Err(CollectionStop::Cancelled),
            _ = tokio::time::sleep(timeout) => Err(CollectionStop::TimedOut),
            Some(reason) = limits.recv() => Err(reason),
            result = &mut response => Ok(result),
        };
        let (result, outcome) = match completed {
            Ok(result) => {
                if !cancellation::response_completed(&result) {
                    *self.shutdown = SourceShutdown::Unconfirmed;
                }
                let result =
                    confirm_shutdown(*self.shutdown, result.map_err(map_statement_error).and_then(|result| result));
                // A limit can be signalled during this same final poll, before a later protocol error returns.
                let mut outcome = limits.try_recv().ok().map(ReadTaskOutcome::stopped).unwrap_or_default();
                outcome.failed = result.is_err();
                outcome.timed_out |=
                    result.as_ref().err().is_some_and(|error| error.code == culprit_model::ErrorCode::Timeout);
                outcome.unconfirmed = *self.shutdown == SourceShutdown::Unconfirmed;
                (result, outcome)
            }
            Err(reason) => {
                retention.discard();
                *self.interrupted = true;
                if started.load(Ordering::Acquire) {
                    *self.shutdown = cancellation::settle(
                        response,
                        cancellation::request(self.control, self.connection_id, self.marker, self.accounting),
                        ACKNOWLEDGEMENT_TIMEOUT,
                    )
                    .await;
                }
                let unconfirmed = *self.shutdown == SourceShutdown::Unconfirmed;
                let error = if unconfirmed { CollectionStop::CancellationUnconfirmed } else { reason };
                (Err(error.error()), ReadTaskOutcome { unconfirmed, ..ReadTaskOutcome::stopped(reason) })
            }
        };
        self.accounting.metrics.finish(template.as_deref(), started_at.elapsed(), progress, &outcome);
        self.accounting.publish();
        result
    }
    async fn explain(&mut self, client: &mut Conn, sql: String) -> Result<Option<Rec>> {
        let mut request = Request {
            sql,
            parameters: vec![],
            row_limit: 1,
            byte_limit: culprit_model::limits::MAX_RESULT_BYTES,
            prepared: true,
        };
        let statement = match self.prepare(client, &request).await {
            Ok(statement) => statement,
            Err(error)
                if error.diagnostic().and_then(|detail| detail.native_code())
                    == Some(culprit_model::error::DatabaseCode::Number(CANNOT_PREPARE)) =>
            {
                request.prepared = false;
                return Ok(self.rows(client, &request, RowOutput::buffered()).await?.pop());
            }
            Err(error) => return Err(error),
        };
        if statement.num_params() > 0 {
            let missing =
                mysql_async::DriverError::StmtParamsMismatch { required: statement.num_params(), supplied: 0 };
            return Err(crate::connect::map_explain_error(missing.into()));
        }
        Ok(self.prepared_rows(client, &statement, &request, RowOutput::buffered()).await?.pop())
    }
    fn tagged(&self, request: &Request) -> String {
        format!(
            "{} /* culprit:monitor */ /* culprit:template:{} */ {}",
            self.marker,
            culprit_model::plan::digest(request.sql.as_bytes()),
            request.sql
        )
    }
    async fn prepare(&mut self, client: &mut Conn, request: &Request) -> Result<mysql_async::Statement> {
        self.sending(SentKind::Prepare).await?;
        let sql = self.tagged(request);
        let progress = ReadProgress::default();
        let (_, receiver) = mpsc::channel(1);
        let retention = culprit_driver_stream::RetentionControl::default();
        self.run(&request.sql, async { client.prep(sql).await.map(Ok) }, receiver, &progress, retention).await
    }
    async fn prepared_rows(
        &mut self,
        client: &mut Conn,
        statement: &mysql_async::Statement,
        request: &Request,
        output: RowOutput<Rec>,
    ) -> Result<Vec<Rec>> {
        self.sending(lost_read::kind(&request.sql)).await?;
        let retention = output.retention_control();
        let progress = ReadProgress::default();
        let (limits, receiver) = mpsc::channel(1);
        let work = async {
            let result = client.exec_iter(statement, crate::rows::wire_parameters(&request.parameters)).await?;
            drain(result, request, &progress, limits, output).await
        };
        self.run(&request.sql, work, receiver, &progress, retention).await
    }
    async fn rows(&mut self, client: &mut Conn, request: &Request, output: RowOutput<Rec>) -> Result<Vec<Rec>> {
        if request.parameters.is_empty() && !request.prepared {
            self.sending(lost_read::kind(&request.sql)).await?;
            let retention = output.retention_control();
            let sql = self.tagged(request);
            let progress = ReadProgress::default();
            let (limits, receiver) = mpsc::channel(1);
            let work = async {
                let result = client.query_iter(sql).await?;
                drain(result, request, &progress, limits, output).await
            };
            self.run(&request.sql, work, receiver, &progress, retention).await
        } else {
            // Preparation and execution are separate phases: cancellation cannot finish PREPARE and then dispatch
            // a fresh EXECUTE while consuming the original response for shutdown confirmation.
            let statement = self.prepare(client, request).await?;
            self.prepared_rows(client, &statement, request, output).await
        }
    }
    async fn setup(&mut self, client: &mut Conn, sql: String) -> Result<()> {
        self.rows(
            client,
            &Request {
                sql,
                parameters: vec![],
                row_limit: 1,
                byte_limit: self.accounting.budget.page_bytes as usize,
                prepared: false,
            },
            RowOutput::buffered(),
        )
        .await
        .map(|_| ())
    }
}

/// A statement a person started, and what it may do.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum StatementKind {
    /// A table preview: a read with a short limit of its own.
    Preview,
    Read,
    /// A change the person confirmed. It commits as it finishes.
    Change,
}
pub(super) struct Statement {
    pub sql: String,
    pub limit: usize,
    pub kind: StatementKind,
    /// Replaces the preview's server-side limit in tests.
    pub setting: Option<String>,
}
#[async_trait::async_trait]
impl Operation for Statement {
    type Output = culprit_model::interactive::ResultSet;
    fn person_started(&self) -> bool {
        true
    }
    async fn execute(self, client: &mut Conn, phase: &mut Phase<'_>, connector: &Connector) -> Result<Self::Output> {
        let started = std::time::Instant::now();
        let (limit, left) = match self.kind {
            StatementKind::Preview => (culprit_model::limits::PREVIEW_TIMEOUT, LeftBehind::OnlyRead),
            StatementKind::Read => (crate::connect::DEFAULT_STATEMENT_TIMEOUT, LeftBehind::OnlyRead),
            // MyISAM undoes nothing, and a procedure or a DDL statement commits several times.
            StatementKind::Change => (culprit_model::limits::QUERY_TIMEOUT, LeftBehind::Unknown),
        };
        let accounting = match self.kind {
            StatementKind::Preview => {
                let setting =
                    self.setting.unwrap_or_else(|| crate::connect::session_timeout_sql(connector.flavor(), limit));
                phase.optional_setup(client, setting).await?;
                phase.setup(client, READ_ONLY.into()).await?;
                // Setup has its own allowance. The short preview limit starts once setup is done.
                phase.accounting.with_statement_timeout(limit + STATEMENT_GRACE)
            }
            StatementKind::Read => {
                phase.setup(client, READ_ONLY.into()).await?;
                phase.accounting.with_statement_timeout(limit + STATEMENT_GRACE)
            }
            StatementKind::Change => {
                // Sessions open read-only. A change the person chose to run gets a session that can write.
                phase.setup(client, "SET SESSION TRANSACTION READ WRITE".into()).await?;
                // MySQL's own limit only stops SELECTs. MariaDB's stops anything, so it is lifted for a change.
                if let Some(lift) = crate::connect::lift_session_timeout_sql(connector.flavor()) {
                    phase.setup(client, lift.into()).await?;
                }
                phase.accounting.with_statement_timeout(limit)
            }
        };
        let committed = self.kind == StatementKind::Change;
        let progress = ReadProgress::default();
        let (_, limits) = mpsc::channel(1);
        let sql = format!("{} {}", phase.marker, self.sql);
        // A preview got another limit above, and a change on MariaDB none.
        phase.sending(SentKind::Unlimited).await?;
        let finished = std::sync::Mutex::new(None);
        let sent = PersonsStatement::sent_now(limit);
        let answered = phase
            .with_accounting(&accounting)
            .run(
                &self.sql,
                async {
                    let result = crate::read_result_tracked(client, &sql, self.limit, committed, &progress).await?;
                    *finished.lock().unwrap() = Some(result);
                    Ok(Ok(()))
                },
                limits,
                &progress,
                culprit_driver_stream::RetentionControl::default(),
            )
            .await;
        // A change that finishes while it is being stopped keeps its result, because it's committed.
        let is_kept = committed && *phase.shutdown == SourceShutdown::Quiescent;
        let mut result = match (answered, finished.into_inner().unwrap()) {
            (Ok(()), Some(result)) => result,
            (Err(_), Some(result)) if is_kept => result,
            (Err(error), _) => {
                let by_server = crate::connect::is_ended_there(&error);
                return Err(sent.ended(error, by_server, left));
            }
            (Ok(()), None) => unreachable!("a statement without an error has left its result"),
        };
        if !committed {
            phase.setup(client, "ROLLBACK".into()).await?;
        }
        result.elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
        Ok(result)
    }
}

/// `EXPLAIN` as the server answers it: one row.
pub(super) struct Explain<F> {
    /// The request, once the open session has told which server this is.
    pub request: F,
    /// It runs the statement to measure it, inside a read-only transaction.
    pub measured: bool,
}
#[async_trait::async_trait]
impl<F: FnOnce(&Connector) -> Result<String> + Send + Sync> Operation for Explain<F> {
    type Output = Option<Rec>;
    fn person_started(&self) -> bool {
        true
    }
    async fn execute(self, client: &mut Conn, phase: &mut Phase<'_>, connector: &Connector) -> Result<Self::Output> {
        let sql = (self.request)(connector)?;
        if self.measured {
            phase.setup(client, READ_ONLY.into()).await?;
        } else if connector.flavor() == Flavor::Mysql {
            phase.optional_setup(client, "SET SESSION explain_json_format_version = 1".into()).await?;
        }
        let accounting =
            phase.accounting.with_statement_timeout(crate::connect::DEFAULT_STATEMENT_TIMEOUT + STATEMENT_GRACE);
        let sent = PersonsStatement::sent_now(crate::connect::DEFAULT_STATEMENT_TIMEOUT);
        let row = phase.with_accounting(&accounting).explain(client, sql).await.map_err(|error| {
            let by_server = crate::connect::is_ended_there(&error);
            sent.ended(error, by_server, LeftBehind::OnlyRead)
        })?;
        if self.measured {
            phase.setup(client, "ROLLBACK".into()).await?;
        }
        Ok(row)
    }
}

// The version, the autocommit, each `SESSION_SETUP` and the time limit. A read's declared limit counts them too.
const _: () = assert!(3 + SESSION_SETUP.len() as u32 == culprit_mysql_knowledge::reads::session::SESSION_SETUP_QUERIES);

async fn initialize(
    client: &mut Conn,
    connector: &Connector,
    scope: Scope,
    person_started: bool,
    phase: &mut Phase<'_>,
) -> Result<()> {
    let rows = phase
        .rows(
            client,
            &Request { sql: VERSION.into(), parameters: vec![], row_limit: 1, byte_limit: 1024, prepared: false },
            RowOutput::buffered(),
        )
        .await?;
    let version = culprit_mysql_knowledge::reads::session::read_version(&rows)?;
    let flavor = Flavor::of_version(&version);
    if let Some(profile) = connector.profile() {
        profile.verify_version(flavor, &version)?;
    }
    connector.record_version(version);
    // Do not inherit a server/application default that could retain metadata locks across polls.
    phase.setup(client, AUTOCOMMIT.into()).await?;
    for line in SESSION_SETUP {
        match phase.setup_line(client, &line).await {
            Err(error) if !line.required && person_started && phase.goes_on_after(&error) => {}
            result => result?,
        }
    }
    let budget = &phase.accounting.budget;
    if person_started {
        let limit = Duration::from_millis(budget.statement_timeout_ms.into());
        phase.optional_setup(client, crate::connect::session_timeout_sql(flavor, limit)).await?;
    } else {
        let limit = culprit_mysql_knowledge::reads::session::statement_limit(budget);
        phase.setup(client, crate::connect::session_timeout_sql(flavor, limit)).await?;
    }
    if let (Scope::Database, Some(database)) = (scope, &connector.database)
        && let Ok(quoted) = culprit_mysql_portable::PROFILE.grammar().quote_strict(database)
    {
        phase.setup(client, format!("USE {quoted}")).await?;
    }
    Ok(())
}

/// `None` if the server doesn't say who the connection is. It can still be read on, but nobody can ask about it later.
async fn name_of(client: &mut Conn, connector: &Connector, phase: &mut Phase<'_>) -> Result<Option<RecordedSession>> {
    let accounting = phase.accounting.aside();
    let request = Request {
        sql: lost_read::identify(connector.flavor(), connector.version().unwrap_or_default()),
        parameters: vec![],
        row_limit: 1,
        byte_limit: 4096,
        prepared: false,
    };
    let mut phase = phase.with_accounting(&accounting);
    match phase.rows(client, &request, RowOutput::buffered()).await {
        Ok(rows) => Ok(lost_read::session(&rows, phase.connection_id, connector.flavor())),
        Err(error) if error.diagnostic().is_some_and(|diagnostic| diagnostic.native_code().is_some()) => Ok(None),
        Err(error) => Err(error),
    }
}

pub(super) async fn drain<P: Protocol>(
    mut result: QueryResult<'_, '_, P>,
    request: &Request,
    progress: &ReadProgress,
    limits: mpsc::Sender<CollectionStop>,
    mut output: RowOutput<Rec>,
) -> mysql_async::Result<Result<Vec<Rec>>> {
    let mut budget = culprit_protocol::ReadBudget::new(request.row_limit, request.byte_limit);
    let mut failure = None;
    while let Some(row) = result.next().await? {
        if failure.is_some() || output.discarding() {
            continue;
        }
        let retained = match crate::rows::decode_row(row) {
            Ok(row) => {
                let bytes = row.decoded_value_bytes();
                progress.row_arrived();
                progress.bytes.fetch_add(bytes as u64, Ordering::Relaxed);
                match budget.row_started().and_then(|_| budget.charge_values(bytes)) {
                    Ok(()) => output.push(row, bytes).await,
                    Err(error) => Err(error),
                }
            }
            Err(error) => Err(error),
        };
        if let Err(error) = retained {
            let _ = limits.try_send(CollectionStop::from_error(&error));
            output.discard();
            failure = Some(error);
        }
    }
    if !result.is_empty() {
        let _ = limits.try_send(CollectionStop::InvalidPage);
        failure = Some(CollectionStop::InvalidPage.error());
    }
    result.drop_result().await?;
    progress.drained.store(true, Ordering::Release);
    Ok(match failure {
        Some(error) => Err(error),
        None => Ok(output.finish().await),
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn request_markers_are_unique_and_remain_one_tagged_sql_comment_prefix() {
        let roster = crate::DRIVER.roster();
        let first = super::marker();
        let second = super::marker();
        assert_ne!(first, second);
        assert!(first.starts_with(crate::connect::TAG));
        assert!(first.len() < 100);
        assert!(culprit_model::sql::reads_only_for_grammar(
            &format!("{first} SELECT 1"),
            roster.require(&culprit_mysql_knowledge::ID).unwrap()
        ));
    }
}

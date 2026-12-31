use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
};
use std::{future::Future, time::Duration};
use tokio::time::Instant;

use culprit_model::{Result as Settled, error_detail::CollectionStop, limits::STOP_CONFIRMATION_TIMEOUT};
use culprit_read::ReadFence;
use futures_util::{Stream, StreamExt, stream::BoxStream};
use tokio_postgres::{AsyncMessage, Client, Config};
use tokio_postgres_rustls::MakeRustlsConnect;

/// Dial the host's prepared route and retain its forwarding lease through disconnect.
pub async fn connect(
    config: &Config,
    tls: MakeRustlsConnect,
    fence: ReadFence,
    suffix: Option<&'static str>,
    lease: impl Send + 'static,
) -> Result<ObservedSession, tokio_postgres::Error> {
    let (raw, mut connection) = config.connect(tls.clone()).await?;
    let server_version = connection.parameter("server_version").map(str::to_owned);
    let notices = Arc::new(AtomicU64::new(0));
    let observed = notices.clone();
    let driver_fence = fence.clone();
    let connection = tokio::spawn(async move {
        let _lease = lease;
        while let Some(message) = futures_util::future::poll_fn(|cx| connection.poll_message(cx)).await {
            match message {
                Ok(AsyncMessage::Notice(_)) => {
                    observed.fetch_add(1, Ordering::SeqCst);
                }
                Err(_) => {
                    // A broken driver does not prove remote work stopped.
                    driver_fence.mark_uncertain();
                    break;
                }
                _ => {}
            }
        }
    });
    let stop = StopRequest { token: raw.cancel_token(), tls };
    Ok(ObservedSession {
        client: WireClient { raw, suffix, owed: Owed::default() },
        notices,
        connection,
        fence,
        stop,
        server_version,
    })
}

/// Send one request to stop. It has no answer, and one that arrives before the statement does is ignored.
pub async fn cancel(token: &tokio_postgres::CancelToken, tls: MakeRustlsConnect) -> Result<(), tokio_postgres::Error> {
    token.cancel_query(tls).await
}

pub enum Response {
    Text(tokio_postgres::SimpleQueryStream),
    Typed(tokio_postgres::RowStream),
}

/// Issue one owned read. Parameters are sent separately from the statement and its monitoring tag. `before` is a
/// statement without rows that goes in front, in the same message. A message with a parameter has no room for one.
pub async fn send_read(
    client: &Client,
    before: Option<&str>,
    sql: &str,
    suffix: Option<&str>,
    parameter: Option<&(dyn tokio_postgres::types::ToSql + Sync)>,
) -> Result<Response, tokio_postgres::Error> {
    let sql = crate::rows::decorate(&crate::rows::monitoring(sql), suffix);
    match parameter {
        Some(value) => client.query_raw(sql.as_str(), [value]).await.map(Response::Typed),
        None => {
            let sql = before
                .map_or_else(|| sql.clone(), |before| format!("{}; {sql}", crate::rows::decorate(before, suffix)));
            client.simple_query_raw(&sql).await.map(Response::Text)
        }
    }
}

/// One connection's server notices, without retaining server-controlled message text. Distributed statistics can
/// return rows after skipping a node: callers must distinguish that partial read from an empty successful read.
pub struct ObservedSession {
    client: WireClient,
    pub notices: Arc<AtomicU64>,
    connection: tokio::task::JoinHandle<()>,
    fence: ReadFence,
    stop: StopRequest,
    server_version: Option<String>,
}

/// What the server says to every login, before the first statement.
#[derive(Clone, Debug, Default)]
pub struct Login {
    pub process: Option<i32>,
    /// In the words of the server, "17.2" for example.
    pub server_version: Option<String>,
}

impl ObservedSession {
    #[cfg(any(test, feature = "native-test-support"))]
    pub fn fixture_client(&self) -> &Client {
        &self.client.raw
    }

    #[cfg(any(test, feature = "native-test-support"))]
    pub fn into_fixture_client(self) -> Client {
        self.client.raw
    }

    pub fn client(&self) -> &WireClient {
        &self.client
    }

    /// Transfer the client to the caller's owned read loop. The driver keeps the route lease until shutdown. The handle hangs
    /// up on a server that owes nothing but its readiness.
    pub fn into_reader(self) -> (Client, Arc<AtomicU64>, tokio::task::AbortHandle) {
        (self.client.raw, self.notices, self.connection.abort_handle())
    }

    #[cfg(any(test, feature = "native-test-support"))]
    pub fn fixture(
        client: Client,
        suffix: Option<&'static str>,
        connection: tokio::task::JoinHandle<()>,
        fence: ReadFence,
    ) -> Self {
        let stop = StopRequest { token: client.cancel_token(), tls: crate::wire_fixture::tls() };
        let client = WireClient { raw: client, suffix, owed: Owed::default() };
        Self { client, notices: Default::default(), connection, fence, stop, server_version: None }
    }

    pub fn notices(&self) -> u64 {
        self.notices.load(Ordering::SeqCst)
    }

    pub async fn login(&self) -> Login {
        let process = crate::login::process(&self.stop.token).await;
        Login { process, server_version: self.server_version.clone() }
    }
}

/// How many statements of a session still wait for the end of their answer. One whose caller stopped waiting stays in it,
/// because nobody reads any more how it ended.
#[derive(Clone, Default)]
pub(crate) struct Owed(Arc<AtomicUsize>);

impl Owed {
    fn is_nothing(&self) -> bool {
        self.0.load(Ordering::Acquire) == 0
    }

    /// Send a statement and wait for its answer. An error of the server ends it as well. An error of the connection doesn't.
    async fn answer_to<T>(
        &self,
        statement: impl Future<Output = Result<T, tokio_postgres::Error>>,
    ) -> Result<T, tokio_postgres::Error> {
        self.0.fetch_add(1, Ordering::AcqRel);
        let answer = statement.await;
        if answer.as_ref().err().is_none_or(is_from_the_server) {
            self.0.fetch_sub(1, Ordering::AcqRel);
        }
        answer
    }

    /// The same for a statement whose rows are still on their way.
    fn rows_of<T: 'static>(
        &self,
        rows: impl Stream<Item = Result<T, tokio_postgres::Error>> + Send + 'static,
    ) -> BoxStream<'static, Result<T, tokio_postgres::Error>> {
        self.0.fetch_add(1, Ordering::AcqRel);
        let (mut rows, mut owed) = (rows.boxed(), Some(self.clone()));
        futures_util::stream::poll_fn(move |context| {
            let next = std::task::ready!(rows.poll_next_unpin(context));
            if next.as_ref().is_none_or(|row| row.as_ref().err().is_some_and(is_from_the_server))
                && let Some(owed) = owed.take()
            {
                owed.0.fetch_sub(1, Ordering::AcqRel);
            }
            std::task::Poll::Ready(next)
        })
        .boxed()
    }
}

fn is_from_the_server(error: &tokio_postgres::Error) -> bool {
    error.as_db_error().is_some()
}

/// A live client that applies the admitted owner's decoration immediately before sending.
pub struct WireClient {
    pub(crate) raw: Client,
    pub(crate) suffix: Option<&'static str>,
    pub(crate) owed: Owed,
}

impl WireClient {
    pub(crate) async fn simple_query_stream(&self, sql: &str) -> Result<crate::rows::Messages, tokio_postgres::Error> {
        let messages = self.owed.answer_to(self.raw.simple_query_raw(&self.decorate(sql))).await?;
        Ok(self.owed.rows_of(messages))
    }

    pub async fn query_array(
        &self,
        sql: &str,
        values: &(dyn tokio_postgres::types::ToSql + Sync),
    ) -> Result<BoxStream<'static, Result<tokio_postgres::Row, tokio_postgres::Error>>, tokio_postgres::Error> {
        let rows = self.owed.answer_to(self.raw.query_raw(self.decorate(sql).as_str(), [values])).await?;
        Ok(self.owed.rows_of(rows))
    }

    fn decorate(&self, sql: &str) -> String {
        crate::rows::decorate(sql, self.suffix)
    }

    #[cfg(any(test, feature = "native-test-support"))]
    pub async fn simple_query(
        &self,
        sql: &str,
    ) -> std::result::Result<Vec<tokio_postgres::SimpleQueryMessage>, tokio_postgres::Error> {
        self.owed.answer_to(self.raw.simple_query(&self.decorate(sql))).await
    }

    pub async fn batch_execute(&self, sql: &str) -> std::result::Result<(), tokio_postgres::Error> {
        self.owed.answer_to(self.raw.batch_execute(&self.decorate(sql))).await
    }

    pub async fn prepare(&self, sql: &str) -> std::result::Result<tokio_postgres::Statement, tokio_postgres::Error> {
        self.owed.answer_to(self.raw.prepare(&self.decorate(sql))).await
    }

    pub async fn query(
        &self,
        sql: &str,
        params: &[&(dyn tokio_postgres::types::ToSql + Sync)],
    ) -> std::result::Result<Vec<tokio_postgres::Row>, tokio_postgres::Error> {
        self.owed.answer_to(self.raw.query(self.decorate(sql).as_str(), params)).await
    }

    pub async fn query_opt(
        &self,
        sql: &str,
        params: &[&(dyn tokio_postgres::types::ToSql + Sync)],
    ) -> std::result::Result<Option<tokio_postgres::Row>, tokio_postgres::Error> {
        self.owed.answer_to(self.raw.query_opt(self.decorate(sql).as_str(), params)).await
    }
}

/// How long a session may take to get ready for its next statement after the server has ended one with an error. Nothing runs
/// in that time, so nobody asks for a stop. PostgreSQL is ready at once. YugabyteDB first waits until its node knows the
/// newest catalog, and hears of it once a second: of 12,983 reads the slowest got ready after 1,022 ms.
pub const READY_AFTER_ERROR: Duration = Duration::from_secs(2);
/// How often the server is asked to stop what a session runs, until it has.
const STOP_INTERVAL: Duration = Duration::from_millis(500);
/// A connection that hangs must leave time to ask once more. A slow TLS handshake still fits.
const STOP_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(2);
/// A session whose work was stopped has already had its time to settle.
const CLOSE_AFTER_STOP: Duration = Duration::from_secs(1);

/// Asks the server to stop whatever a session runs. Only the end of the reply it owes, or of the original session,
/// proves that nothing runs.
pub struct StopRequest {
    pub token: tokio_postgres::CancelToken,
    pub tls: MakeRustlsConnect,
}

/// The reply didn't end in the time that Culprit waits for a server to confirm a stop.
pub struct Unanswered {
    /// The server took at least one of the requests.
    pub delivered: bool,
}

impl StopRequest {
    /// Ask until the caller has its answer. Each request has a connection of its own and starts after the one before
    /// it has ended, so a server that is already full never gets more than one.
    async fn repeat(&self, delivered: &AtomicBool) -> std::convert::Infallible {
        loop {
            let request = cancel(&self.token, self.tls.clone());
            if let Ok(Ok(())) = tokio::time::timeout(STOP_ATTEMPT_TIMEOUT, request).await {
                delivered.store(true, Ordering::Relaxed);
            }
            tokio::time::sleep(STOP_INTERVAL).await;
        }
    }

    /// Ask until the reply has ended. From then on nothing more is sent: behind a pooler, a late request can stop a
    /// statement of somebody else.
    pub async fn until_answered<T>(&self, reply: impl Future<Output = T>) -> Result<T, Unanswered> {
        let delivered = AtomicBool::new(false);
        tokio::select! {
            biased;
            reply = tokio::time::timeout(STOP_CONFIRMATION_TIMEOUT, reply) => {
                reply.map_err(|_| Unanswered { delivered: delivered.load(Ordering::Relaxed) })
            }
            never = self.repeat(&delivered) => match never {},
        }
    }

    /// Wait for the driver to read every reply it is owed and close the session. Its client must be gone by now.
    async fn until_closed(
        &self,
        driver: &mut tokio::task::JoinHandle<()>,
        patience: Duration,
        limit: Duration,
    ) -> bool {
        let delivered = AtomicBool::new(false);
        let asking = async {
            tokio::time::sleep(patience).await;
            self.repeat(&delivered).await
        };
        tokio::select! {
            biased;
            ended = tokio::time::timeout(limit, driver) => matches!(ended, Ok(Ok(()))),
            never = asking => match never {},
        }
    }
}

/// What a session's work returned. Only [`SettledClient::within`] makes one, so no work runs without a limit.
#[must_use = "finish the session with this outcome"]
pub struct Outcome<T> {
    result: Settled<T>,
    /// The work had to be stopped, which has used up most of the time there was to settle.
    stopped: bool,
}

impl<T> Outcome<T> {
    /// The value, for work that goes on in the same session. A failure still has to finish it.
    pub fn value(self) -> Result<T, Self> {
        match self.result {
            Ok(value) => Ok(value),
            Err(error) => Err(Self { result: Err(error), stopped: self.stopped }),
        }
    }
}

/// Linear interactive PostgreSQL-wire session. Must be consumed via [`SettledClient::finish`] so the wire
/// `Terminate` frame and transport EOF are confirmed before returning to the caller. Dropping it stops its statement
/// on the server. Nobody waits for the proof then, so the provider stays closed.
#[must_use = "every pgwire session must be settled with finish() so driver teardown is confirmed"]
pub struct SettledClient {
    client: Option<WireClient>,
    /// Present until the driver has ended.
    open: Option<(tokio::task::JoinHandle<()>, StopRequest)>,
    fence: ReadFence,
    /// Its caller hears of the end only from `finish`.
    unanswered: culprit_read::Unanswered,
}

impl SettledClient {
    pub fn from_observed(session: ObservedSession) -> Self {
        Self {
            client: Some(session.client),
            open: Some((session.connection, session.stop)),
            fence: session.fence,
            unanswered: culprit_read::Unanswered::begin(),
        }
    }

    pub fn client(&self) -> &WireClient {
        self.client.as_ref().expect("SettledClient used after finish")
    }

    /// Do this session's work until `deadline`, or until its caller asks for a stop. Then ask the server to stop it. The
    /// server has its own limit for each statement, which normally ends one first.
    pub async fn within<T>(&self, deadline: Instant, work: impl Future<Output = Settled<T>>) -> Outcome<T> {
        tokio::pin!(work);
        let reason = tokio::select! {
            biased;
            result = &mut work => return Outcome { result, stopped: false },
            () = self.unanswered.stop_asked() => CollectionStop::Cancelled,
            () = tokio::time::sleep_until(deadline) => CollectionStop::TimedOut,
        };
        let (_, stop) = self.open.as_ref().expect("SettledClient used after finish");
        let result = match stop.until_answered(&mut work).await {
            // It may have committed a change, so a statement that finishes now keeps its result.
            Ok(Ok(value)) => Ok(value),
            // What the server answered shows whether it undid a change.
            Ok(Err(answer)) => Err(match answer.diagnostic().and_then(|diagnostic| diagnostic.class) {
                Some(class) => reason.error().with_class(class),
                None => reason.error(),
            }),
            Err(_) => Err(reason.error()),
        };
        Outcome { result, stopped: true }
    }

    pub async fn finish<T>(mut self, outcome: Outcome<T>) -> Settled<T> {
        let nothing_runs = self.client().owed.is_nothing();
        drop(self.client.take());
        let closed = if nothing_runs {
            // There is nothing to stop. A caller that leaves now leaves no doubt behind either.
            let (mut driver, _) = self.open.take().expect("SettledClient used after finish");
            match tokio::time::timeout(READY_AFTER_ERROR, &mut driver).await {
                Ok(ended) => ended.is_ok(),
                Err(_) => {
                    driver.abort();
                    true
                }
            }
        } else {
            let (driver, stop) = self.open.as_mut().expect("SettledClient used after finish");
            let limit = if outcome.stopped { CLOSE_AFTER_STOP } else { STOP_CONFIRMATION_TIMEOUT };
            let closed = stop.until_closed(driver, STOP_INTERVAL, limit).await;
            self.open = None;
            closed
        };
        if closed && !self.fence.is_uncertain() {
            return outcome.result;
        }
        self.fence.mark_uncertain();
        Err(CollectionStop::CancellationUnconfirmed.error())
    }
}

impl std::ops::Deref for SettledClient {
    type Target = WireClient;

    fn deref(&self) -> &Self::Target {
        self.client()
    }
}

impl Drop for SettledClient {
    fn drop(&mut self) {
        // `finish` leaves the driver here until it has ended, so a cancelled `finish` arrives here too.
        let Some((mut driver, stop)) = self.open.take() else { return };
        self.fence.mark_uncertain();
        drop(self.client.take());
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                stop.until_closed(&mut driver, Duration::ZERO, STOP_CONFIRMATION_TIMEOUT).await;
            });
        }
    }
}

use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
use std::{future::Future, time::Duration};
use tokio::time::Instant;

use culprit_model::{Result as Settled, error_detail::CollectionStop, limits::STOP_CONFIRMATION_TIMEOUT};
use culprit_read::ReadFence;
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
    Ok(ObservedSession { client: WireClient { raw, suffix }, notices, connection, fence, stop })
}

pub async fn cancel(token: &tokio_postgres::CancelToken, tls: MakeRustlsConnect) -> Result<(), tokio_postgres::Error> {
    token.cancel_query(tls).await
}

pub enum Response {
    Text(tokio_postgres::SimpleQueryStream),
    Typed(tokio_postgres::RowStream),
}

/// Issue one owned read. Parameters are sent separately from the statement and its monitoring tag.
pub async fn send_read(
    client: &Client,
    sql: &str,
    suffix: Option<&str>,
    parameter: Option<&(dyn tokio_postgres::types::ToSql + Sync)>,
) -> Result<Response, tokio_postgres::Error> {
    let sql = crate::rows::decorate(&crate::rows::monitoring(sql), suffix);
    match parameter {
        Some(value) => client.query_raw(sql.as_str(), [value]).await.map(Response::Typed),
        None => client.simple_query_raw(&sql).await.map(Response::Text),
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

    /// Transfer the client to the caller's owned read loop. The driver keeps the route lease until shutdown.
    pub fn into_reader(self) -> (Client, Arc<AtomicU64>) {
        (self.client.raw, self.notices)
    }

    #[cfg(any(test, feature = "native-test-support"))]
    pub fn fixture(
        client: Client,
        suffix: Option<&'static str>,
        connection: tokio::task::JoinHandle<()>,
        fence: ReadFence,
    ) -> Self {
        let stop = StopRequest { token: client.cancel_token(), tls: crate::wire_fixture::tls() };
        Self { client: WireClient { raw: client, suffix }, notices: Default::default(), connection, fence, stop }
    }

    pub fn notices(&self) -> u64 {
        self.notices.load(Ordering::SeqCst)
    }
}

/// A live client that applies the admitted owner's decoration immediately before sending.
pub struct WireClient {
    pub(crate) raw: Client,
    pub(crate) suffix: Option<&'static str>,
}

impl WireClient {
    pub(crate) async fn simple_query_stream(
        &self,
        sql: &str,
    ) -> Result<tokio_postgres::SimpleQueryStream, tokio_postgres::Error> {
        self.raw.simple_query_raw(&self.decorate(sql)).await
    }

    pub async fn query_array(
        &self,
        sql: &str,
        values: &(dyn tokio_postgres::types::ToSql + Sync),
    ) -> Result<tokio_postgres::RowStream, tokio_postgres::Error> {
        self.raw.query_raw(self.decorate(sql).as_str(), [values]).await
    }

    fn decorate(&self, sql: &str) -> String {
        crate::rows::decorate(sql, self.suffix)
    }

    #[cfg(any(test, feature = "native-test-support"))]
    pub async fn simple_query(
        &self,
        sql: &str,
    ) -> std::result::Result<Vec<tokio_postgres::SimpleQueryMessage>, tokio_postgres::Error> {
        self.raw.simple_query(&self.decorate(sql)).await
    }

    pub async fn batch_execute(&self, sql: &str) -> std::result::Result<(), tokio_postgres::Error> {
        self.raw.batch_execute(&self.decorate(sql)).await
    }

    pub async fn prepare(&self, sql: &str) -> std::result::Result<tokio_postgres::Statement, tokio_postgres::Error> {
        self.raw.prepare(&self.decorate(sql)).await
    }

    pub async fn query(
        &self,
        sql: &str,
        params: &[&(dyn tokio_postgres::types::ToSql + Sync)],
    ) -> std::result::Result<Vec<tokio_postgres::Row>, tokio_postgres::Error> {
        self.raw.query(self.decorate(sql).as_str(), params).await
    }

    pub async fn query_opt(
        &self,
        sql: &str,
        params: &[&(dyn tokio_postgres::types::ToSql + Sync)],
    ) -> std::result::Result<Option<tokio_postgres::Row>, tokio_postgres::Error> {
        self.raw.query_opt(self.decorate(sql).as_str(), params).await
    }
}

/// How often the server is asked to stop what a session runs, until it has.
const STOP_INTERVAL: Duration = Duration::from_millis(500);
/// A session whose work was stopped has already had its time to settle.
const CLOSE_AFTER_STOP: Duration = Duration::from_secs(1);

/// Asks the server to stop whatever a session runs. The request has no answer, and one that arrives before the
/// statement does is ignored. Only the end of the original session proves that nothing runs.
struct StopRequest {
    token: tokio_postgres::CancelToken,
    tls: MakeRustlsConnect,
}

impl StopRequest {
    /// Ask until the caller has its answer.
    async fn repeat(&self) -> std::convert::Infallible {
        loop {
            let _ = cancel(&self.token, self.tls.clone()).await;
            tokio::time::sleep(STOP_INTERVAL).await;
        }
    }

    /// Wait for the driver to read every reply it is owed and close the session. Its client must be gone by now.
    async fn until_closed(
        &self,
        driver: &mut tokio::task::JoinHandle<()>,
        patience: Duration,
        limit: Duration,
    ) -> bool {
        let asking = async {
            tokio::time::sleep(patience).await;
            self.repeat().await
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
}

impl SettledClient {
    pub fn from_observed(session: ObservedSession) -> Self {
        Self { client: Some(session.client), open: Some((session.connection, session.stop)), fence: session.fence }
    }

    pub fn client(&self) -> &WireClient {
        self.client.as_ref().expect("SettledClient used after finish")
    }

    /// Do this session's work until `deadline`, then ask the server to stop it. The server has its own limit for each
    /// statement, which normally ends one first.
    pub async fn within<T>(&self, deadline: Instant, work: impl Future<Output = Settled<T>>) -> Outcome<T> {
        tokio::pin!(work);
        if let Ok(result) = tokio::time::timeout_at(deadline, &mut work).await {
            return Outcome { result, stopped: false };
        }
        let (_, stop) = self.open.as_ref().expect("SettledClient used after finish");
        let result = tokio::select! {
            reply = tokio::time::timeout(STOP_CONFIRMATION_TIMEOUT, &mut work) => match reply {
                // It may have committed a change, so a statement that finishes now keeps its result.
                Ok(Ok(value)) => Ok(value),
                _ => Err(CollectionStop::TimedOut.error()),
            },
            never = stop.repeat() => match never {},
        };
        Outcome { result, stopped: true }
    }

    pub async fn finish<T>(mut self, outcome: Outcome<T>) -> Settled<T> {
        drop(self.client.take());
        let (driver, stop) = self.open.as_mut().expect("SettledClient used after finish");
        let limit = if outcome.stopped { CLOSE_AFTER_STOP } else { STOP_CONFIRMATION_TIMEOUT };
        let closed = stop.until_closed(driver, STOP_INTERVAL, limit).await;
        self.open = None;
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

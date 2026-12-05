use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
use std::time::Duration;

use culprit_model::error_detail::CollectionStop;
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
    let (raw, mut connection) = config.connect(tls).await?;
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
    Ok(ObservedSession { client: WireClient { raw, suffix }, notices, connection, fence })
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
        Self { client: WireClient { raw: client, suffix }, notices: Default::default(), connection, fence }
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

const CLOSE_TIMEOUT: Duration = Duration::from_secs(5);

/// Linear interactive PostgreSQL-wire session. Must be consumed via [`SettledClient::finish`] so the wire
/// `Terminate` frame and transport EOF are confirmed before returning to the caller.
#[must_use = "every pgwire session must be settled with finish() so driver teardown is confirmed"]
pub struct SettledClient {
    client: Option<WireClient>,
    connection: Option<tokio::task::JoinHandle<()>>,
    fence: ReadFence,
}

impl SettledClient {
    pub fn from_observed(session: ObservedSession) -> Self {
        Self { client: Some(session.client), connection: Some(session.connection), fence: session.fence }
    }

    pub fn client(&self) -> &WireClient {
        self.client.as_ref().expect("SettledClient used after finish")
    }

    pub async fn finish<T>(mut self, result: culprit_model::Result<T>) -> culprit_model::Result<T> {
        drop(self.client.take());
        let handle = self.connection.as_mut().expect("SettledClient connection task missing");
        let confirmed =
            matches!(tokio::time::timeout(CLOSE_TIMEOUT, handle).await, Ok(Ok(()))) && !self.fence.is_uncertain();
        drop(self.connection.take());
        if !confirmed {
            self.fence.mark_uncertain();
            return match result {
                Err(error) => Err(error),
                Ok(_) => Err(CollectionStop::CancellationUnconfirmed.error()),
            };
        }
        result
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
        // Keep the handle in self until finish observes the outcome. A cancelled finish can have dropped the client
        // already while the driver still has work to drain.
        if self.connection.is_some() {
            self.fence.mark_uncertain();
        }
    }
}

//! Minimal bounded probe server. No database, destination, credential or filesystem calls on request paths.
use super::CollectorHealth;
use culprit_model::{Error, ErrorCode, Result, error_detail::DeliveryProblem, locate_error, t};
use std::{io::ErrorKind, net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinSet,
};
use tokio_util::sync::CancellationToken;

const MAX_CONNECTIONS: usize = 8;
const MAX_REQUEST_BYTES: usize = 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const ACCEPT_PAUSE: Duration = Duration::from_millis(200);

/// Where the probes come from.
trait Accept {
    fn accept(&self) -> impl Future<Output = std::io::Result<TcpStream>> + Send;
}
impl Accept for TcpListener {
    async fn accept(&self) -> std::io::Result<TcpStream> {
        Ok(self.accept().await?.0)
    }
}

pub struct HealthServer {
    listener: TcpListener,
    health: CollectorHealth,
}
impl HealthServer {
    pub async fn bind(address: SocketAddr, health: CollectorHealth) -> Result<Self> {
        let listener =
            TcpListener::bind(address).await.map_err(|cause| locate_error!(cannot_listen(address, &cause)))?;
        Ok(Self { listener, health })
    }
    /// Nothing that a probe does can end the collector.
    pub async fn run(self, cancellation: &CancellationToken) {
        serve(self.listener, self.health, cancellation).await;
    }
}
async fn serve(listener: impl Accept, health: CollectorHealth, cancellation: &CancellationToken) {
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _=cancellation.cancelled()=>break,
            // Its caller gets no answer and asks again.
            _=tasks.join_next(),if !tasks.is_empty()=>{},
            accepted=listener.accept(),if tasks.len()<MAX_CONNECTIONS=>{
                // The machine can be out of file descriptors for a moment, or the caller is gone already. That is no
                // reason to end the collector, and a caller that waits is accepted at the next try.
                let Ok(socket)=accepted else {
                    tokio::select!{_=cancellation.cancelled()=>{},_=tokio::time::sleep(ACCEPT_PAUSE)=>{}}
                    continue;
                };
                let health=health.clone();
                let language = culprit_model::i18n::LanguageContext::current();
                tasks.spawn(async move{let _=language.run_async(reply(socket,health)).await;});
            },
        }
    }
    drop(listener);
    // Every accepted socket has a deadline. Shutdown retains ownership until these tasks end.
    while tasks.join_next().await.is_some() {}
}
async fn reply(mut socket: TcpStream, health: CollectorHealth) -> Result<()> {
    let Some(request) = tokio::time::timeout(REQUEST_TIMEOUT, read_request(&mut socket))
        .await
        .map_err(|_| locate_error!(failed()))??
    else {
        return Ok(());
    };
    let (status, content_type, body) = response(&request, health).await?;
    let headers = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    tokio::time::timeout(REQUEST_TIMEOUT, async {
        socket.write_all(headers.as_bytes()).await.map_err(|_| locate_error!(failed()))?;
        socket.write_all(&body).await.map_err(|_| locate_error!(failed()))?;
        socket.shutdown().await.map_err(|_| locate_error!(failed()))
    })
    .await
    .map_err(|_| locate_error!(failed()))?
}
async fn read_request(socket: &mut TcpStream) -> Result<Option<String>> {
    let mut bytes = [0u8; MAX_REQUEST_BYTES];
    let mut used = 0;
    while used < bytes.len() && !bytes[..used].windows(4).any(|w| w == b"\r\n\r\n") {
        let count = socket.read(&mut bytes[used..]).await.map_err(|_| locate_error!(failed()))?;
        if count == 0 {
            return Ok(None);
        }
        used += count;
    }
    if !bytes[..used].windows(4).any(|w| w == b"\r\n\r\n") {
        return Ok(Some(String::new()));
    }
    let line = bytes[..used].split(|b| *b == b'\n').next().unwrap_or(&[]);
    Ok(Some(std::str::from_utf8(line).ok().and_then(|s| s.strip_suffix('\r')).unwrap_or("").into()))
}
async fn response(request: &str, health: CollectorHealth) -> Result<(&'static str, &'static str, Vec<u8>)> {
    Ok(match request {
        "GET /live HTTP/1.1" | "GET /live HTTP/1.0" => ("200 OK", "text/plain", b"live\n".to_vec()),
        "GET /ready HTTP/1.1" | "GET /ready HTTP/1.0" => {
            let (ready, waits) = health.readiness()?;
            let (status, state) = if ready { ("200 OK", "ready") } else { ("503 Service Unavailable", "not ready") };
            (status, "text/plain", format!("{state}\n{}", waits.concat()).into_bytes())
        }
        "GET /metrics HTTP/1.1" | "GET /metrics HTTP/1.0" => {
            // Keep the request task and its capacity slot until formatting finishes. A network deadline
            // cannot retire an owned CPU worker or put metrics work on the native cancellation executor.
            let language = culprit_model::i18n::LanguageContext::current();
            let reply = tokio::task::spawn_blocking(move || language.run(move || health.reply()))
                .await
                .map_err(|_| locate_error!(failed()))??;
            ("200 OK", "text/plain; version=0.0.4", reply.metrics)
        }
        _ => ("404 Not Found", "text/plain", b"not found\n".to_vec()),
    })
}
fn cannot_listen(address: SocketAddr, cause: &std::io::Error) -> Error {
    let address = address.to_string();
    let message = match cause.kind() {
        ErrorKind::AddrInUse => t!("collector.health_address_in_use", address = address),
        _ => t!("collector.health_address_refused", address = address),
    };
    Error::new(ErrorCode::InvalidInput, message).with_os_error(cause, None)
}
fn failed() -> Error {
    DeliveryProblem::Storage.error()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::ArchiveOutage;

    async fn get(address: SocketAddr, path: &str) -> String {
        let mut socket = TcpStream::connect(address).await.unwrap();
        socket.write_all(format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes()).await.unwrap();
        let mut bytes = vec![];
        socket.read_to_end(&mut bytes).await.unwrap();
        String::from_utf8(bytes).unwrap()
    }
    #[tokio::test]
    async fn an_address_that_cannot_be_used_is_named_and_nobody_looks_for_the_fault_in_the_store() {
        let taken = TcpListener::bind("127.0.0.1:0").await.unwrap();
        // The second one is reserved for examples, so no machine has it.
        for (address, said) in [
            (taken.local_addr().unwrap(), "Another program uses"),
            ("192.0.2.1:9098".parse().unwrap(), "can't listen at"),
        ] {
            let Err(error) = HealthServer::bind(address, crate::health::tests::health()).await else {
                panic!("{address}")
            };
            assert!(error.message.contains(&address.to_string()) && error.message.contains(said), "{}", error.message);
        }
    }
    #[tokio::test]
    async fn liveness_survives_initialization_or_unconfirmed_native_work_and_shutdown_drains_accepted_connections() {
        let health = crate::health::tests::health();
        let server = HealthServer::bind("127.0.0.1:0".parse().unwrap(), health.clone()).await.unwrap();
        let address = server.listener.local_addr().unwrap();
        let cancellation = CancellationToken::new();
        let ending = cancellation.clone();
        let worker = tokio::spawn(async move { server.run(&ending).await });
        assert!(get(address, "/live").await.starts_with("HTTP/1.1 200"));
        assert!(get(address, "/ready").await.starts_with("HTTP/1.1 503"));
        let awaited = ArchiveOutage { awaited: Some("archive".into()), ..crate::health::tests::outage(None) };
        health.archive(Some(&awaited)).unwrap();
        assert!(get(address, "/ready").await.contains("\r\n\r\nnot ready\narchive-awaited: "));
        assert!(get(address, "/metrics").await.contains("culprit_collector_archive_silent_seconds 90\n"));
        health.archive_root(43_000).unwrap();
        assert!(get(address, "/metrics").await.contains("culprit_collector_archive_root_bytes 43000\n"));
        health.archive(None).unwrap();
        health.initialized().unwrap();
        health.outbox(&crate::health::tests::status(0)).unwrap();
        assert!(get(address, "/ready").await.starts_with("HTTP/1.1 200"));
        health.outbox(&crate::health::tests::status(1)).unwrap();
        health.source_disabled().unwrap();
        assert!(get(address, "/live").await.starts_with("HTTP/1.1 200"));
        assert!(get(address, "/ready").await.starts_with("HTTP/1.1 503"));
        let metrics = get(address, "/metrics").await;
        assert!(metrics.contains("culprit_collector_outbox_source_debts 1"));
        assert!(metrics.contains("{connection=\"private-connection-canary\","));
        assert!(get(address, "/not-a-route").await.starts_with("HTTP/1.1 404"));
        cancellation.cancel();
        tokio::time::timeout(REQUEST_TIMEOUT * 2, worker).await.unwrap().unwrap();
        // The joined owner has dropped its listener. Probing its old port races another test acquiring that port.
    }

    /// Out of file descriptors for the first tries.
    struct Exhausted(TcpListener, std::sync::atomic::AtomicU32);
    impl Accept for Exhausted {
        async fn accept(&self) -> std::io::Result<TcpStream> {
            if self.1.fetch_add(1, std::sync::atomic::Ordering::Relaxed) < 2 {
                return Err(std::io::Error::other("too many open files"));
            }
            Accept::accept(&self.0).await
        }
    }
    #[tokio::test]
    async fn a_connection_that_cannot_be_accepted_ends_neither_the_probes_nor_the_process() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let cancellation = CancellationToken::new();
        let ending = cancellation.clone();
        let exhausted = Exhausted(listener, 0.into());
        let health = crate::health::tests::health();
        let worker = tokio::spawn(async move { serve(exhausted, health, &ending).await });
        assert!(get(address, "/live").await.starts_with("HTTP/1.1 200"));
        cancellation.cancel();
        tokio::time::timeout(REQUEST_TIMEOUT * 2, worker).await.unwrap().unwrap();
    }
}

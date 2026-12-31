//! Capture actual frontend SQL messages from a disposable in-memory protocol peer.

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_postgres::Client;

use crate::{WireClient, rows::SimpleQuery};

pub async fn message(socket: &mut tokio::io::DuplexStream, tag: u8, body: &[u8]) {
    socket.write_u8(tag).await.unwrap();
    socket.write_u32((body.len() + 4) as u32).await.unwrap();
    socket.write_all(body).await.unwrap();
}

/// A fixture's server is reached over plain TCP or an in-memory pipe, so this is never used to encrypt anything.
pub fn tls() -> tokio_postgres_rustls::MakeRustlsConnect {
    crate::tls::connector(crate::tls::Verification::None, None).unwrap_or_else(|_| panic!("a fixture's TLS client"))
}

// A protocol peer exercises the real streaming driver without needing a live database or executing SQL.
pub async fn connected_peer() -> (Client, tokio::task::JoinHandle<()>, tokio::io::DuplexStream) {
    let (client_io, mut socket) = tokio::io::duplex(64 * 1024);
    let startup = async {
        let length = socket.read_u32().await.unwrap() as usize;
        socket.read_exact(&mut vec![0; length - 4]).await.unwrap();
        message(&mut socket, b'R', &0u32.to_be_bytes()).await;
        message(&mut socket, b'Z', b"I").await;
    };
    let mut config = tokio_postgres::Config::new();
    config.user("test").ssl_mode(tokio_postgres::config::SslMode::Disable);
    let (connected, ()) = tokio::join!(config.connect_raw(client_io, tokio_postgres::NoTls), startup);
    let (client, connection) = connected.unwrap();
    let driver = tokio::spawn(async move {
        let _ = connection.await;
    });
    (client, driver, socket)
}

#[derive(Clone, Copy)]
pub enum Send {
    Monitoring,
    OwnedRead,
    Batch,
    Prepare,
}

pub async fn capture_sql(
    before: Option<&'static str>,
    suffix: Option<&'static str>,
    operation: Send,
    sql: &str,
) -> String {
    let (raw, driver, mut socket) = connected_peer().await;
    let client = WireClient { raw, suffix, owed: Default::default() };
    let request = async {
        match operation {
            Send::Monitoring => drop(client.send(&crate::rows::monitoring(sql)).await),
            Send::OwnedRead => drop(crate::send_read(&client.raw, before, sql, suffix, None).await),
            Send::Batch => drop(client.batch_execute(sql).await),
            Send::Prepare => drop(client.prepare(sql).await),
        }
        std::future::pending::<()>().await;
    };
    let message = async {
        let tag = socket.read_u8().await.unwrap();
        let size = socket.read_u32().await.unwrap() as usize;
        let mut body = vec![0; size - 4];
        socket.read_exact(&mut body).await.unwrap();
        match operation {
            Send::Prepare => {
                assert_eq!(tag, b'P');
                let end = body.iter().position(|&byte| byte == 0).unwrap();
                nul_terminated(&body[end + 1..])
            }
            Send::Monitoring | Send::OwnedRead | Send::Batch => {
                assert_eq!(tag, b'Q');
                nul_terminated(&body)
            }
        }
    };
    let captured = tokio::select! {
        _ = request => panic!("request ended before the peer saw SQL"),
        captured = tokio::time::timeout(std::time::Duration::from_secs(5), message) => captured.unwrap(),
    };
    driver.abort();
    captured
}

fn nul_terminated(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&byte| byte == 0).unwrap();
    String::from_utf8(bytes[..end].to_vec()).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rows::{TAG, monitoring};

    #[tokio::test]
    async fn owned_read_sends_the_tag_and_only_the_supplied_suffix() {
        let sql = "SELECT 1";
        let suffix = "/* fixture route */";
        let expected = monitoring(sql);
        assert_eq!(capture_sql(None, None, Send::OwnedRead, sql).await, format!("{expected}\n{TAG}"));
        let suffixed = format!("{expected}\n{suffix} {TAG}");
        assert_eq!(capture_sql(None, Some(suffix), Send::OwnedRead, sql).await, suffixed);
        // Each statement of the message is ours, because a server keeps them apart in its statistics.
        let both = capture_sql(Some("SET a = b"), Some(suffix), Send::OwnedRead, sql).await;
        assert_eq!(both, format!("SET a = b\n{suffix} {TAG}; {suffixed}"));
    }

    #[tokio::test]
    async fn prepare_preserves_the_parameter_marker_without_an_owner_policy() {
        let sql = "SELECT $1::integer";
        assert_eq!(capture_sql(None, None, Send::Prepare, sql).await, format!("{sql}\n{TAG}"));
    }
}

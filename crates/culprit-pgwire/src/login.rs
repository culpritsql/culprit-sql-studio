//! The process ID that the server gave this connection when it logged in. The driver keeps it for the request that stops
//! a statement and doesn't show it, so that request is written into memory and read from there.
use std::{
    convert::Infallible,
    future::{Ready, ready},
    io::Result,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_postgres::{
    CancelToken,
    tls::{ChannelBinding, TlsConnect, TlsStream},
};

/// The length, the code of the request, the process ID and its key, four bytes each.
const REQUEST: usize = 16;

pub(crate) async fn process(token: &CancelToken) -> Option<i32> {
    let mut sent = Memory(Vec::new());
    token.cancel_query_raw(&mut sent, NoNetwork).await.ok()?;
    let request = sent.0.last_chunk::<REQUEST>()?;
    Some(i32::from_be_bytes(request[8..12].try_into().ok()?))
}

/// Keeps what is written, and agrees to TLS if the request asks for it first.
struct Memory(Vec<u8>);

impl AsyncRead for Memory {
    fn poll_read(self: Pin<&mut Self>, _: &mut Context<'_>, buffer: &mut ReadBuf<'_>) -> Poll<Result<()>> {
        buffer.put_slice(b"S");
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Memory {
    fn poll_write(mut self: Pin<&mut Self>, _: &mut Context<'_>, bytes: &[u8]) -> Poll<Result<usize>> {
        self.0.extend_from_slice(bytes);
        Poll::Ready(Ok(bytes.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// The request never leaves this process, so there is nothing to encrypt.
struct NoNetwork;

impl TlsStream for &mut Memory {
    fn channel_binding(&self) -> ChannelBinding {
        ChannelBinding::none()
    }
}

impl<'a> TlsConnect<&'a mut Memory> for NoNetwork {
    type Stream = &'a mut Memory;
    type Error = Infallible;
    type Future = Ready<std::result::Result<Self::Stream, Infallible>>;

    fn connect(self, stream: &'a mut Memory) -> Self::Future {
        ready(Ok(stream))
    }
}

#[cfg(test)]
mod tests {
    use crate::scripted_server::{Reply, Server};
    use tokio_postgres::config::SslMode;

    #[tokio::test]
    async fn the_login_s_process_id_is_known_with_and_without_tls() {
        let server = Server::start(|_| Reply::Empty).await;
        for (mode, process) in [(SslMode::Disable, 1), (SslMode::Prefer, 2)] {
            let mut config = tokio_postgres::Config::new();
            config.host("127.0.0.1").port(server.port).user("test").ssl_mode(mode);
            let (client, _driver) = config.connect(crate::wire_fixture::tls()).await.unwrap();
            assert_eq!(super::process(&client.cancel_token()).await, Some(process), "{mode:?}");
        }
    }
}

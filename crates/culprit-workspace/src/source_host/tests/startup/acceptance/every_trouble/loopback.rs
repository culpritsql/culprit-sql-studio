//! Between the collector of a test and a scripted server. The collector runs with a paused clock, and a real socket knows
//! nothing about that.
use culprit_model::{Error, ErrorCode, Result};
use culprit_protocol::connection::{ConnectionEndpoint, ConnectionTransport};
use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::{Arc, Condvar, Mutex},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{
        TcpListener, TcpStream,
        tcp::{OwnedReadHalf, OwnedWriteHalf},
    },
    sync::OnceCell,
    task::JoinHandle,
};

/// Dials a scripted server on this machine, whatever host the connection names. What both sides say passes through here, so
/// the clock of the test stands still while they talk, and goes on while a connection is only open.
pub(super) struct Loopback {
    server: u16,
    relay: OnceCell<Relay>,
}

impl Loopback {
    pub(super) fn new(server: u16) -> Self {
        Self { server, relay: OnceCell::new() }
    }
}

#[async_trait::async_trait]
impl ConnectionTransport for Loopback {
    async fn endpoint(&self, _: &str, _: u16) -> Result<ConnectionEndpoint> {
        let relay = self.relay.get_or_try_init(|| Relay::to(self.server)).await;
        let relay = relay.map_err(|error| Error::new(ErrorCode::ConnectionFailed, error.to_string()))?;
        relay.clock.hold(HeldClock::FOR_AN_ANSWER);
        Ok(ConnectionEndpoint::new(relay.address))
    }
}

struct Relay {
    address: SocketAddr,
    clock: Arc<HeldClock>,
    accepts: JoinHandle<()>,
}

impl Relay {
    async fn to(server: u16) -> std::io::Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let (address, clock) = (listener.local_addr()?, Arc::new(HeldClock::default()));
        let held = Arc::clone(&clock);
        let accepts = tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                held.hold(HeldClock::FOR_AN_ANSWER);
                let clock = Arc::clone(&held);
                tokio::spawn(async move {
                    // Either side can leave at any time.
                    drop(relay(client, server, &clock).await);
                });
            }
        });
        Ok(Self { address, clock, accepts })
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.accepts.abort();
    }
}

async fn relay(client: TcpStream, server: u16, clock: &HeldClock) -> std::io::Result<()> {
    let server = TcpStream::connect((Ipv4Addr::LOCALHOST, server)).await?;
    for socket in [&client, &server] {
        socket.set_nodelay(true)?;
    }
    let ((asks, hears), (listens, answers)) = (client.into_split(), server.into_split());
    let (for_an_answer, for_the_next) = (HeldClock::FOR_AN_ANSWER, HeldClock::FOR_THE_NEXT_QUESTION);
    tokio::try_join!(pass(asks, answers, clock, for_an_answer), pass(listens, hears, clock, for_the_next)).map(drop)
}

/// `hold` is how long the other side may need to say something back.
async fn pass(
    mut from: OwnedReadHalf,
    mut to: OwnedWriteHalf,
    clock: &HeldClock,
    hold: Duration,
) -> std::io::Result<()> {
    let mut said = vec![0; 16 * 1024];
    loop {
        let size = from.read(&mut said).await?;
        clock.hold(hold);
        if size == 0 {
            return to.shutdown().await;
        }
        to.write_all(&said[..size]).await?;
    }
}

/// Holds the paused clock of a test for a moment. Tokio moves such a clock on as soon as every task waits, and it doesn't
/// know that an answer is on its way. The read would then run into its time limit.
#[derive(Default)]
struct HeldClock(Arc<(Mutex<Option<Instant>>, Condvar)>);

impl HeldClock {
    /// In real time, like the next one. So long a busy system may take until the server has the question and the client the
    /// answer. A server that thinks for longer isn't waiting for its system, and the clock may go on.
    const FOR_AN_ANSWER: Duration = Duration::from_millis(50);
    /// Whoever has an answer asks on at once or is done. Each read ends with this wait, so it's short.
    const FOR_THE_NEXT_QUESTION: Duration = Duration::from_millis(5);

    /// The last call counts, also if it holds the clock for less time than the one before.
    fn hold(&self, time: Duration) {
        let (until, changed) = &*self.0;
        if until.lock().unwrap().replace(Instant::now() + time).is_some() {
            return changed.notify_one();
        }
        let held = Arc::clone(&self.0);
        // Tokio's clock waits for every blocking task.
        drop(tokio::task::spawn_blocking(move || {
            let (until, changed) = &*held;
            let mut held = until.lock().unwrap();
            while let Some(left) = held.and_then(|until| until.checked_duration_since(Instant::now())) {
                held = changed.wait_timeout(held, left).unwrap().0;
            }
            *held = None;
        }));
    }
}

mod tests {
    use super::*;
    use tokio::time::sleep;

    /// Says each byte back, and after a time of the test's clock.
    async fn echo(after: Duration) -> u16 {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                tokio::spawn(async move {
                    while let Ok(byte) = socket.read_u8().await {
                        if !after.is_zero() {
                            sleep(after).await;
                        }
                        socket.write_u8(byte).await.unwrap();
                    }
                });
            }
        });
        port
    }

    async fn dialled(server: &Loopback) -> TcpStream {
        TcpStream::connect(server.endpoint("db.invalid", 1).await.unwrap().address).await.unwrap()
    }

    #[tokio::test(start_paused = true)]
    async fn the_clock_waits_while_they_talk_and_goes_on_while_a_connection_is_only_open() {
        let server = Loopback::new(echo(Duration::ZERO).await);
        let began = tokio::time::Instant::now();
        let later = tokio::spawn(sleep(Duration::from_secs(60)));
        let mut client = dialled(&server).await;
        for byte in 0..100 {
            client.write_u8(byte).await.unwrap();
            assert_eq!(client.read_u8().await.unwrap(), byte);
        }
        assert_eq!(began.elapsed(), Duration::ZERO);
        let open = Instant::now();
        later.await.unwrap();
        assert!(began.elapsed() >= Duration::from_secs(60));
        assert!(open.elapsed() < Duration::from_secs(2), "an open connection held the clock for {:?}", open.elapsed());
        // The same connection holds it again when somebody speaks.
        client.write_u8(1).await.unwrap();
        let at = tokio::time::Instant::now();
        assert_eq!((client.read_u8().await.unwrap(), at.elapsed()), (1, Duration::ZERO));
    }

    #[tokio::test(start_paused = true)]
    async fn a_server_that_thinks_takes_the_time_of_the_test() {
        let server = Loopback::new(echo(Duration::from_secs(30)).await);
        let mut client = dialled(&server).await;
        let began = tokio::time::Instant::now();
        client.write_u8(7).await.unwrap();
        assert_eq!(client.read_u8().await.unwrap(), 7);
        assert!(began.elapsed() >= Duration::from_secs(30));
    }

    #[tokio::test]
    async fn whoever_leaves_is_missed_on_the_other_side() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let server = Loopback::new(listener.local_addr().unwrap().port());
        let client = dialled(&server).await;
        let (mut accepted, _) = listener.accept().await.unwrap();
        drop(client);
        assert!(accepted.read_u8().await.is_err());
        let mut client = dialled(&server).await;
        drop(listener.accept().await.unwrap());
        assert!(client.read_u8().await.is_err());
    }
}

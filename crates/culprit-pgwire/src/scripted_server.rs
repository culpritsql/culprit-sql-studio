//! A loopback PostgreSQL server for tests. It speaks enough of the protocol to answer a statement, keep it running, or
//! lose the connection halfway: the cases a real server can't be asked for on demand.
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Notify,
};

const TEXT: u32 = 25;
const CANCEL_REQUEST: u32 = 80_877_102;

/// How the server treats one statement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reply {
    /// One row with one text column.
    Row(&'static str, String),
    Empty,
    /// An error with this SQLSTATE.
    Refuse(&'static str),
    LoseConnection,
    LoseAfterRow,
    RunUntilStopped,
    NeverConfirm,
}

type Script = dyn Fn(&str) -> Reply + Send + Sync;

#[derive(Default)]
struct State {
    /// Statements still running, by the process ID their session was given.
    running: Mutex<BTreeMap<u32, Arc<Notify>>>,
    stops: Mutex<usize>,
    log: Mutex<Vec<String>>,
    changed: Notify,
}

pub struct Server {
    pub port: u16,
    state: Arc<State>,
    accept: tokio::task::JoinHandle<()>,
}

impl Drop for Server {
    fn drop(&mut self) {
        self.accept.abort();
    }
}

impl Server {
    /// `script` decides each statement's reply from its text.
    pub async fn start(script: impl Fn(&str) -> Reply + Send + Sync + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let state = Arc::new(State::default());
        let (shared, script): (_, Arc<Script>) = (state.clone(), Arc::new(script));
        let accept = tokio::spawn(async move {
            let mut id = 0;
            while let Ok((socket, _)) = listener.accept().await {
                id += 1;
                let session = Session { socket, id, state: shared.clone(), script: script.clone() };
                tokio::spawn(async move {
                    let _ = session.serve().await;
                });
            }
        });
        Self { port, state, accept }
    }

    pub fn log(&self) -> Vec<String> {
        self.state.log.lock().unwrap().clone()
    }

    async fn until(&self, reached: impl Fn(&State) -> bool) {
        loop {
            let changed = self.state.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if reached(&self.state) {
                return;
            }
            changed.await;
        }
    }

    pub async fn statement_started(&self) {
        self.until(|state| !state.running.lock().unwrap().is_empty()).await;
    }

    pub async fn stop_requested(&self) {
        self.until(|state| *state.stops.lock().unwrap() > 0).await;
    }
}

struct Session {
    socket: TcpStream,
    id: u32,
    state: Arc<State>,
    script: Arc<Script>,
}

fn text(body: &[u8]) -> String {
    String::from_utf8_lossy(body.split(|byte| *byte == 0).next().unwrap_or_default()).into_owned()
}

fn columns(name: &str) -> Vec<u8> {
    let mut body = vec![0, 1];
    body.extend(name.as_bytes());
    body.extend([0; 7]);
    body.extend(TEXT.to_be_bytes());
    body.extend([255; 6]);
    body.extend([0; 2]);
    body
}

impl Session {
    async fn send(&mut self, tag: u8, body: &[u8]) -> std::io::Result<()> {
        let size = (body.len() as u32 + 4).to_be_bytes();
        self.socket.write_all(&[&[tag], &size[..], body].concat()).await
    }

    async fn ready(&mut self) -> std::io::Result<()> {
        self.send(b'Z', b"I").await
    }

    async fn serve(mut self) -> std::io::Result<()> {
        let mut startup = vec![0; self.socket.read_u32().await? as usize - 4];
        self.socket.read_exact(&mut startup).await?;
        let word = |at: usize| u32::from_be_bytes(startup[at..at + 4].try_into().unwrap());
        if word(0) == CANCEL_REQUEST {
            *self.state.stops.lock().unwrap() += 1;
            let running = self.state.running.lock().unwrap().get(&word(4)).cloned();
            if let Some(stop) = running {
                stop.notify_one();
            }
            self.state.changed.notify_waiters();
            return Ok(());
        }
        self.send(b'R', &0u32.to_be_bytes()).await?;
        self.send(b'K', &[self.id.to_be_bytes(), 7u32.to_be_bytes()].concat()).await?;
        self.ready().await?;
        let mut prepared = String::new();
        loop {
            let tag = self.socket.read_u8().await?;
            let mut body = vec![0; self.socket.read_u32().await? as usize - 4];
            self.socket.read_exact(&mut body).await?;
            match tag {
                b'X' => return Ok(()),
                b'Q' => {
                    self.answer(&text(&body), true).await?;
                    self.ready().await?;
                }
                // Parsing and describing a statement doesn't run it.
                b'P' => {
                    let name = text(&body);
                    prepared = text(&body[name.len() + 1..]);
                    self.send(b'1', &[]).await?;
                }
                b'D' => {
                    self.send(b't', &[0, 0]).await?;
                    self.send(b'T', &columns("value")).await?;
                }
                b'B' => self.send(b'2', &[]).await?,
                b'E' => self.answer(&prepared.clone(), false).await?,
                b'C' => self.send(b'3', &[]).await?,
                b'S' => self.ready().await?,
                other => panic!("the scripted server doesn't know message {:?}", char::from(other)),
            }
        }
    }

    async fn error(&mut self, state: &str, message: &str) -> std::io::Result<()> {
        self.send(b'E', format!("SERROR\0C{state}\0M{message}\0\0").as_bytes()).await
    }

    async fn row(&mut self, name: &str, value: &str, described: bool) -> std::io::Result<()> {
        if described {
            self.send(b'T', &columns(name)).await?;
        }
        let mut row = vec![0, 1];
        row.extend((value.len() as u32).to_be_bytes());
        row.extend(value.as_bytes());
        self.send(b'D', &row).await
    }

    async fn answer(&mut self, sql: &str, described: bool) -> std::io::Result<()> {
        self.state.log.lock().unwrap().push(format!("{}: {sql}", self.id));
        let lost = || std::io::Error::from(std::io::ErrorKind::ConnectionAborted);
        match (self.script)(sql) {
            Reply::Row(name, value) => {
                self.row(name, &value, described).await?;
                self.send(b'C', b"SELECT 1\0").await
            }
            Reply::Empty => self.send(b'C', b"SELECT 0\0").await,
            Reply::Refuse(state) => self.error(state, "scripted refusal").await,
            Reply::LoseConnection => Err(lost()),
            Reply::LoseAfterRow => {
                self.row("id", "7", described).await?;
                Err(lost())
            }
            running => {
                let stop = Arc::new(Notify::new());
                self.state.running.lock().unwrap().insert(self.id, stop.clone());
                self.state.changed.notify_waiters();
                // Like a real server, this one doesn't notice while a statement runs that its client has gone.
                if running == Reply::NeverConfirm {
                    std::future::pending::<()>().await;
                }
                stop.notified().await;
                self.state.running.lock().unwrap().remove(&self.id);
                self.state.changed.notify_waiters();
                self.error("57014", "canceling statement due to user request").await
            }
        }
    }
}

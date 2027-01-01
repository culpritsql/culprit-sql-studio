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
const TEXT_LIST: u32 = 1009;
const NUMBER_LIST: u32 = 1016;
const CANCEL_REQUEST: u32 = 80_877_102;
const TLS_REQUEST: u32 = 80_877_103;
/// What the server says to every login, if it isn't another product.
pub const VERSION: &str = "17.2";

/// What another product with this protocol does in its own way.
#[derive(Clone)]
pub struct Product {
    /// What it says to every login. A client can choose its statements by it.
    pub version: &'static str,
    /// Its client puts this in front of each read without a list, in the same message: a setting, up to the read. The
    /// script decides about the read alone.
    pub in_front: Option<String>,
}

/// How the server treats one statement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reply {
    /// One row with one text column.
    Row(&'static str, String),
    /// Rows with these text columns. `None` is NULL.
    Rows(Vec<&'static str>, Vec<Vec<Option<String>>>),
    Empty,
    /// An error with this SQLSTATE.
    Refuse(&'static str),
    /// The same after a first row.
    RefuseAfterRow(&'static str),
    /// Ends the statement itself after this time, as it does with a `statement_timeout`.
    TimeOutAfter(std::time::Duration),
    /// The same answer, but the session is ready for the next statement only this much later. YugabyteDB does that after an
    /// error, when the catalog has changed on another node.
    ReadyAfter(std::time::Duration, Box<Reply>),
    /// An error with this SQLSTATE, and then the connection is gone. A server does that when it ends a session.
    RefuseAndLeave(&'static str),
    /// An error with this SQLSTATE before the statement begins to run. Only for a read with a list.
    RefuseToPrepare(&'static str),
    LoseConnection,
    LoseAfterRow,
    RunUntilStopped,
    NeverConfirm,
    /// Runs until stopped, but the first request arrives before the statement does. YugabyteDB does the same with a
    /// request that arrives after a change of its catalog: it stops the statement and runs it once more by itself.
    MissFirstStop,
    /// Runs until stopped, but the first connection that asks for it gets no answer. Needs `sslmode=prefer`.
    HangFirstStop,
    /// The same, but the statement ends while that connection waits.
    EndDuringFirstStop,
    /// Closes each connection that asks to stop it. Needs `sslmode=prefer`.
    RefuseStops,
}

/// A statement and the list that was bound to it.
type Script = dyn Fn(&str, &[String]) -> Reply + Send + Sync;
/// Decides about a login: from the number of its connection, which begins with 1, and from how many sessions there are.
type Admission = dyn Fn(u32, usize) -> bool + Send + Sync;

#[derive(Default)]
struct State {
    /// Statements still running, by the process ID their session was given.
    running: Mutex<BTreeMap<u32, Arc<Notify>>>,
    /// What the next connection that asks for TLS meets.
    obstacle: Mutex<Option<Reply>>,
    stops: Mutex<Vec<&'static str>>,
    /// The sessions whose client left while the server wasn't ready for it.
    left_behind: Mutex<Vec<u32>>,
    log: Mutex<Vec<String>>,
    answered: Mutex<BTreeMap<String, Reply>>,
    admission: Mutex<Option<Box<Admission>>>,
    sessions: Mutex<usize>,
    changed: Notify,
}

/// A place among the sessions, until the session ends.
struct Place(Arc<State>);

impl Place {
    fn taken_by(connection: u32, state: &Arc<State>) -> Option<Self> {
        let mut sessions = state.sessions.lock().unwrap();
        let admission = state.admission.lock().unwrap();
        admission.as_ref().is_none_or(|admits| admits(connection, *sessions)).then(|| {
            *sessions += 1;
            Self(state.clone())
        })
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        *self.0.sessions.lock().unwrap() -= 1;
    }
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
        Self::start_with_lists(move |sql, _| script(sql)).await
    }

    /// The same, and also from the names or numbers that the statement asks about.
    pub async fn start_with_lists(script: impl Fn(&str, &[String]) -> Reply + Send + Sync + 'static) -> Self {
        Self::start_as(Product { version: VERSION, in_front: None }, script).await
    }

    /// The same as another product.
    pub async fn start_as(product: Product, script: impl Fn(&str, &[String]) -> Reply + Send + Sync + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let state = Arc::new(State::default());
        let (shared, script): (_, Arc<Script>) = (state.clone(), Arc::new(script));
        let accept = tokio::spawn(async move {
            let mut id = 0;
            while let Ok((socket, _)) = listener.accept().await {
                id += 1;
                // An answer of several messages would wait for the client between them.
                socket.set_nodelay(true).unwrap();
                let (state, script, product) = (shared.clone(), script.clone(), product.clone());
                let session = Session { socket, id, state, script, product };
                tokio::spawn(async move {
                    let _ = session.serve().await;
                });
            }
        });
        Self { port, state, accept }
    }

    /// Gives a session only to these logins. To the others it says that there are too many.
    pub fn admit(&self, admits: impl Fn(u32, usize) -> bool + Send + Sync + 'static) {
        *self.state.admission.lock().unwrap() = Some(Box::new(admits));
    }

    pub fn log(&self) -> Vec<String> {
        self.state.log.lock().unwrap().clone()
    }

    /// Each statement with its last answer, except those that it refused.
    pub fn answered(&self) -> BTreeMap<String, Reply> {
        self.state.answered.lock().unwrap().clone()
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
        self.until(|state| !state.stops.lock().unwrap().is_empty()).await;
    }

    pub async fn left_behind(&self) {
        self.until(|state| !state.left_behind.lock().unwrap().is_empty()).await;
    }

    /// What became of each connection that asked to stop a statement.
    pub fn stops(&self) -> Vec<&'static str> {
        self.state.stops.lock().unwrap().clone()
    }
}

struct Session {
    socket: TcpStream,
    id: u32,
    state: Arc<State>,
    script: Arc<Script>,
    product: Product,
}

fn text(body: &[u8]) -> String {
    String::from_utf8_lossy(body.split(|byte| *byte == 0).next().unwrap_or_default()).into_owned()
}

fn columns(names: &[&str]) -> Vec<u8> {
    let mut body = (names.len() as u16).to_be_bytes().to_vec();
    for name in names {
        body.extend(name.as_bytes());
        body.extend([0; 7]);
        body.extend(TEXT.to_be_bytes());
        body.extend([255; 6]);
        body.extend([0; 2]);
    }
    body
}

/// What a Bind message has in its only parameter, a list in PostgreSQL's binary format.
/// https://www.postgresql.org/docs/current/protocol-message-formats.html#PROTOCOL-MESSAGE-FORMATS-BIND
fn bound_list(body: &[u8]) -> Vec<String> {
    let number = |at: usize, bytes: usize| body[at..at + bytes].iter().fold(0, |n, byte| n << 8 | usize::from(*byte));
    let mut names = body.iter().enumerate().filter_map(|(at, byte)| (*byte == 0).then_some(at));
    let formats = names.nth(1).unwrap() + 1;
    let parameters = formats + 2 + 2 * number(formats, 2);
    if number(parameters, 2) == 0 {
        return vec![];
    }
    // After the size of the list: how many dimensions it has, whether a value is missing, and the type of its values.
    let list = parameters + 6;
    let (dimensions, kind) = (number(list, 4), number(list + 8, 4));
    let mut at = list + 12 + 8 * dimensions;
    let count = if dimensions == 0 { 0 } else { number(list + 12, 4) };
    let mut values = vec![];
    for _ in 0..count {
        let size = number(at, 4);
        at += 4;
        let value = &body[at..at + size];
        values.push(if kind == TEXT as usize {
            String::from_utf8_lossy(value).into_owned()
        } else {
            i64::from_be_bytes(value.try_into().unwrap()).to_string()
        });
        at += size;
    }
    values
}

impl Session {
    async fn send(&mut self, tag: u8, body: &[u8]) -> std::io::Result<()> {
        let size = (body.len() as u32 + 4).to_be_bytes();
        self.socket.write_all(&[&[tag], &size[..], body].concat()).await
    }

    async fn ready(&mut self) -> std::io::Result<()> {
        self.send(b'Z', b"I").await
    }

    async fn startup(&mut self) -> std::io::Result<Vec<u8>> {
        let mut startup = vec![0; self.socket.read_u32().await? as usize - 4];
        self.socket.read_exact(&mut startup).await?;
        Ok(startup)
    }

    fn stop(&self, fate: &'static str) {
        self.state.stops.lock().unwrap().push(fate);
    }

    async fn serve(mut self) -> std::io::Result<()> {
        let mut startup = self.startup().await?;
        if startup == TLS_REQUEST.to_be_bytes() {
            let obstacle = self.state.obstacle.lock().unwrap().take();
            match obstacle {
                Some(held @ (Reply::HangFirstStop | Reply::EndDuringFirstStop)) => {
                    if held == Reply::EndDuringFirstStop {
                        self.state.running.lock().unwrap().values().for_each(|statement| statement.notify_one());
                    }
                    let _ = self.socket.read_u8().await;
                    self.stop("left");
                    return Ok(());
                }
                Some(Reply::RefuseStops) => {
                    *self.state.obstacle.lock().unwrap() = obstacle;
                    self.stop("refused");
                    return Ok(());
                }
                _ => self.socket.write_all(b"N").await?,
            }
            startup = self.startup().await?;
        }
        let word = |at: usize| u32::from_be_bytes(startup[at..at + 4].try_into().unwrap());
        if word(0) == CANCEL_REQUEST {
            self.stop("asked");
            let running = self.state.running.lock().unwrap().get(&word(4)).cloned();
            if let Some(stop) = running {
                stop.notify_one();
            }
            self.state.changed.notify_waiters();
            return Ok(());
        }
        let Some(_place) = Place::taken_by(self.id, &self.state) else {
            return self.error("53300", "too many connections for role").await;
        };
        self.send(b'R', &0u32.to_be_bytes()).await?;
        self.send(b'S', format!("server_version\0{}\0", self.product.version).as_bytes()).await?;
        self.send(b'K', &[self.id.to_be_bytes(), 7u32.to_be_bytes()].concat()).await?;
        self.ready().await?;
        let (mut prepared, mut bound) = (String::new(), vec![]);
        loop {
            let tag = self.socket.read_u8().await?;
            let mut body = vec![0; self.socket.read_u32().await? as usize - 4];
            self.socket.read_exact(&mut body).await?;
            match tag {
                b'X' => return Ok(()),
                b'Q' => {
                    let sent = text(&body);
                    let read = self.product.in_front.as_ref().and_then(|in_front| sent.strip_prefix(in_front.as_str()));
                    // Each statement of a message ends with a message of its own.
                    if read.is_some() {
                        self.send(b'C', b"SET\0").await?;
                    }
                    self.answer(read.unwrap_or(&sent), &[], true).await?;
                    self.ready().await?;
                }
                // Parsing and describing a statement doesn't run it.
                b'P' => {
                    let name = text(&body);
                    prepared = text(&body[name.len() + 1..]);
                    if let Reply::RefuseToPrepare(state) = (self.script)(&prepared, &[]) {
                        self.error(state, "scripted refusal").await?;
                        // The rest of this message is skipped.
                        while self.socket.read_u8().await? != b'S' {
                            let mut skipped = vec![0; self.socket.read_u32().await? as usize - 4];
                            self.socket.read_exact(&mut skipped).await?;
                        }
                        self.socket.read_u32().await?;
                        self.ready().await?;
                        continue;
                    }
                    self.send(b'1', &[]).await?;
                }
                b'D' => {
                    // Culprit binds at most one parameter: a list of names or of numbers.
                    let parameters: &[u32] =
                        if ["$1::int8[]", "$1::bigint[]"].iter().any(|numbers| prepared.contains(numbers)) {
                            &[NUMBER_LIST]
                        } else if prepared.contains("$1") {
                            &[TEXT_LIST]
                        } else {
                            &[]
                        };
                    let mut body = (parameters.len() as u16).to_be_bytes().to_vec();
                    body.extend(parameters.iter().flat_map(|parameter| parameter.to_be_bytes()));
                    self.send(b't', &body).await?;
                    let columns = match (self.script)(&prepared, &[]) {
                        Reply::Rows(names, _) => columns(&names),
                        _ => columns(&["value"]),
                    };
                    self.send(b'T', &columns).await?;
                }
                b'B' => {
                    bound = bound_list(&body);
                    self.send(b'2', &[]).await?;
                }
                b'E' => self.answer(&prepared.clone(), &bound, false).await?,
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
        self.rows(&[name], &[vec![Some(value.into())]], described).await
    }

    async fn rows(&mut self, names: &[&str], rows: &[Vec<Option<String>>], described: bool) -> std::io::Result<()> {
        if described {
            self.send(b'T', &columns(names)).await?;
        }
        for values in rows {
            assert_eq!(values.len(), names.len(), "{names:?}");
            let mut row = (values.len() as u16).to_be_bytes().to_vec();
            for value in values {
                let size = value.as_ref().map_or(-1, |value| value.len() as i32);
                row.extend(size.to_be_bytes());
                row.extend(value.iter().flat_map(|value| value.as_bytes()));
            }
            self.send(b'D', &row).await?;
        }
        Ok(())
    }

    async fn answer(&mut self, sql: &str, bound: &[String], described: bool) -> std::io::Result<()> {
        self.state.log.lock().unwrap().push(format!("{}: {sql}", self.id));
        let reply = (self.script)(sql, bound);
        if !matches!(reply, Reply::Refuse(_)) {
            self.state.answered.lock().unwrap().insert(sql.to_owned(), reply.clone());
        }
        let Reply::ReadyAfter(later, reply) = reply else { return self.say(reply, described).await };
        self.say(*reply, described).await?;
        tokio::select! {
            () = tokio::time::sleep(later) => Ok(()),
            () = self.client_left() => {
                self.state.left_behind.lock().unwrap().push(self.id);
                self.state.changed.notify_waiters();
                Err(std::io::ErrorKind::ConnectionAborted.into())
            }
        }
    }

    /// A message of the client can still lie there unread, so reading wouldn't show it.
    async fn client_left(&self) {
        while !self.socket.ready(tokio::io::Interest::READABLE).await.is_ok_and(|ready| ready.is_read_closed()) {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }

    async fn say(&mut self, reply: Reply, described: bool) -> std::io::Result<()> {
        let lost = || std::io::Error::from(std::io::ErrorKind::ConnectionAborted);
        match reply {
            Reply::Row(name, value) => {
                self.row(name, &value, described).await?;
                self.send(b'C', b"SELECT 1\0").await
            }
            Reply::Rows(names, rows) => {
                self.rows(&names, &rows, described).await?;
                self.send(b'C', format!("SELECT {}\0", rows.len()).as_bytes()).await
            }
            Reply::Empty => self.send(b'C', b"SELECT 0\0").await,
            Reply::Refuse(state) | Reply::RefuseToPrepare(state) => self.error(state, "scripted refusal").await,
            Reply::RefuseAndLeave(state) => {
                self.error(state, "scripted refusal").await?;
                Err(lost())
            }
            Reply::RefuseAfterRow(state) => {
                self.row("id", "7", described).await?;
                self.error(state, "scripted refusal").await
            }
            Reply::TimeOutAfter(limit) => {
                tokio::time::sleep(limit).await;
                self.error("57014", "canceling statement due to statement timeout").await
            }
            Reply::LoseConnection => Err(lost()),
            Reply::LoseAfterRow => {
                self.row("id", "7", described).await?;
                Err(lost())
            }
            running => {
                let stop = Arc::new(Notify::new());
                self.state.running.lock().unwrap().insert(self.id, stop.clone());
                *self.state.obstacle.lock().unwrap() = Some(running.clone());
                self.state.changed.notify_waiters();
                // Like a real server, this one doesn't notice while a statement runs that its client has gone.
                if running == Reply::NeverConfirm {
                    std::future::pending::<()>().await;
                }
                if running == Reply::MissFirstStop {
                    stop.notified().await;
                }
                stop.notified().await;
                self.state.running.lock().unwrap().remove(&self.id);
                self.state.changed.notify_waiters();
                self.error("57014", "canceling statement due to user request").await
            }
        }
    }
}

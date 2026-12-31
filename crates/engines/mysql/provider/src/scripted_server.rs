//! A loopback MySQL server for tests. It speaks enough of the protocol to answer a statement, keep it running, or lose
//! the connection halfway: the cases a real server can't be asked for on demand.
use crate::interruptions::{Behavior, TABLE};
use mysql_async::consts::ColumnType;
use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU32, Ordering},
    },
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Notify,
};

const INTERRUPTED: u16 = 1317;
const LOCK_WAIT_TIMEOUT: u16 = 1205;

#[derive(Default)]
struct State {
    /// Statements still running, by connection ID.
    running: Mutex<BTreeMap<u32, (String, Arc<Notify>)>>,
    log: Mutex<Vec<String>>,
    connections: AtomicU32,
    sessions: AtomicU32,
    changed: Notify,
}

pub(crate) struct Server {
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
    pub async fn start(behavior: Behavior) -> Self {
        Self::start_release(behavior, "8.4.0").await
    }

    pub async fn start_release(behavior: Behavior, version: &'static str) -> Self {
        Self::listen(behavior, version, false, None).await
    }

    /// It does this with every statement that has this text, and answers the others.
    pub async fn start_except(text: &'static str, behavior: Behavior) -> Self {
        Self::listen(Behavior::Answer, "8.4.0", false, Some((text, behavior))).await
    }

    /// It takes every login and then answers nothing.
    pub async fn start_mute() -> Self {
        Self::listen(Behavior::NeverConfirm, "8.4.0", true, None).await
    }

    async fn listen(
        behavior: Behavior,
        version: &'static str,
        mute: bool,
        except: Option<(&'static str, Behavior)>,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let state = Arc::new(State::default());
        let shared = state.clone();
        let accept = tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                shared.connections.fetch_add(1, Ordering::Relaxed);
                let id = shared.sessions.fetch_add(1, Ordering::Relaxed) + 1;
                let (wire, state) = (Wire { socket, sequence: 0 }, shared.clone());
                let session = Session { wire, id, behavior, version, mute, except, state };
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

    /// How many clients connected, also those that left before the login.
    pub fn connections(&self) -> u32 {
        self.state.connections.load(Ordering::Relaxed)
    }

    /// As a server does after a restart.
    pub fn count_sessions_from_the_start(&self) {
        self.state.sessions.store(0, Ordering::Relaxed);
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
        self.until(|state| state.log.lock().unwrap().iter().any(|sql| sql.contains("KILL QUERY"))).await;
    }
}

struct Wire {
    socket: TcpStream,
    sequence: u8,
}

impl Wire {
    async fn read(&mut self) -> std::io::Result<Vec<u8>> {
        let mut header = [0; 4];
        self.socket.read_exact(&mut header).await?;
        let mut payload = vec![0; u32::from_le_bytes([header[0], header[1], header[2], 0]) as usize];
        self.socket.read_exact(&mut payload).await?;
        self.sequence = header[3].wrapping_add(1);
        Ok(payload)
    }
    async fn write(&mut self, payload: &[u8]) -> std::io::Result<()> {
        let mut packet = (payload.len() as u32).to_le_bytes();
        packet[3] = self.sequence;
        self.sequence = self.sequence.wrapping_add(1);
        self.socket.write_all(&packet).await?;
        self.socket.write_all(payload).await
    }
    async fn ok(&mut self) -> std::io::Result<()> {
        self.write(&[0, 0, 0, 2, 0, 0, 0]).await
    }
    async fn end(&mut self) -> std::io::Result<()> {
        self.write(&[0xfe, 0, 0, 2, 0]).await
    }
    async fn error(&mut self, code: u16) -> std::io::Result<()> {
        let mut packet = vec![0xff];
        packet.extend(code.to_le_bytes());
        packet.extend(b"#HY000scripted refusal");
        self.write(&packet).await
    }
    async fn text_columns(&mut self, names: &[&str]) -> std::io::Result<()> {
        for name in names {
            let mut packet = Vec::new();
            for part in ["def", "", "", "", name, ""] {
                packet.push(part.len() as u8);
                packet.extend(part.as_bytes());
            }
            packet.extend([0x0c, 45, 0, 0xff, 0xff, 0, 0, ColumnType::MYSQL_TYPE_VAR_STRING as u8, 0, 0, 0, 0, 0]);
            self.write(&packet).await?;
        }
        self.end().await
    }
    /// One row holding one text value. A prepared statement's row has a binary header first.
    async fn text_row(&mut self, column: &str, value: Option<&str>, prepared: bool) -> std::io::Result<()> {
        self.open_row(column, value, prepared).await?;
        self.end().await
    }
    async fn fields(&mut self, fields: &[(&str, &str)], prepared: bool) -> std::io::Result<()> {
        self.write(&[fields.len() as u8]).await?;
        self.text_columns(&fields.iter().map(|(name, _)| *name).collect::<Vec<_>>()).await?;
        let mut row = if prepared { vec![0; 1 + (fields.len() + 9) / 8] } else { Vec::new() };
        for (_, value) in fields {
            row.push(value.len() as u8);
            row.extend(value.as_bytes());
        }
        self.write(&row).await?;
        self.end().await
    }
    /// A result that goes on after this row.
    async fn open_row(&mut self, column: &str, value: Option<&str>, prepared: bool) -> std::io::Result<()> {
        self.write(&[1]).await?;
        self.text_columns(&[column]).await?;
        if let Some(value) = value {
            let mut row = if prepared { vec![0, 0] } else { Vec::new() };
            row.push(0xfc);
            row.extend(u16::try_from(value.len()).unwrap().to_le_bytes());
            row.extend(value.as_bytes());
            self.write(&row).await?;
        }
        Ok(())
    }
}

struct Session {
    wire: Wire,
    id: u32,
    behavior: Behavior,
    version: &'static str,
    mute: bool,
    except: Option<(&'static str, Behavior)>,
    state: Arc<State>,
}

impl Session {
    async fn serve(mut self) -> std::io::Result<()> {
        self.greet().await?;
        self.wire.read().await?;
        self.wire.ok().await?;
        let mut prepared = String::new();
        loop {
            let command = self.wire.read().await?;
            let text = || String::from_utf8_lossy(&command[1..]).into_owned();
            match command[0] {
                0x01 => return Ok(()),
                0x03 => self.answer(&text(), false).await?,
                0x16 => {
                    prepared = text();
                    let parameters = prepared.matches('?').count() as u8;
                    if self.behavior == Behavior::LoseConnection && prepared.contains(TABLE) && parameters > 0 {
                        return Ok(());
                    }
                    self.wire.write(&[0, 1, 0, 0, 0, 1, 0, parameters, 0, 0, 0, 0]).await?;
                    if parameters > 0 {
                        self.wire.text_columns(&vec!["?"; parameters.into()]).await?;
                    }
                    self.wire.text_columns(&["value"]).await?;
                }
                0x17 => self.answer(&prepared.clone(), true).await?,
                0x19 => {}
                other => panic!("the scripted server doesn't know command {other:#x}"),
            }
        }
    }

    async fn greet(&mut self) -> std::io::Result<()> {
        const CAPABILITIES: u32 = 0x0008_a20b;
        let [low, middle, high, top] = CAPABILITIES.to_le_bytes();
        let mut packet = format!("\x0a{}-scripted\0", self.version).into_bytes();
        packet.extend(self.id.to_le_bytes());
        packet.extend(b"scramble\0");
        packet.extend([low, middle, 45, 2, 0, high, top, 21]);
        packet.extend([0; 10]);
        packet.extend(b"morescramble\0mysql_native_password\0");
        self.wire.write(&packet).await
    }

    async fn answer(&mut self, sql: &str, prepared: bool) -> std::io::Result<()> {
        self.state.log.lock().unwrap().push(format!("{}: {sql}", self.id));
        self.state.changed.notify_waiters();
        if self.mute {
            std::future::pending::<()>().await;
        }
        if let Some((_, behavior)) = self.except.filter(|(text, _)| sql.contains(text)) {
            return self.answer_statement(sql, prepared, behavior).await;
        }
        if sql.contains(TABLE) {
            return self.answer_statement(sql, prepared, self.behavior).await;
        }
        if sql.contains("VERSION()") {
            return self.wire.text_row("version", Some(self.version), prepared).await;
        }
        let id = self.id.to_string();
        if sql.contains("@@hostname") {
            let server = [("host", "scripted"), ("port", "3306"), ("member", "a"), ("observed_second", "9")];
            let limit = [("uptime", "7"), ("limit_ms", "20000"), ("sending_seconds", "60")];
            let row = [&[("connection_id", id.as_str()), ("login", "reader@%")], &server[..], &limit].concat();
            return self.wire.fields(&row, prepared).await;
        }
        if sql.contains("AS asks") {
            // Nothing but the question itself.
            let row = [("connection_id", id.as_str()), ("idle", "0"), ("asks", "1"), ("lost", "0"), ("ours", "1")];
            return self.wire.fields(&row, prepared).await;
        }
        if sql.contains("PROCESSLIST") {
            // This server runs one statement of the person's at a time, so its ID needn't be read from the request.
            let running = self.state.running.lock().unwrap().values().next().map(|(sql, _)| sql.clone());
            return self.wire.text_row("info", running.as_deref(), prepared).await;
        }
        if let Some((_, id)) = sql.split_once("KILL QUERY ") {
            let killed = self.state.running.lock().unwrap().get(&id.trim().parse().unwrap()).cloned();
            if let Some((_, stop)) = killed {
                stop.notify_one();
            }
        }
        self.wire.ok().await
    }

    async fn answer_statement(&mut self, sql: &str, prepared: bool, behavior: Behavior) -> std::io::Result<()> {
        match behavior {
            Behavior::Answer if sql.contains("FORMAT=JSON") => {
                let plan =
                    r#"{"query_block":{"select_id":1,"table":{"table_name":"scripted_orders","access_type":"ALL"}}}"#;
                self.wire.text_row("EXPLAIN", Some(plan), prepared).await
            }
            Behavior::Answer if sql.contains("EXPLAIN ANALYZE") => {
                let plan = "-> Table scan on scripted_orders  (cost=1 rows=1) (actual time=0.1..0.2 rows=1 loops=1)\n";
                self.wire.text_row("EXPLAIN", Some(plan), prepared).await
            }
            Behavior::Answer | Behavior::RefuseLimits => self.wire.text_row("id", Some("7"), prepared).await,
            Behavior::Refuse => self.wire.error(1146).await,
            Behavior::TimeOut => self.wire.error(LOCK_WAIT_TIMEOUT).await,
            Behavior::LoseConnection => Err(std::io::ErrorKind::ConnectionAborted.into()),
            Behavior::LoseAfterRow => {
                self.wire.open_row("id", Some("7"), prepared).await?;
                Err(std::io::ErrorKind::ConnectionAborted.into())
            }
            Behavior::RunUntilStopped | Behavior::NeverConfirm => {
                let stop = Arc::new(Notify::new());
                self.state.running.lock().unwrap().insert(self.id, (sql.to_owned(), stop.clone()));
                self.state.changed.notify_waiters();
                // Like a real server, this one doesn't notice while a statement runs that its client has gone.
                if behavior == Behavior::NeverConfirm {
                    std::future::pending::<()>().await;
                }
                stop.notified().await;
                self.state.running.lock().unwrap().remove(&self.id);
                self.state.changed.notify_waiters();
                self.wire.error(INTERRUPTED).await
            }
        }
    }
}

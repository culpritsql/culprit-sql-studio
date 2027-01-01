//! A loopback MySQL server for tests. It speaks enough of the protocol to answer a statement, keep it running, or lose
//! the connection halfway: the cases a real server can't be asked for on demand.
use crate::{
    interruptions::{Behavior, TABLE},
    scripted_wire::{self, Wire},
};
use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU32, Ordering},
    },
};
use tokio::{net::TcpListener, sync::Notify};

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
                let session = Session { id, behavior, version, mute, except, state: shared.clone() };
                tokio::spawn(async move {
                    let _ = scripted_wire::serve(socket, id, version, session).await;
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

struct Session {
    id: u32,
    behavior: Behavior,
    version: &'static str,
    mute: bool,
    except: Option<(&'static str, Behavior)>,
    state: Arc<State>,
}

impl scripted_wire::Session for Session {
    async fn answer(&mut self, wire: &mut Wire, sql: &str, prepared: bool) -> std::io::Result<()> {
        self.state.log.lock().unwrap().push(format!("{}: {sql}", self.id));
        self.state.changed.notify_waiters();
        if self.mute {
            std::future::pending::<()>().await;
        }
        if let Some((_, behavior)) = self.except.filter(|(text, _)| sql.contains(text)) {
            return self.answer_statement(wire, sql, prepared, behavior).await;
        }
        if sql.contains(TABLE) {
            return self.answer_statement(wire, sql, prepared, self.behavior).await;
        }
        if sql.contains("VERSION()") {
            return wire.text_row("version", Some(self.version), prepared).await;
        }
        let id = self.id.to_string();
        if sql.contains("@@hostname") {
            let server = [("host", "scripted"), ("port", "3306"), ("member", "a"), ("observed_second", "9")];
            let limit = [("uptime", "7"), ("limit_ms", "20000"), ("sending_seconds", "60")];
            let row = [&[("connection_id", id.as_str()), ("login", "reader@%")], &server[..], &limit].concat();
            return wire.fields(&row, prepared).await;
        }
        if sql.contains("AS asks") {
            // Nothing but the question itself.
            let row = [("connection_id", id.as_str()), ("idle", "0"), ("asks", "1"), ("lost", "0"), ("ours", "1")];
            return wire.fields(&row, prepared).await;
        }
        if sql.contains("PROCESSLIST") {
            // This server runs one statement of the person's at a time, so its ID needn't be read from the request.
            let running = self.state.running.lock().unwrap().values().next().map(|(sql, _)| sql.clone());
            return wire.text_row("info", running.as_deref(), prepared).await;
        }
        if let Some((_, id)) = sql.split_once("KILL QUERY ") {
            let killed = self.state.running.lock().unwrap().get(&id.trim().parse().unwrap()).cloned();
            if let Some((_, stop)) = killed {
                stop.notify_one();
            }
        }
        wire.ok().await
    }

    fn prepares(&self, sql: &str) -> bool {
        !(self.behavior == Behavior::LoseConnection && sql.contains(TABLE) && sql.contains('?'))
    }
}

impl Session {
    async fn answer_statement(
        &self,
        wire: &mut Wire,
        sql: &str,
        prepared: bool,
        behavior: Behavior,
    ) -> std::io::Result<()> {
        match behavior {
            Behavior::Answer if sql.contains("FORMAT=JSON") => {
                let plan =
                    r#"{"query_block":{"select_id":1,"table":{"table_name":"scripted_orders","access_type":"ALL"}}}"#;
                wire.text_row("EXPLAIN", Some(plan), prepared).await
            }
            Behavior::Answer if sql.contains("EXPLAIN ANALYZE") => {
                let plan = "-> Table scan on scripted_orders  (cost=1 rows=1) (actual time=0.1..0.2 rows=1 loops=1)\n";
                wire.text_row("EXPLAIN", Some(plan), prepared).await
            }
            Behavior::Answer | Behavior::RefuseLimits => wire.text_row("id", Some("7"), prepared).await,
            Behavior::Refuse => wire.error(1146).await,
            Behavior::TimeOut => wire.error(LOCK_WAIT_TIMEOUT).await,
            Behavior::LoseConnection => Err(std::io::ErrorKind::ConnectionAborted.into()),
            Behavior::LoseAfterRow => {
                wire.open_row("id", Some("7"), prepared).await?;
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
                wire.error(INTERRUPTED).await
            }
        }
    }
}

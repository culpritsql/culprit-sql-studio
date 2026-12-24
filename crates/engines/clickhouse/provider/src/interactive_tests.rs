//! A statement a person started has finished only when ClickHouse says so. Every request is read-only and carries its
//! own time limit, so ClickHouse stops one by itself: nothing has to reach it after the caller has gone.
use crate::{
    ClickHouseProvider,
    http_fixture::request,
    interruptions::{Behavior, Engine, Event, TABLE, interruptions},
};
use culprit_model::{Result, interactive::ExplainMode};
use culprit_protocol::{SourceShutdown, connection::ConnectionSpec};
use std::{
    io::Write,
    net::{TcpListener, TcpStream},
    sync::{Arc, Mutex},
    time::Duration,
};

const LIMIT: Duration = Duration::from_millis(800);
const PLAN: &str = r#"[{"Plan":{"Node Type":"ReadFromMergeTree","Description":"default.scripted_orders"}}]"#;

#[derive(Clone, Copy, Debug)]
enum Call {
    Run,
    Preview,
    Explain,
}

struct Scripted {
    provider: ClickHouseProvider,
    seen: Arc<Mutex<Vec<Event>>>,
}

/// The value of a query parameter. The fixture's parameters need no decoding.
fn parameter<'a>(request: &'a str, name: &str) -> &'a str {
    let (_, rest) = request.split_once(&format!("{name}=")).unwrap_or_else(|| panic!("no {name} in {request}"));
    rest.split(['&', ' ']).next().unwrap()
}

fn reply(socket: &mut TcpStream, id: &str, status: &str, extra: &str, body: &str, cut: usize) {
    let head = format!(
        "HTTP/1.1 {status}\r\nX-ClickHouse-Query-Id: {id}\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    socket.write_all(head.as_bytes()).unwrap();
    socket.write_all(&body.as_bytes()[..body.len() - cut]).unwrap();
}

fn table(name: &str, value: &str) -> String {
    serde_json::json!({"meta": [{"name": name, "type": "String"}], "data": [[value]], "rows": 1}).to_string()
}

fn serve(mut socket: TcpStream, behavior: Behavior, seen: &Mutex<Vec<Event>>) {
    let Ok(bytes) = request(&mut socket) else { return };
    let request = String::from_utf8(bytes).unwrap();
    let id = parameter(&request, "query_id");
    if !request.contains(TABLE) {
        let version = r#"{"meta":[{"name":"version","type":"String"}],"data":[{"version":"26.8.1.1"}],"rows":1}"#;
        return reply(&mut socket, id, "200 OK", "", version, 0);
    }
    seen.lock().unwrap().push(Event::StatementStarted);
    let failed = |code: u32| format!("X-ClickHouse-Exception-Code: {code}\r\n");
    match behavior {
        Behavior::Answer if request.contains("EXPLAIN") => {
            reply(&mut socket, id, "200 OK", "", &table("explain", PLAN), 0)
        }
        Behavior::Answer | Behavior::RefuseLimits => reply(&mut socket, id, "200 OK", "", &table("id", "7"), 0),
        Behavior::Refuse => reply(&mut socket, id, "404 Not Found", &failed(60), "scripted refusal", 0),
        Behavior::TimeOut => reply(&mut socket, id, "500 Error", &failed(159), "scripted limit", 0),
        Behavior::LoseConnection => {}
        Behavior::LoseAfterRow => reply(&mut socket, id, "200 OK", "", &table("id", "7"), 5),
        Behavior::RunUntilStopped | Behavior::NeverConfirm => {
            let limit: f64 = parameter(&request, "max_execution_time").parse().unwrap();
            assert!(limit > 0.0, "no limit means the statement runs for good");
            std::thread::sleep(Duration::from_secs_f64(limit));
            seen.lock().unwrap().push(Event::StopRequested);
            if behavior == Behavior::RunUntilStopped {
                reply(&mut socket, id, "500 Error", &failed(159), "scripted limit", 0);
            } else {
                std::thread::sleep(2 * LIMIT);
            }
        }
    }
}

impl Engine for Scripted {
    type Call = Call;
    const CALLS: &'static [Call] = &[Call::Run, Call::Preview, Call::Explain];

    fn can_happen(behavior: Behavior, _call: Call) -> bool {
        // The limits travel in the same request as the statement, so refusing them refuses the statement.
        behavior != Behavior::RefuseLimits
    }

    async fn start(behavior: Behavior) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = seen.clone();
        std::thread::spawn(move || {
            for socket in listener.incoming().take(3) {
                serve(socket.unwrap(), behavior, &log);
            }
        });
        let spec = ConnectionSpec {
            engine: Some(culprit_clickhouse_portable::ID),
            host: "127.0.0.1".into(),
            port: Some(port),
            options: [("sslmode".to_owned(), "disable".to_owned())].into(),
            ..Default::default()
        };
        let mut provider = ClickHouseProvider::new(&spec).unwrap();
        provider.client = provider.client.with_timeout(LIMIT);
        Self { provider, seen }
    }

    async fn call(&self, call: Call) -> Result<()> {
        let sql = format!("SELECT id FROM {TABLE}");
        let rows = match call {
            Call::Run => self.provider.run(&sql, 10).await?,
            Call::Preview => self.provider.preview(&sql, 10).await?,
            Call::Explain => return self.provider.explain(&sql, ExplainMode::Estimated).await.map(|_| ()),
        };
        assert_eq!(rows.rows, [["7"]]);
        Ok(())
    }

    fn source_shutdown(&self) -> SourceShutdown {
        self.provider.source_shutdown()
    }

    fn received(&self) -> bool {
        self.seen.lock().unwrap().contains(&Event::StatementStarted)
    }

    async fn reached(&self, event: Event) {
        while !self.seen.lock().unwrap().contains(&event) {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }

    /// Requests run on their own threads, where the test's clock doesn't apply. Their limit is short instead.
    async fn pass_limit(&self) {}
}

interruptions!(Scripted);

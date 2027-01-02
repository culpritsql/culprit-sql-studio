//! A statement a person started has finished only when ClickHouse says so. It stops by itself at the limit sent with it,
//! and as soon as ClickHouse is asked to stop it.
use crate::{
    ClickHouseProvider,
    client::{QueryOutput, READ_SETTINGS},
    execution,
    http_fixture::request,
    interruptions::{Behavior, Engine, Event, TABLE, interruptions},
};
use culprit_clickhouse_knowledge::reads::{
    Asked, CapturedRows, DeclaredCapture, Effort, HISTORY_MINUTES, Identity, Session as _, Window, failures::Failures,
};
use culprit_model::{Result, interactive::ExplainMode, limits, statement_end::LeftBehind};
use culprit_protocol::{
    CollectionBudget, CollectionStop, SourceShutdown,
    connection::ConnectionSpec,
    lost_read::{EndUnknown, ReadCheck, ReadEnd},
};
use culprit_read::QuestionSessions;
use std::{
    collections::BTreeMap,
    io::Write,
    net::{TcpListener, TcpStream},
    sync::{Arc, Condvar, Mutex},
    time::Duration,
};

const PLAN: &str = r#"[{"Plan":{"Node Type":"ReadFromMergeTree","Description":"default.scripted_orders"}}]"#;

#[derive(Clone, Copy, Debug)]
enum Call {
    Run,
    Preview,
    Explain,
}

#[derive(Default)]
struct Seen {
    requests: Vec<String>,
    /// The statements of this login that the server still runs, next to the one that asks.
    running: Vec<String>,
    refuses_identity: bool,
    test_is_over: bool,
}
#[derive(Default)]
struct Server {
    seen: Mutex<Seen>,
    changed: Condvar,
}
impl Server {
    fn wait(&self, enough: impl Fn(&Seen) -> bool) {
        let seen = self.seen.lock().unwrap();
        let limit = Duration::from_secs(10);
        let (_seen, waited) = self.changed.wait_timeout_while(seen, limit, |seen| !enough(seen)).unwrap();
        assert!(!waited.timed_out(), "the scripted server waited for something that never came");
    }
    fn change(&self, change: impl FnOnce(&mut Seen)) {
        change(&mut self.seen.lock().unwrap());
        self.changed.notify_all();
    }
    fn wait_for_stop(&self, id: &str) {
        self.wait(|seen| stops(seen).any(|stopped| stopped == id));
    }
}

/// The IDs of the statements that ClickHouse was asked to stop.
fn stops(seen: &Seen) -> impl Iterator<Item = &str> {
    seen.requests.iter().filter_map(|request| {
        request.split_once("\r\n\r\n/* culprit */ KILL QUERY WHERE query_id = '")?.1.strip_suffix('\'')
    })
}
/// What a person started.
fn statements(seen: &Seen) -> impl Iterator<Item = &str> {
    seen.requests.iter().map(String::as_str).filter(|request| request.contains(TABLE))
}

/// What Culprit asked the log of queries.
fn of_the_log(seen: &Seen) -> impl Iterator<Item = &str> {
    seen.requests.iter().map(String::as_str).filter(|request| request.contains("FROM system.query_log"))
}

/// The parameters of a request. The fixture's need no decoding.
fn parameters(request: &str) -> BTreeMap<&str, &str> {
    let (_, rest) = request.split_once('?').unwrap();
    rest.split(' ').next().unwrap().split('&').map(|pair| pair.split_once('=').unwrap()).collect()
}

fn reply(socket: &mut TcpStream, id: &str, status: &str, extra: &str, body: &str, cut: usize) {
    let head = format!(
        "HTTP/1.1 {status}\r\nX-ClickHouse-Query-Id: {id}\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    // A stopped caller may have closed the connection.
    let _ = socket.write_all(head.as_bytes()).and_then(|()| socket.write_all(&body.as_bytes()[..body.len() - cut]));
}

fn refuse(socket: &mut TcpStream, id: &str, code: u32) {
    reply(socket, id, "500 Error", &format!("X-ClickHouse-Exception-Code: {code}\r\n"), "scripted refusal", 0);
}

fn table(name: &str, value: &str) -> String {
    serde_json::json!({"meta": [{"name": name, "type": "String"}], "data": [[value]], "rows": 1}).to_string()
}

fn answer(socket: &mut TcpStream, id: &str, request: &str) {
    let body = if request.contains("EXPLAIN") { table("explain", PLAN) } else { table("id", "7") };
    reply(socket, id, "200 OK", "", &body, 0);
}

/// A server that answers Culprit's own statements itself, and leaves those of a person and of the log to `statement`. `stop_refused` is
/// its answer to a request to stop one.
fn serve(
    stop_refused: Option<u32>,
    statement: impl Fn(&Server, &mut TcpStream, &str, &str) + Send + Sync + 'static,
) -> (ClickHouseProvider, Arc<Server>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let spec = ConnectionSpec {
        engine: Some(culprit_clickhouse_portable::ID),
        host: "127.0.0.1".into(),
        port: Some(listener.local_addr().unwrap().port()),
        options: [("sslmode".to_owned(), "disable".to_owned())].into(),
        ..Default::default()
    };
    let server = Arc::new(Server::default());
    let (seen, statement) = (server.clone(), Arc::new(statement));
    std::thread::spawn(move || {
        for socket in listener.incoming() {
            let (server, statement) = (seen.clone(), statement.clone());
            std::thread::spawn(move || {
                let mut socket = socket.unwrap();
                let Ok(bytes) = request(&mut socket) else { return };
                let request = String::from_utf8(bytes).unwrap();
                server.change(|seen| seen.requests.push(request.clone()));
                let id = parameters(&request)["query_id"];
                if request.contains("KILL QUERY") {
                    match stop_refused {
                        Some(code) => refuse(&mut socket, id, code),
                        None => reply(&mut socket, id, "200 OK", "", "", 0),
                    }
                } else if request.contains(TABLE) || request.contains("FROM system.query_log") {
                    statement(&server, &mut socket, id, &request);
                } else if request.contains("AS login") && server.seen.lock().unwrap().refuses_identity {
                    refuse(&mut socket, id, 497);
                } else if request.contains("AS login") {
                    let row = r#"{"server":"s","host":"h","login":"l","observed_at":"2026-01-01 00:10:00.000000","uptime_s":60}"#;
                    reply(&mut socket, id, "200 OK", "", &format!(r#"{{"data":[{row}]}}"#), 0);
                } else if request.contains("FROM system.processes") {
                    let running = server.seen.lock().unwrap().running.clone();
                    let rows = running.iter().map(String::as_str).chain([id]);
                    let rows = rows.map(|id| serde_json::json!({ "query_id": id })).collect::<Vec<_>>();
                    reply(&mut socket, id, "200 OK", "", &serde_json::json!({ "data": rows }).to_string(), 0);
                } else {
                    let version =
                        r#"{"meta":[{"name":"version","type":"String"}],"data":[{"version":"26.8.1.1"}],"rows":1}"#;
                    reply(&mut socket, id, "200 OK", "", version, 0);
                }
            });
        }
    });
    (ClickHouseProvider::new(&spec).unwrap(), server)
}

struct Scripted {
    provider: ClickHouseProvider,
    server: Arc<Server>,
}

impl Engine for Scripted {
    type Call = Call;
    const CALLS: &'static [Call] = &[Call::Run, Call::Preview, Call::Explain];

    fn can_happen(behavior: Behavior, _call: Call) -> bool {
        // The limits travel in the same request as the statement, so refusing them refuses the statement.
        behavior != Behavior::RefuseLimits
    }

    fn leaves(_: Call) -> LeftBehind {
        LeftBehind::OnlyRead
    }

    async fn start(behavior: Behavior) -> Self {
        let (provider, server) = serve(None, move |server, socket, id, request| match behavior {
            Behavior::Answer | Behavior::RefuseLimits => answer(socket, id, request),
            Behavior::Refuse => refuse(socket, id, 60),
            Behavior::TimeOut => refuse(socket, id, 159),
            Behavior::LoseConnection => {}
            Behavior::LoseAfterRow => reply(socket, id, "200 OK", "", &table("id", "7"), 5),
            Behavior::RunUntilStopped => {
                server.wait_for_stop(id);
                refuse(socket, id, 394);
            }
            Behavior::NeverConfirm => {
                server.wait_for_stop(id);
                // The caller has given up long before.
                std::thread::sleep(Duration::from_secs(1));
            }
        });
        Self { provider, server }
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
        statements(&self.server.seen.lock().unwrap()).next().is_some()
    }

    async fn reached(&self, event: Event) {
        let happened = |seen: &Seen| {
            statements(seen).any(|statement| {
                let id = parameters(statement)["query_id"];
                event == Event::StatementStarted || stops(seen).any(|stopped| stopped == id)
            })
        };
        while !happened(&self.server.seen.lock().unwrap()) {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }
}

interruptions!(Scripted);

#[tokio::test]
async fn a_wait_for_a_locked_table_gets_half_the_time_where_a_read_can_give_up() {
    for (version, limited) in [("", false), ("23.8.4.69", false), ("26.8.1.1", true)] {
        let scripted = Scripted::start(Behavior::Answer).await;
        scripted.provider.client.remember_version(version);
        scripted.call(Call::Run).await.unwrap();
        let seen = scripted.server.seen.lock().unwrap();
        let settings = parameters(statements(&seen).next().unwrap());
        let seconds = |name| settings.get(name).map(|value| value.parse::<f64>().unwrap());
        let (whole, wait) = (seconds("max_execution_time").unwrap(), seconds("lock_acquire_timeout"));
        assert_eq!(wait.is_some(), limited, "{version}");
        assert!(wait.is_none_or(|wait| (wait * 2.0 - whole).abs() < 0.001), "{wait:?} of {whole}");
    }
}

#[tokio::test]
async fn a_profile_that_fixes_the_wait_for_a_lock_costs_one_refusal_and_no_read() {
    // Which version the server has, what it says to that setting, whether that ends the first read, and how many
    // requests two reads take.
    for (version, code, fails, requests) in [
        ("26.8.1.1", 452, false, 3),
        ("26.8.1.1", 164, false, 3),
        ("26.8.1.1", 497, true, 2),
        ("23.8.4.69", 452, false, 2),
    ] {
        let (provider, server) = serve(None, move |_, socket, id, request| {
            if request.contains("lock_acquire_timeout") {
                refuse(socket, id, code)
            } else {
                answer(socket, id, request)
            }
        });
        provider.client.remember_version(version);
        let sql = format!("SELECT id FROM {TABLE}");
        for _ in 0..2 {
            assert_eq!(provider.run(&sql, 10).await.is_err(), fails, "{version} {code}");
        }
        let seen = server.seen.lock().unwrap();
        assert_eq!(statements(&seen).count(), requests, "{version} {code}");
        let refused = statements(&seen).filter(|sent| sent.contains("lock_acquire_timeout")).count();
        assert_eq!(refused, usize::from(version.starts_with("26")) + usize::from(fails), "{version} {code}");
    }
}

#[tokio::test]
async fn a_profile_that_refuses_another_limit_refuses_the_read() {
    let (provider, server) = serve(None, |_, socket, id, _| refuse(socket, id, 452));
    provider.client.remember_version("26.8.1.1");
    let error = provider.run(&format!("SELECT id FROM {TABLE}"), 10).await.unwrap_err();
    assert_eq!(error.hint, Some(culprit_model::t!("provider.clickhouse.profile")));
    let limited = |server: &Server| {
        statements(&server.seen.lock().unwrap()).map(|sent| sent.contains("lock_acquire_timeout")).collect::<Vec<_>>()
    };
    assert_eq!(limited(&server), [true, false]);
    // It wasn't that setting, so the next statement has it again.
    provider.run(&format!("SELECT id FROM {TABLE}"), 10).await.unwrap_err();
    assert_eq!(limited(&server), [true, false, true, false]);
}

#[tokio::test]
async fn a_person_s_statement_has_settings_of_its_own_and_culprit_s_reads_keep_theirs() {
    fn seconds(settings: &BTreeMap<&str, &str>) -> f64 {
        settings["max_execution_time"].parse().unwrap()
    }
    let around = |limit: Duration| limit.as_secs_f64() - 2.0..=limit.as_secs_f64();
    for (call, limit) in [
        (Call::Run, limits::QUERY_TIMEOUT),
        (Call::Preview, limits::PREVIEW_TIMEOUT),
        (Call::Explain, limits::OBSERVE_TIMEOUT),
    ] {
        let scripted = Scripted::start(Behavior::Answer).await;
        scripted.call(call).await.unwrap();
        let seen = scripted.server.seen.lock().unwrap();
        let person = parameters(statements(&seen).next().unwrap());
        assert!(around(limit).contains(&seconds(&person)), "{call:?}: {person:?}");
        for name in ["max_rows_to_read", "max_bytes_to_read", "max_memory_usage", "max_threads"] {
            assert!(!person.contains_key(name), "{call:?}: {name} is up to the login's profile");
        }
        for (name, value) in [
            ("readonly", "1"),
            ("max_result_bytes", "7340032"),
            ("result_overflow_mode", "throw"),
            ("read_overflow_mode", "throw"),
            ("timeout_overflow_mode", "throw"),
            ("cancel_http_readonly_queries_on_client_close", "1"),
        ] {
            assert_eq!(person.get(name), Some(&value), "{call:?}: {name}");
        }
        // Explaining a statement first asks for the version, which is a read of Culprit's own.
        let own = seen.requests.iter().filter(|request| !request.contains(TABLE)).map(|own| parameters(own));
        let own = own.collect::<Vec<_>>();
        assert_eq!(own.len(), usize::from(matches!(call, Call::Explain)), "{call:?}");
        for own in own {
            assert!(around(Duration::from_secs(8)).contains(&seconds(&own)), "{own:?}");
            for (name, value) in READ_SETTINGS {
                assert_eq!(own.get(name), Some(value), "{name}");
            }
            assert_eq!((own["max_rows_to_read"], own["max_bytes_to_read"]), ("2000000", "134217728"));
            assert_eq!(own["max_memory_usage"], "134217728");
        }
    }
}

/// Nothing runs where nothing of ClickHouse is. After a wrong port, the person corrects it and tries again.
#[tokio::test]
async fn an_answer_that_isn_t_clickhouse_s_says_so_and_blocks_only_where_a_proxy_may_have_passed_the_statement_on() {
    let gateway = |status: u16| culprit_model::t!("provider.clickhouse.gateway", status = status);
    let other = culprit_model::t!("provider.clickhouse.other_server");
    let connect = culprit_model::t!("provider.clickhouse.connect");
    let cases: [(&'static [u8], String, SourceShutdown); 13] = [
        // ClickHouse's port for its own protocol.
        (
            b"HTTP/1.0 400 Bad Request\r\n\r\nPort 9000 is for clickhouse-client program\r\n",
            gateway(400),
            SourceShutdown::Quiescent,
        ),
        // Its port for the protocol of MySQL.
        (b"J\0\0\0\x0a26.8.1.1\0", connect.clone(), SourceShutdown::Quiescent),
        // ClickHouse itself may have begun these before the connection broke.
        (b"", connect.clone(), SourceShutdown::Unconfirmed),
        (b"HT", connect.clone(), SourceShutdown::Unconfirmed),
        (b"HTTP/1.1 200 OK\r\nContent-Le", connect.clone(), SourceShutdown::Unconfirmed),
        (b"HTTP/1.1 200 OK\r\nno header\r\n\r\n", connect, SourceShutdown::Unconfirmed),
        (b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\n<html>", other, SourceShutdown::Quiescent),
        (
            b"HTTP/1.1 302 Found\r\nLocation: https://login.example.test/\r\nContent-Length: 0\r\n\r\n",
            gateway(302),
            SourceShutdown::Quiescent,
        ),
        (b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n", gateway(404), SourceShutdown::Quiescent),
        (b"HTTP/1.1 408 Request Timeout\r\nContent-Length: 0\r\n\r\n", gateway(408), SourceShutdown::Unconfirmed),
        (b"HTTP/1.1 499 Closed\r\nContent-Length: 0\r\n\r\n", gateway(499), SourceShutdown::Unconfirmed),
        (b"HTTP/1.1 504 Gateway Timeout\r\nContent-Length: 0\r\n\r\n", gateway(504), SourceShutdown::Unconfirmed),
        (
            b"HTTP/1.1 200 OK\r\nContent-Length: 60\r\n\r\n<html>",
            culprit_model::t!("provider.clickhouse.response"),
            SourceShutdown::Unconfirmed,
        ),
    ];
    for (answer, message, shutdown) in cases {
        let (provider, _) = serve(None, move |_, socket, _, _| socket.write_all(answer).unwrap());
        let error = provider.run(&format!("SELECT id FROM {TABLE}"), 10).await.unwrap_err();
        let answer = String::from_utf8_lossy(answer);
        assert_eq!((error.message, provider.source_shutdown()), (message, shutdown), "{answer}");
    }
}

/// ClickHouse has finished such a statement, so the next one can start.
#[tokio::test]
async fn a_result_that_is_too_large_says_what_to_do_and_the_connection_goes_on() {
    let (provider, _) = serve(None, |server, socket, id, request| {
        if statements(&server.seen.lock().unwrap()).count() == 1 {
            let long = "7".repeat(8 * 1024 * 1024);
            reply(socket, id, "200 OK", "", &table("id", &long), 0);
        } else {
            refuse(socket, id, if request.contains("LIMIT") { 60 } else { 396 });
        }
    });
    let hint = Some(culprit_model::t!("provider.clickhouse.ask_for_less"));
    let error = provider.run(&format!("SELECT id FROM {TABLE}"), 10).await.unwrap_err();
    assert_eq!(
        error.message,
        culprit_model::t!("provider.clickhouse.too_large", size = culprit_model::format::bytes(8.0 * 1024.0 * 1024.0))
    );
    assert_eq!((error.hint, provider.source_shutdown()), (hint.clone(), SourceShutdown::Quiescent));
    // The other way to the same end: the server itself stops at the limit that Culprit sent.
    let error = provider.run(&format!("SELECT id FROM {TABLE}"), 10).await.unwrap_err();
    assert_eq!((error.hint, provider.source_shutdown()), (hint, SourceShutdown::Quiescent));
    let error = provider.run(&format!("SELECT id FROM {TABLE} LIMIT 1"), 10).await.unwrap_err();
    assert_eq!(error.hint, None, "another refusal has another reason");
}

#[tokio::test]
async fn two_statements_at_once_both_answer() {
    let (provider, _) = serve(None, |server, socket, id, request| {
        server.wait(|seen| statements(seen).count() == 2);
        answer(socket, id, request);
    });
    let sql = format!("SELECT id FROM {TABLE}");
    let (run, plan) = tokio::join!(provider.run(&sql, 10), provider.explain(&sql, ExplainMode::Estimated));
    assert_eq!(run.unwrap().rows, [["7"]]);
    plan.unwrap();
    assert_eq!(provider.source_shutdown(), SourceShutdown::Quiescent);
}

#[tokio::test]
async fn leaving_a_statement_stops_no_other_one_and_closes_the_provider() {
    let (provider, server) = serve(None, |server, socket, id, request| {
        if request.contains("kept") {
            server.wait(|seen| stops(seen).next().is_some());
            answer(socket, id, request);
        } else {
            server.wait_for_stop(id);
            refuse(socket, id, 394);
        }
    });
    let both_run = {
        let server = server.clone();
        tokio::task::spawn_blocking(move || server.wait(|seen| statements(seen).count() == 2))
    };
    let (kept, left) = (format!("SELECT 'kept' FROM {TABLE}"), format!("SELECT 'left' FROM {TABLE}"));
    let leave = async {
        tokio::select! {
            result = provider.run(&left, 10) => panic!("nobody stopped it yet: {result:?}"),
            both = both_run => both.unwrap(),
        }
    };
    let ((), kept) = tokio::join!(leave, provider.run(&kept, 10));
    assert_eq!(kept.unwrap().rows, [["7"]]);
    let error = provider.run(&left, 10).await.unwrap_err();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::CancellationUnconfirmed, "nobody saw the proof");
    let seen = server.seen.lock().unwrap();
    let left = statements(&seen).find(|request| request.contains("left")).unwrap();
    assert!(stops(&seen).all(|stopped| stopped == parameters(left)["query_id"]));
    assert_eq!(statements(&seen).count(), 2);
}

/// Let the wait for a confirmation pass at once.
async fn give_up<T>(running: &tokio::task::JoinHandle<T>) {
    tokio::time::pause();
    while !running.is_finished() {
        tokio::time::advance(Duration::from_millis(500)).await;
    }
    tokio::time::resume();
}

/// Let a statement's limit pass. On a busy machine it needs a while to reach the server, so its limit is over only then.
async fn pass_the_limit(server: &Arc<Server>, limit: Duration) {
    let asked = server.clone();
    tokio::task::spawn_blocking(move || asked.wait(|seen| statements(seen).next().is_some())).await.unwrap();
    tokio::time::pause();
    tokio::time::advance(limit).await;
    tokio::time::resume();
}

#[tokio::test]
async fn a_login_that_may_not_stop_its_statement_learns_that_it_may_still_run() {
    const LIMIT: Duration = Duration::from_secs(60);
    let (provider, server) = serve(Some(497), |server, _, _, _| server.wait(|seen| seen.test_is_over));
    let running = tokio::spawn(async move {
        let sql = format!("SELECT id FROM {TABLE}");
        let result = execution::run(&provider.client, &sql, 10, LIMIT).await;
        (result.err().unwrap(), provider.source_shutdown())
    });
    pass_the_limit(&server, LIMIT).await;
    let asked = server.clone();
    tokio::task::spawn_blocking(move || asked.wait(|seen| stops(seen).next().is_some())).await.unwrap();
    give_up(&running).await;
    let (error, shutdown) = running.await.unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::CancellationUnconfirmed);
    assert!(error.message.contains("may still run on the server"), "{}", error.message);
    assert_eq!(shutdown, SourceShutdown::Unconfirmed);
    // The first request can come before ClickHouse knows the statement, so it isn't the only one.
    let asked = server.clone();
    tokio::task::spawn_blocking(move || asked.wait(|seen| stops(seen).count() > 1)).await.unwrap();
    server.change(|seen| seen.test_is_over = true);
}

#[tokio::test]
async fn a_read_of_culprit_s_own_is_stopped_in_the_same_way() {
    let (provider, server) = serve(None, |server, socket, id, _| {
        server.wait_for_stop(id);
        refuse(socket, id, 394);
    });
    let budget = CollectionBudget { total_timeout_ms: 60_000, statement_timeout_ms: 90_000, ..Default::default() };
    let client = provider.client.with_budget(&budget, None).unwrap();
    let read = tokio::spawn(async move {
        client.dispatch(format!("/* culprit */ SELECT id FROM {TABLE}"), vec![], QueryOutput::Native).await
    });
    pass_the_limit(&server, Duration::from_secs(60)).await;
    assert_eq!(CollectionStop::from_error(&read.await.unwrap().unwrap_err()), CollectionStop::TimedOut);
    assert_eq!(provider.source_shutdown(), SourceShutdown::Quiescent);
    let seen = server.seen.lock().unwrap();
    let stop = seen.requests.iter().find(|request| request.contains("KILL QUERY")).unwrap();
    let stop = parameters(stop);
    // It runs outside the HTTP session, which ClickHouse keeps for the statement that still runs in it.
    assert!(!stop.contains_key("session_id") && stop["query_id"].starts_with("culprit-"), "{stop:?}");
    assert_eq!(stop["readonly"], "1");
}

/// The failed statements of a quarter of an hour, as a poll reads them.
async fn failures(provider: &ClickHouseProvider, statement_ms: u32, total_ms: u32) -> Result<CapturedRows> {
    let budget =
        CollectionBudget { statement_timeout_ms: statement_ms, total_timeout_ms: total_ms, ..Default::default() };
    let client = provider.client.with_budget(&budget, None)?;
    let owner = Identity {
        node: "node".into(),
        database: "demo".into(),
        database_uuid: "database".into(),
        server_uuid: "server".into(),
        server_run: None,
        uptime_s: 500,
        version: "26.8.1.1".into(),
        observed_at: "2026-01-02 03:04:00.000000".into(),
        timezone: "UTC".into(),
    };
    let window = Window::ending(owner.clock()?, HISTORY_MINUTES)?;
    let (failures, asked) = (Failures::SAVED, Asked::about(&owner, &window, ""));
    failures.capture(&client, &asked, &window, failures.read.row_limit, &mut Effort::of(10)).await
}

/// ClickHouse starts its clock later than Culprit, so its own answer about the limit comes too late. Under load it may
/// not even notice the limit, and ends the statement only when it's asked to.
#[tokio::test]
async fn a_read_of_the_log_that_takes_too_long_asks_for_a_shorter_time_as_soon_as_it_has_ended() {
    for notices_the_limit in [true, false] {
        let (provider, server) = serve(None, move |server, socket, id, _| {
            let is_first = of_the_log(&server.seen.lock().unwrap()).count() == 1;
            if is_first {
                let code = if notices_the_limit {
                    std::thread::sleep(Duration::from_millis(450));
                    159
                } else {
                    server.wait_for_stop(id);
                    394
                };
                server.change(|seen| seen.requests.push("the first one has ended".into()));
                refuse(socket, id, code);
            } else {
                reply(socket, id, "200 OK", "", r#"{"data":[]}"#, 0);
            }
        });
        let read = failures(&provider, 400, 20_000).await.unwrap();
        assert!(read.unread_log.is_some(), "the answer says that it isn't the whole time");
        assert_eq!(provider.source_shutdown(), SourceShutdown::Quiescent);
        let seen = server.seen.lock().unwrap();
        let since = of_the_log(&seen).map(|request| parameters(request)["param_since"]).collect::<Vec<_>>();
        assert!(since.len() == 2 && since[0] < since[1], "{since:?}");
        let ended = seen.requests.iter().position(|request| request == "the first one has ended").unwrap();
        let second = seen.requests.iter().rposition(|request| request.contains("FROM system.query_log")).unwrap();
        assert!(ended < second, "two never run side by side");
    }
}

#[tokio::test]
async fn a_read_of_the_log_that_may_still_run_or_has_no_time_left_is_not_sent_again() {
    let (provider, server) = serve(None, |server, _, _, _| server.wait(|seen| seen.test_is_over));
    let running = tokio::spawn(async move {
        let read = failures(&provider, 400, 20_000).await;
        (read.err().unwrap(), provider.source_shutdown())
    });
    let asked = server.clone();
    tokio::task::spawn_blocking(move || asked.wait(|seen| stops(seen).next().is_some())).await.unwrap();
    give_up(&running).await;
    let (error, shutdown) = running.await.unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::CancellationUnconfirmed);
    assert_eq!(shutdown, SourceShutdown::Unconfirmed);
    assert_eq!(of_the_log(&server.seen.lock().unwrap()).count(), 1);
    server.change(|seen| seen.test_is_over = true);

    // It has ended, but the time of the whole poll is over too.
    let (provider, server) = serve(None, |server, socket, id, _| {
        server.wait_for_stop(id);
        refuse(socket, id, 394);
    });
    let error = failures(&provider, 20_000, 400).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::TimedOut);
    assert_eq!(provider.source_shutdown(), SourceShutdown::Quiescent);
    assert_eq!(of_the_log(&server.seen.lock().unwrap()).count(), 1);
}

#[tokio::test]
async fn a_session_is_written_down_before_its_first_read_and_can_be_asked_about() {
    let (provider, server) = serve(None, |_, socket, id, request| answer(socket, id, request));
    let journal = Arc::new(QuestionSessions::default());
    provider.journal_sessions(journal.clone());
    let client = provider.client.with_budget(&CollectionBudget::default(), None).unwrap();
    for _ in 0..2 {
        let read = format!("/* culprit */ SELECT id FROM {TABLE}");
        client.dispatch(read, vec![], QueryOutput::Native).await.unwrap();
    }
    let lost = journal.sessions();
    assert_eq!((lost.opening, lost.known.len(), lost.unnamed), (0, 1, false));
    let ids = {
        let seen = server.seen.lock().unwrap();
        assert!(seen.requests[0].contains("AS login"), "it says who it is before it reads");
        let sent = seen.requests.iter().map(|request| parameters(request)).collect::<Vec<_>>();
        // Only the server that ran the first statement runs the others.
        let checked = sent.iter().map(|sent| sent.contains_key("session_check")).collect::<Vec<_>>();
        assert_eq!(checked, [false, true, true]);
        assert!(sent.iter().all(|request| request["session_id"] == sent[0]["session_id"]));
        sent.iter().map(|request| request["query_id"].to_owned()).collect::<Vec<_>>()
    };
    assert!(ids[0] != ids[1] && ids[1] != ids[2], "{ids:?}");

    // The next statement of the lost session, which this test never sent, would have the same beginning.
    let asked = |running: Vec<String>| {
        server.change(|seen| seen.running = running);
        provider.lost_read(&lost)
    };
    let ended = ReadCheck { end: ReadEnd::Ended, lost: Default::default() };
    assert_eq!(asked(vec![ids[2].clone()]).await, ReadCheck { end: ReadEnd::Running, ..ended.clone() });
    assert_eq!(asked(vec![]).await, ended);
    assert_eq!(journal.sessions().known.len(), 1, "a question isn't a session of the operation");
}

#[tokio::test]
async fn a_slow_disk_under_the_record_costs_the_read_none_of_its_time() {
    let (provider, _server) = serve(None, |_, socket, id, request| answer(socket, id, request));
    provider.journal_sessions(culprit_read::slow_record::SlowRecord::taking(Duration::from_millis(2_500)));
    let budget = CollectionBudget { total_timeout_ms: 2_000, statement_timeout_ms: 1_900, ..Default::default() };
    let client = provider.client.with_budget(&budget, None).unwrap();
    // The collector also saves that a read may be running, and nothing is asked until then.
    tokio::time::sleep(Duration::from_millis(2_100)).await;
    let read = format!("/* culprit */ SELECT id FROM {TABLE}");
    client.dispatch(read, vec![], QueryOutput::Native).await.unwrap();
}

#[tokio::test]
async fn a_server_that_refuses_to_say_who_it_is_is_still_read() {
    let (provider, server) = serve(None, |_, socket, id, request| answer(socket, id, request));
    let journal = Arc::new(QuestionSessions::default());
    provider.journal_sessions(journal.clone());
    server.change(|seen| seen.refuses_identity = true);
    let read = format!("/* culprit */ SELECT id FROM {TABLE}");
    provider.client.dispatch(read, vec![], QueryOutput::Native).await.unwrap();
    assert!(journal.sessions().unnamed);
    assert_eq!(provider.lost_read(&journal.sessions()).await, ReadCheck::unknown(EndUnknown::Unnamed));
}

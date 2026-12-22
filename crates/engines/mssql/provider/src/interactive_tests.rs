//! A statement a person started has finished only when SQL Server says so.
use crate::{MssqlProvider, conn::Pool};
use culprit_model::{Result, error::ErrorCode, interactive::ExplainMode};
use culprit_protocol::{CollectionStop, SourceShutdown};
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Notify,
};

use crate::scripted_tds::{DONE, STOPPED, batch, login, rejection, reply};

const STATEMENT: &str = "scripted_orders";
const PLAN: &str = r#"<ShowPlanXML xmlns="http://schemas.microsoft.com/sqlserver/2004/07/showplan" Version="1.5" Build="16.0"><BatchSequence><Batch><Statements><StmtSimple StatementId="1" StatementType="SELECT" StatementText="SELECT id FROM scripted_orders" StatementSubTreeCost="1"><QueryPlan><RelOp NodeId="0" PhysicalOp="Table Scan" LogicalOp="Table Scan" EstimateRows="1" EstimatedTotalSubtreeCost="1"/></QueryPlan></StmtSimple></Statements></Batch></BatchSequence></ShowPlanXML>"#;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Behavior {
    Answer,
    Refuse,
    /// The connection closes after the statement was sent. Whether it still runs is unknown.
    LoseConnection,
    /// The statement runs until the client asks to stop, and the server confirms it.
    RunUntilStopped,
    /// Rows keep coming, each split over two packets, until the client asks to stop.
    StreamUntilStopped,
    /// The statement runs, and the request to stop it gets no answer.
    NeverConfirm,
}

#[derive(Default)]
struct State {
    log: Mutex<Vec<String>>,
    changed: Notify,
}
impl State {
    fn record(&self, event: &str) {
        self.log.lock().unwrap().push(event.into());
        self.changed.notify_waiters();
    }
    async fn until(&self, event: &str) {
        let reached = async {
            loop {
                let changed = self.changed.notified();
                tokio::pin!(changed);
                changed.as_mut().enable();
                if self.log.lock().unwrap().iter().any(|seen| seen == event) {
                    return;
                }
                changed.await;
            }
        };
        let waited = tokio::time::timeout(Duration::from_secs(5), reached).await;
        waited.unwrap_or_else(|_| panic!("never saw {event}: {:#?}", self.log.lock().unwrap()));
    }
}

fn utf16(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// The description of a result with one text column.
fn column(name: &str) -> Vec<u8> {
    let mut tokens = vec![0x81, 1, 0, 0, 0, 0, 0, 0, 0, 0xe7, 0x40, 0x1f, 0, 0, 0, 0, 0, name.len() as u8];
    tokens.extend(utf16(name));
    tokens
}

fn row(value: &str) -> Vec<u8> {
    let value = utf16(value);
    let mut tokens = vec![0xd1];
    tokens.extend(u16::try_from(value.len()).unwrap().to_le_bytes());
    tokens.extend(value);
    tokens
}

fn answer(name: &str, value: &str) -> Vec<u8> {
    [column(name), row(value), DONE.to_vec()].concat()
}

/// One packet of a reply that goes on.
async fn part(client: &mut TcpStream, body: &[u8]) {
    let size = u16::try_from(8 + body.len()).unwrap().to_be_bytes();
    client.write_all(&[&[0x04, 0, size[0], size[1], 0, 0, 1, 0], body].concat()).await.unwrap();
}

/// Send rows until the client says something. The caller still owes it the second half of the last one.
async fn stream(client: &mut TcpStream) -> Vec<u8> {
    let row = row(&"seven ".repeat(200));
    let (first, second) = row.split_at(row.len() / 2);
    part(client, &[&column("id"), first].concat()).await;
    let mut spoken = [0; 1];
    while tokio::time::timeout(Duration::from_millis(2), client.peek(&mut spoken)).await.is_err() {
        part(client, &[second, first].concat()).await;
    }
    second.to_vec()
}

/// The next message: its type and body. Nothing once the client has gone.
async fn message(client: &mut TcpStream) -> Option<(u8, Vec<u8>)> {
    let mut body = Vec::new();
    loop {
        let mut header = [0; 8];
        client.read_exact(&mut header).await.ok()?;
        let offset = body.len();
        body.resize(offset + usize::from(u16::from_be_bytes([header[2], header[3]])) - header.len(), 0);
        client.read_exact(&mut body[offset..]).await.ok()?;
        if header[1] & 1 != 0 {
            return Some((header[0], body));
        }
    }
}

async fn serve(mut client: TcpStream, behavior: Behavior, state: Arc<State>) {
    reply(&mut client, &DONE).await;
    assert!(batch(&mut client).await.contains("SET LOCK_TIMEOUT"));
    reply(&mut client, &DONE).await;
    let mut plans = false;
    let mut owed = Vec::new();
    while let Some((kind, body)) = message(&mut client).await {
        const ATTENTION: u8 = 0x06;
        let contains = |text: &str| {
            let text = utf16(text);
            body.windows(text.len()).any(|window| window == text)
        };
        if kind == ATTENTION {
            state.record("stop requested");
            if behavior != Behavior::NeverConfirm {
                reply(&mut client, &[std::mem::take(&mut owed), STOPPED.to_vec()].concat()).await;
            }
            continue;
        }
        plans |= contains("_XML ON") || contains("SET STATISTICS XML ON");
        if !contains(STATEMENT) {
            reply(&mut client, &DONE).await;
            continue;
        }
        state.record("statement started");
        match behavior {
            Behavior::Answer if plans => {
                reply(&mut client, &answer("Microsoft SQL Server 2005 XML Showplan", PLAN)).await;
            }
            Behavior::Answer => reply(&mut client, &answer("id", "7")).await,
            Behavior::Refuse => reply(&mut client, &rejection(208, "scripted refusal")).await,
            Behavior::LoseConnection => return,
            Behavior::StreamUntilStopped => owed = stream(&mut client).await,
            Behavior::RunUntilStopped | Behavior::NeverConfirm => {}
        }
    }
    state.record("client gone");
}

struct Server {
    provider: Arc<MssqlProvider>,
    state: Arc<State>,
}

async fn server(behavior: Behavior) -> Server {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let state = Arc::new(State::default());
    let shared = state.clone();
    tokio::spawn(async move { serve(login(&listener).await, behavior, shared).await });
    let mut config = tiberius::Config::new();
    config.host("127.0.0.1");
    config.port(port);
    config.authentication(tiberius::AuthMethod::sql_server("fixture", "fixture"));
    config.encryption(tiberius::EncryptionLevel::NotSupported);
    let pool = Arc::new(Pool::new(config, None));
    Server { provider: Arc::new(crate::test_support::scan_provider(pool, "127.0.0.1", port)), state }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Call {
    Run,
    Preview,
    Execute,
    Change,
    Explain(ExplainMode),
    StatementTypes,
}

const CALLS: [Call; 7] = [
    Call::Run,
    Call::Preview,
    Call::Execute,
    Call::Change,
    Call::Explain(ExplainMode::Estimated),
    Call::Explain(ExplainMode::Analyze),
    Call::StatementTypes,
];

async fn call(provider: &MssqlProvider, call: Call) -> Result<()> {
    let sql = format!("SELECT id FROM {STATEMENT}");
    let change = format!("UPDATE {STATEMENT} SET id = 1");
    match call {
        Call::Run => provider.run(&sql, 10).await.map(|result| assert_eq!(result.rows, [["7"]])),
        Call::Preview => provider.preview(&sql, 10).await.map(|result| assert_eq!(result.rows, [["7"]])),
        Call::Execute => provider.execute(&sql, 10).await.map(|result| assert_eq!(result.rows, [["7"]])),
        Call::Change => provider.execute(&change, 10).await.map(|_| ()),
        Call::Explain(mode) => provider.explain(&sql, mode).await.map(|_| ()),
        Call::StatementTypes => {
            provider.statement_types(&sql).await.map(|types| assert_eq!(types, Some(vec!["SELECT".into()])))
        }
    }
}

#[tokio::test]
async fn an_answered_or_refused_statement_leaves_the_connection_quiet() {
    for kind in CALLS {
        let Server { provider, state } = server(Behavior::Answer).await;
        call(&provider, kind).await.unwrap_or_else(|error| panic!("{kind:?}: {error:?}\n{:#?}", state.log.lock()));
        assert_eq!(provider.source_shutdown(), SourceShutdown::Quiescent, "{kind:?}");
    }
    for kind in CALLS {
        let Server { provider, .. } = server(Behavior::Refuse).await;
        assert_eq!(call(&provider, kind).await.unwrap_err().code, ErrorCode::QueryFailed, "{kind:?}");
        assert_eq!(provider.source_shutdown(), SourceShutdown::Quiescent, "{kind:?}");
    }
}

#[tokio::test]
async fn a_lost_reply_is_never_taken_for_a_finished_statement() {
    for kind in CALLS {
        let Server { provider, .. } = server(Behavior::LoseConnection).await;
        let error = call(&provider, kind).await.unwrap_err();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::CancellationUnconfirmed, "{kind:?}");
        assert_eq!(provider.source_shutdown(), SourceShutdown::Unconfirmed, "{kind:?}");
    }
}

#[tokio::test]
async fn cancelling_a_statement_stops_it_on_the_server() {
    for kind in CALLS {
        let Server { provider, state } = server(Behavior::RunUntilStopped).await;
        let owner = provider.clone();
        let running = tokio::spawn(async move { call(&owner, kind).await });
        state.until("statement started").await;
        running.abort();
        assert!(running.await.unwrap_err().is_cancelled());
        assert_eq!(provider.source_shutdown(), SourceShutdown::Unconfirmed, "{kind:?}: nobody waited for the proof");
        state.until("client gone").await;
        assert!(state.log.lock().unwrap().iter().any(|seen| seen == "stop requested"), "{kind:?}");
    }
}

#[tokio::test]
async fn a_statement_past_its_limit_counts_as_stopped_only_when_the_server_confirms_it() {
    for (behavior, stop, shutdown) in [
        (Behavior::RunUntilStopped, CollectionStop::TimedOut, SourceShutdown::Quiescent),
        (Behavior::StreamUntilStopped, CollectionStop::TimedOut, SourceShutdown::Quiescent),
        (Behavior::NeverConfirm, CollectionStop::CancellationUnconfirmed, SourceShutdown::Unconfirmed),
    ] {
        for kind in CALLS {
            if behavior == Behavior::StreamUntilStopped && kind == Call::Change {
                continue; // It returns no rows.
            }
            let Server { provider, state } = server(behavior).await;
            let owner = provider.clone();
            let running = tokio::spawn(async move { call(&owner, kind).await });
            state.until("statement started").await;
            // Only the limit passes at once. The cancellation itself runs on the real clock.
            tokio::time::pause();
            tokio::time::advance(culprit_model::limits::QUERY_TIMEOUT + Duration::from_secs(1)).await;
            tokio::time::resume();
            if behavior == Behavior::NeverConfirm {
                // Nothing arrives after this, so the wait for a confirmation can pass at once too.
                state.until("stop requested").await;
                tokio::time::pause();
            }
            let error = running.await.unwrap().unwrap_err();
            if behavior == Behavior::NeverConfirm {
                tokio::time::resume();
            }
            assert_eq!(CollectionStop::from_error(&error), stop, "{behavior:?} {kind:?}");
            assert_eq!(provider.source_shutdown(), shutdown, "{behavior:?} {kind:?}");
        }
    }
}

mod live {
    use super::*;
    use crate::conn::{MsClient, SessionKind, query_one};
    use culprit_protocol::connection::ConnectionSpec;

    fn provider() -> Arc<MssqlProvider> {
        let setting = |name: &str| std::env::var(name).unwrap_or_else(|_| panic!("set {name} to a disposable server"));
        let mut spec = ConnectionSpec {
            host: "127.0.0.1".into(),
            port: Some(setting("CULPRIT_PREVIEW_MSSQL_PORT").parse().unwrap()),
            database: Some("master".into()),
            user: Some("sa".into()),
            password: Some(setting("CULPRIT_PREVIEW_MSSQL_PASSWORD").into()),
            ..Default::default()
        };
        // The disposable loopback server uses SQL Server's generated development certificate.
        spec.options.insert("encrypt".into(), "false".into());
        spec.options.insert("trustServerCertificate".into(), "true".into());
        Arc::new(MssqlProvider::new(&spec).unwrap())
    }

    async fn table(provider: &MssqlProvider, name: &str) -> String {
        let table = format!("dbo.culprit_{name}_{}", std::process::id());
        provider.execute(&format!("CREATE TABLE {table} (id INT NOT NULL)"), 10).await.unwrap();
        provider.execute(&format!("INSERT INTO {table} VALUES (1), (2)"), 10).await.unwrap();
        table
    }

    async fn running(observer: &mut MsClient, text: &str) -> f64 {
        let sql = format!(
            "SELECT COUNT(*) AS active FROM sys.dm_exec_requests r CROSS APPLY sys.dm_exec_sql_text(r.sql_handle) t
             WHERE r.session_id <> @@SPID AND t.text LIKE '%{text}%'"
        );
        query_one(observer, &sql).await.unwrap().f64("active").unwrap()
    }

    async fn until_running(observer: &mut MsClient, text: &str, expected: bool) {
        let reached = async {
            while (running(observer, text).await > 0.0) != expected {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        let waited = tokio::time::timeout(Duration::from_secs(5), reached).await;
        waited.unwrap_or_else(|_| panic!("{text}: never saw running = {expected}"));
    }

    /// More combinations than any test waits for.
    const ENDLESS: &str = "FROM sys.all_columns a CROSS JOIN sys.all_columns b CROSS JOIN sys.all_columns c
                           WHERE a.name <> b.name AND b.name <> c.name";

    #[tokio::test]
    #[ignore = "needs a disposable SQL Server"]
    async fn live_statements_answer_and_leave_the_connection_quiet() {
        let provider = provider();
        let table = table(&provider, "answers").await;
        let select = format!("SELECT id FROM {table} ORDER BY id");
        assert_eq!(provider.run(&select, 10).await.unwrap().rows, [[1], [2]]);
        assert_eq!(provider.preview(&select, 10).await.unwrap().rows, [[1], [2]]);
        let truncated = provider.run(&select, 1).await.unwrap();
        assert!(truncated.truncated && truncated.rows.len() == 1);
        for mode in [ExplainMode::Estimated, ExplainMode::Analyze] {
            provider.explain(&select, mode).await.unwrap();
        }
        assert_eq!(provider.statement_types(&select).await.unwrap(), Some(vec!["SELECT".into()]));

        // Each refusal is followed by a request to stop on a session that may already be idle.
        let missing = "SELECT id FROM dbo.culprit_missing";
        assert_eq!(provider.run(missing, 10).await.unwrap_err().code, ErrorCode::QueryFailed);
        assert_eq!(provider.preview(missing, 10).await.unwrap_err().code, ErrorCode::QueryFailed);
        assert_eq!(provider.execute(missing, 10).await.unwrap_err().code, ErrorCode::QueryFailed);
        for mode in [ExplainMode::Estimated, ExplainMode::Analyze] {
            assert_eq!(provider.explain(missing, mode).await.unwrap_err().code, ErrorCode::QueryFailed);
        }
        assert_eq!(provider.run("SELECT @missing", 10).await.unwrap_err().code, ErrorCode::InvalidInput);

        let changed = provider.execute(&format!("UPDATE {table} SET id = id + 10"), 10).await.unwrap();
        assert!(changed.messages[0].contains('2'), "{:?}", changed.messages);
        assert_eq!(provider.run(&select, 10).await.unwrap().rows, [[11], [12]], "the change committed");
        provider.execute(&format!("DROP TABLE {table}"), 10).await.unwrap();
        assert_eq!(provider.source_shutdown(), SourceShutdown::Quiescent);
    }

    #[tokio::test]
    #[ignore = "needs a disposable SQL Server"]
    async fn live_a_reply_still_sending_rows_is_stopped_and_confirmed() {
        let provider = provider();
        let mut observer = provider.pool.connect(SessionKind::User).await.unwrap();
        let sql = format!("SELECT a.name AS culprit_endless_rows, b.name AS second, c.name AS third {ENDLESS}");
        let error = provider.preview(&sql, 10).await.unwrap_err();
        assert_eq!(running(&mut observer, "culprit_endless_rows").await, 0.0);
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::TimedOut);
        assert_eq!(provider.source_shutdown(), SourceShutdown::Quiescent);
        assert_eq!(provider.preview("SELECT 42 AS answer", 10).await.unwrap().rows, [[42]]);
    }

    #[tokio::test]
    #[ignore = "needs a disposable SQL Server"]
    async fn live_cancelling_stops_the_statement_and_undoes_its_change() {
        let owner = provider();
        let mut observer = owner.pool.connect(SessionKind::User).await.unwrap();
        let table = table(&owner, "cancels").await;
        let read = format!("SELECT COUNT_BIG(*) AS [{table}] {ENDLESS}");
        let change = format!("UPDATE {table} SET id = id + 10 + CONVERT(int, (SELECT COUNT_BIG(*) {ENDLESS}) % 7)");
        for (sql, writes) in [(read, false), (change, true)] {
            let provider = provider();
            let worker = provider.clone();
            let statement = sql.clone();
            let mut task = tokio::spawn(async move {
                if writes { worker.execute(&statement, 10).await } else { worker.run(&statement, 10).await }
            });
            tokio::select! {
                () = until_running(&mut observer, &table, true) => {}
                ended = &mut task => panic!("{sql} ended by itself: {ended:?}"),
            }
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
            until_running(&mut observer, &table, false).await;
            assert_eq!(provider.source_shutdown(), SourceShutdown::Unconfirmed, "nobody waited for the proof");
        }
        let kept = owner.run(&format!("SELECT id FROM {table} ORDER BY id"), 10).await.unwrap();
        assert_eq!(kept.rows, [[1], [2]], "the cancelled change was rolled back");
        owner.execute(&format!("DROP TABLE {table}"), 10).await.unwrap();
    }
}

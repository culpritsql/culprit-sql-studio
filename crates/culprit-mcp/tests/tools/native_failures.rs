use culprit_core::coverage::CoverageExt as _;
use culprit_model::{
    ServerInfo,
    error::Result,
    interactive::{ExplainMode, ResultSet},
    snapshot_options::SnapshotOptions,
};
use culprit_portable_roster::BuiltinPlan as Plan;
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};

use culprit_model::{
    Secret,
    coverage::{Coverage, Source},
};
use culprit_protocol::connection::ConnectionSpec;
use culprit_workspace::secrets::{Memory, SecretStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use super::*;

#[path = "../../../../tests/support/http.rs"]
mod http;
#[path = "../../../../tests/support/tds.rs"]
mod tds;

#[path = "plan_failures.rs"]
mod plan_failures;

const IDENTIFIER: &str = "private\"native_value_canary";
const FAILED_SQL: &str = "SELECT * FROM \"private\"\"native_value_canary\"";

fn identifier_from_wire(sql: &str) -> String {
    let (_, quoted) = sql.split_once('"').expect("request contains the quoted identifier");
    quoted.rsplit_once('"').expect("closing identifier quote").0.replace("\"\"", "\"")
}

// Attach the real built-in provider's failure to a demo snapshot from the same engine.
struct NativeFailure {
    native: Box<dyn Provider>,
    /// Stats progress resolves a session token through `live()`. Rejection tests keep the explain failure.
    forward_live: bool,
}

impl NativeFailure {
    fn fixture_snapshot(&self) -> culprit_core::SnapshotDraft {
        let name = format!("{}-demo.json", culprit_model::wire_name(&self.native.engine().id()));
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures").join(name);
        serde_json::from_slice(&std::fs::read(path).expect("fixture")).expect("snapshot")
    }
}

#[async_trait]
impl ProviderReads for NativeFailure {
    fn engine(&self) -> culprit_model::Engine {
        self.native.engine()
    }
    async fn probe(&self) -> Result<ServerInfo> {
        Ok(self.fixture_snapshot().server)
    }
    async fn query_progress(&self, session: &str, with_plan: bool) -> Result<culprit_core::QueryProgress> {
        self.native.query_progress(session, with_plan).await
    }
    async fn last_actual_plan(
        &self,
        request: &culprit_protocol::RetainedActualPlanRequest,
    ) -> Result<culprit_core::telemetry::RetainedActualPlan> {
        self.native.last_actual_plan(request).await
    }
    async fn stored_plan(&self, query: &str, plan: &str) -> Result<Option<Plan>> {
        self.native.stored_plan(query, plan).await
    }
    async fn deadlocks_in(
        &self,
        hours: f64,
        engine: culprit_model::engine_access::EngineAccess,
    ) -> Result<culprit_model::deadlock::DeadlockReport> {
        self.native.deadlocks_in(hours, engine).await
    }
    async fn acquire(&self, _: &str, _: &SnapshotOptions) -> Result<culprit_core::SnapshotAcquisition> {
        let mut snapshot = self.fixture_snapshot();
        let mut coverage = Coverage::default();
        let failure = self.native.explain(FAILED_SQL, ExplainMode::Estimated).await.unwrap_err();
        coverage.read::<()>(&Source::QUERY_LOG, Err(failure));
        if snapshot.server.engine == culprit_portable_roster::engine_ids::CLICKHOUSE {
            let mut fields = snapshot.checked_pair()?.base().clone().into_fields();
            fields.workload = None;
            let base = culprit_model::SnapshotBase::assemble(fields, coverage)?;
            let capture = culprit_clickhouse_knowledge::evidence::ClickHouseAcquisition::new(base, None, Vec::new())?;
            return Ok(culprit_core::SnapshotAcquisition::from_clickhouse(capture));
        }
        coverage.append_to(&mut snapshot);
        culprit_core::SnapshotAcquisition::from_snapshot(snapshot)
    }
    fn source_shutdown(&self) -> culprit_protocol::SourceShutdown {
        self.native.source_shutdown()
    }
}

#[async_trait]
impl Provider for NativeFailure {
    async fn explain(&self, sql: &str, mode: ExplainMode) -> Result<Plan> {
        self.native.explain(sql, mode).await
    }
    async fn explain_recorded(&self, statement: culprit_protocol::RecordedStatement<'_>) -> Result<Plan> {
        self.native.explain_recorded(statement).await
    }
    async fn live(&self) -> Result<LiveState> {
        if self.forward_live {
            return self.native.live().await;
        }
        Err(self.native.explain(FAILED_SQL, ExplainMode::Estimated).await.unwrap_err())
    }
    async fn statement_types(&self, sql: &str) -> Result<Option<Vec<culprit_workspace::ServerStatement>>> {
        self.native.statement_types(sql).await
    }
    async fn run(&self, sql: &str, limit: usize) -> Result<ResultSet> {
        self.native.run(sql, limit).await
    }
}

fn provider(spec: &ConnectionSpec, forward_live: bool) -> Result<Box<dyn Provider>> {
    let native: Box<dyn Provider> = if spec.engine == Some(culprit_portable_roster::engine_ids::MSSQL) {
        assert_eq!(spec.host, "127.0.0.1");
        culprit_workspace::registry::bind_mssql(
            culprit_mssql_provider::native_test_support::loopback_statement_provider(spec.port.unwrap()),
        )
    } else {
        culprit_workspace::registry::provider(spec)?
    };
    Ok(Box::new(NativeFailure { native, forward_live }))
}

fn fixture_with_native_source(
    tag: &str,
    engine: culprit_model::EngineId,
    input: impl FnOnce(&std::path::Path) -> String,
) -> Fixture {
    fixture_native(tag, engine, input, false)
}

fn fixture_with_live_sessions(
    tag: &str,
    engine: culprit_model::EngineId,
    input: impl FnOnce(&std::path::Path) -> String,
) -> Fixture {
    fixture_native(tag, engine, input, true)
}

fn fixture_native(
    tag: &str,
    engine: culprit_model::EngineId,
    input: impl FnOnce(&std::path::Path) -> String,
    forward_live: bool,
) -> Fixture {
    let dir = std::env::temp_dir().join(format!("culprit-mcp-native-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let secrets = Arc::new(Memory::default());
    let ws = Workspace::create_in(
        dir.join("workspace"),
        Arc::new(culprit_portable_roster::builtin_roster()),
        secrets.clone(),
    )
    .unwrap()
    .with_provider(
        engine.clone(),
        culprit_workspace::ProviderRegistration::new(
            engine.clone(),
            Arc::new(move |spec, _| provider(spec, forward_live)),
            culprit_workspace::ProviderConstructionPolicy::DeferredNativeWork,
            Vec::new(),
        )
        .unwrap(),
    )
    .unwrap();
    ws.connections()
        .add(NewConnection {
            name: "native-demo".into(),
            input: input(&dir).into(),
            engine: Some(engine.clone()),
            environment: culprit_model::Environment::Development,
            password: (engine != culprit_portable_roster::engine_ids::SQLITE).then(|| "fixture-password".into()),
            ..Default::default()
        })
        .unwrap();
    Fixture { ws: Arc::new(ws), dir, secrets }
}

fn sqlite_source(tag: &str) -> Fixture {
    fixture_with_native_source(tag, culprit_portable_roster::engine_ids::SQLITE, |dir| {
        let path = dir.join("empty.sqlite");
        std::fs::File::create(&path).unwrap();
        path.to_string_lossy().into()
    })
}

fn assert_no_reflected_identifier(value: &impl serde::Serialize) {
    let escaped = serde_json::to_string(IDENTIFIER).unwrap();
    let marker = &escaped[1..escaped.len() - 1];
    let body = serde_json::to_string(value).unwrap();
    assert!(!body.contains(marker), "{body}");
}

fn admitted_audit_template(ws: &Workspace) -> (&'static str, String) {
    let route = ws.agent_read("native-demo").unwrap();
    let owner = ws.roster().require(&route.engine()).unwrap();
    let identifier =
        owner.grammar().modes.iter().all(|mode| mode.double_quote == culprit_model::DoubleQuote::Identifier);
    let template = if identifier { FAILED_SQL } else { r#"SELECT * FROM "?""# };
    (template, route.audit_sql_fingerprint(FAILED_SQL).unwrap())
}

fn assert_audit_clean(ws: &Workspace, expected: usize, (template, fingerprint): (&str, String)) {
    let rows = ws.audit_log(20).unwrap();
    assert_eq!(rows.len(), expected);
    for row in rows {
        if matches!(row.tool.as_str(), "run_query" | "explain" | "plan_insights") {
            assert_eq!(row.sql.as_deref(), Some(template));
            assert_eq!(row.sql_len, Some(FAILED_SQL.len()));
            assert_eq!(row.sql_fingerprint.as_deref(), Some(fingerprint.as_str()));
        } else {
            assert!(row.sql.is_none() && row.sql_fingerprint.is_none() && row.sql_len.is_none());
        }
        assert_no_reflected_identifier(&row);
        assert!(!row.message.as_deref().unwrap_or("").contains(IDENTIFIER), "{row:?}");
    }
}

async fn assert_disclosure(fixture: &Fixture, code: Value, class: &str, releases: bool) {
    let s = server(fixture, Options::default());
    let audit = admitted_audit_template(&fixture.ws);
    for (access, expected) in [(AgentAccess::Stats, false), (AgentAccess::Query, releases)] {
        fixture.ws.set_agent_access("native-demo", access).unwrap();
        for (tool, args) in [
            ("explain", json!({"connection":"native-demo","sql":FAILED_SQL})),
            ("plan_insights", json!({"connection":"native-demo","sql":FAILED_SQL})),
            ("live", json!({"connection":"native-demo"})),
            ("blocking", json!({"connection":"native-demo"})),
        ] {
            let (failed, mut body) = call(&s, tool, args).await;
            assert!(failed, "{tool}: {body}");
            assert_eq!(body["error"]["native_code"], code, "{tool}: {body}");
            assert_eq!(body["error"]["class"], class, "{tool}: {body}");
            assert_eq!(
                body["error"]["native_detail"].as_str().is_some_and(|s| s.contains(IDENTIFIER)),
                expected,
                "{tool}: {body}"
            );
            if expected {
                body["error"].as_object_mut().unwrap().remove("native_detail");
            } else {
                assert!(body["error"].get("native_detail").is_none(), "{tool}: {body}");
            }
            assert_no_reflected_identifier(&body);
        }
    }

    fixture.ws.set_agent_access("native-demo", AgentAccess::Stats).unwrap();
    let (failed, body) = call(&s, "scan", json!({"connection":"native-demo"})).await;
    assert!(!failed, "{body}");
    assert_no_reflected_identifier(&body);
    let saved = fixture.ws.reports().latest("native-demo", Default::default()).unwrap().unwrap();
    let text = saved.snapshot.source_outcome("query log").unwrap().reason_text().unwrap();
    assert!(text.contains(&code.as_str().map_or_else(|| code.to_string(), str::to_owned)), "{text}");
    assert_no_reflected_identifier(&saved);
    assert_audit_clean(&fixture.ws, FAILING_READS, audit);
}

#[tokio::test]
async fn sqlite_rejection_uses_the_identifier_parsed_from_the_submitted_sql() {
    assert_disclosure(&sqlite_source("sqlite"), json!(1), "database.other", true).await;
}

#[tokio::test(start_paused = true)]
async fn approved_read_publishes_native_detail_and_stops_if_its_alias_moves() {
    let f = sqlite_source("approval");
    f.ws.connections()
        .add(NewConnection {
            name: "replacement".into(),
            input: f.dir.join("empty.sqlite").to_string_lossy().into_owned().into(),
            engine: Some(culprit_portable_roster::engine_ids::SQLITE),
            ..Default::default()
        })
        .unwrap();
    f.ws.set_agent_access("native-demo", AgentAccess::Query).unwrap();
    assert!(f.ws.pending_approvals().unwrap().is_empty());
    let s = server(&f, Options::default());
    let audit = admitted_audit_template(&f.ws);
    for move_alias in [false, true] {
        let approve = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let Some(request) = f.ws.pending_approvals().unwrap().pop() {
                    if move_alias {
                        f.ws.connections().rename("native-demo", "original").unwrap();
                        f.ws.connections().rename("replacement", "native-demo").unwrap();
                    }
                    f.ws.decide_approval(&request.id, &request.hash, true).unwrap();
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });
        let ((failed, body), approval) =
            tokio::join!(call(&s, "run_query", json!({"connection":"native-demo","sql":FAILED_SQL})), approve);
        approval.expect("the request reached the approval seam");
        assert!(failed, "{body}");
        assert_eq!(
            body["error"]["native_detail"].as_str().is_some_and(|s| s.contains(IDENTIFIER)),
            !move_alias,
            "{body}"
        );
        if move_alias {
            assert_eq!(body["error"]["code"], "not_found");
        }
    }
    assert_audit_clean(&f.ws, 2, audit);
}

#[tokio::test]
async fn pre_native_alias_reassignment_stops_blocking_and_both_explain_paths() {
    for (tag, tool, args) in [
        ("blocking", "blocking", json!({"connection":"replay-demo"})),
        ("estimated", "explain", json!({"connection":"replay-demo","sql":"SELECT 1"})),
        (
            "hypothetical",
            "explain",
            json!({"connection":"replay-demo","sql":"SELECT 1","with_indexes":["CREATE INDEX ON orders (id)"]}),
        ),
        ("insights", "plan_insights", json!({"connection":"replay-demo","sql":"SELECT 1"})),
    ] {
        let dir = std::env::temp_dir().join(format!("culprit-mcp-race-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let roster = Arc::new(culprit_portable_roster::builtin_roster());
        let keys = Arc::new(Memory::default());
        Workspace::create_in(&dir, roster.clone(), keys.clone()).unwrap();
        let secrets = Arc::new(ReassignOnGet {
            dir: dir.clone(),
            keys,
            credentials: Memory::default(),
            observed: AtomicBool::new(false),
        });
        let never_open = Arc::new(|_: &ConnectionSpec, _| -> Result<Box<dyn Provider>> {
            panic!("a provider opened after the admitted route moved")
        });
        let ws = Arc::new(
            Workspace::open_in(&dir, roster)
                .with_secrets(secrets.clone())
                .unwrap()
                .with_provider(
                    culprit_portable_roster::engine_ids::POSTGRES,
                    culprit_workspace::ProviderRegistration::new(
                        culprit_portable_roster::engine_ids::POSTGRES,
                        never_open,
                        culprit_workspace::ProviderConstructionPolicy::DeferredNativeWork,
                        Vec::new(),
                    )
                    .unwrap(),
                )
                .unwrap(),
        );
        for name in ["replay-demo", "replacement"] {
            ws.connections()
                .add(NewConnection {
                    name: name.into(),
                    input: "postgres://fixture@127.0.0.1/db?sslmode=disable".into(),
                    password: Some("fixture".into()),
                    ..Default::default()
                })
                .unwrap();
            ws.set_agent_access(name, AgentAccess::Query).unwrap();
        }
        let fixture = Fixture { dir, ws, secrets: secrets.clone() };
        let (failed, body) = call(&server(&fixture, Options::default()), tool, args).await;
        assert!(secrets.observed.load(Ordering::SeqCst), "{tag}: {body}");
        assert!(failed, "{tag}: {body}");
        assert_eq!(body["error"]["code"], "not_found", "{tag}: {body}");
        assert!(body["error"].get("native_detail").is_none(), "{tag}: {body}");
    }
}

struct ReassignOnGet {
    dir: PathBuf,
    keys: Arc<Memory>,
    credentials: Memory,
    observed: AtomicBool,
}

impl SecretStore for ReassignOnGet {
    fn get(&self, account: &str) -> Result<Option<Secret>> {
        // Change the route during password resolution, after the audit fingerprint was sealed.
        if let Some(key) = self.keys.get(account)? {
            return Ok(Some(key));
        }
        assert!(!self.observed.swap(true, Ordering::SeqCst));
        let ws = Workspace::open_in(&self.dir, Arc::new(culprit_portable_roster::builtin_roster()))
            .with_secrets(self.keys.clone())?;
        ws.connections().rename("replay-demo", "original")?;
        ws.connections().rename("replacement", "replay-demo")?;
        self.credentials.get(account)
    }

    fn set(&self, account: &str, secret: &Secret) -> Result<()> {
        self.credentials.set(account, secret)
    }

    fn delete(&self, account: &str) -> Result<()> {
        self.credentials.delete(account)
    }
}

const FAILING_READS: usize = 9;

async fn postgres_reply(socket: &mut TcpStream, tag: u8, payload: &[u8]) {
    socket.write_u8(tag).await.unwrap();
    socket.write_u32(u32::try_from(payload.len() + 4).unwrap()).await.unwrap();
    socket.write_all(payload).await.unwrap();
}

async fn postgres_login(listener: &TcpListener) -> TcpStream {
    let (mut socket, _) = listener.accept().await.unwrap();
    let size = socket.read_u32().await.unwrap() as usize;
    socket.read_exact(&mut vec![0; size - 4]).await.unwrap();
    postgres_reply(&mut socket, b'R', &0u32.to_be_bytes()).await;
    postgres_reply(&mut socket, b'Z', b"I").await;
    socket
}

async fn postgres_read(listener: &TcpListener) {
    let mut socket = postgres_login(listener).await;
    let mut echoed = false;
    while let Ok(tag) = socket.read_u8().await {
        let size = socket.read_u32().await.unwrap() as usize;
        let mut payload = vec![0; size - 4];
        socket.read_exact(&mut payload).await.unwrap();
        match tag {
            b'Q' => {
                let setup = std::str::from_utf8(&payload).unwrap();
                assert!(setup.contains("SET statement_timeout") || setup.contains("ROLLBACK"), "{setup}");
                postgres_reply(&mut socket, b'C', b"SET\0").await;
                postgres_reply(&mut socket, b'Z', b"I").await;
            }
            b'P' => {
                let mut fields = payload.split(|b| *b == 0);
                let sql = std::str::from_utf8(fields.nth(1).unwrap()).unwrap();
                let marker = identifier_from_wire(sql);
                let failure =
                    format!("SERROR\0C42P01\0Mrelation gone: {marker}\0Dresolved name: {marker}\0Hcheck: {marker}\0\0");
                postgres_reply(&mut socket, b'E', failure.as_bytes()).await;
                echoed = true;
            }
            // Describe is ignored after the parse error until the driver synchronizes.
            b'D' if echoed => (),
            b'S' => postgres_reply(&mut socket, b'Z', b"I").await,
            b'X' => break,
            _ => panic!("unexpected PostgreSQL message {tag:?}"),
        }
    }
    assert!(echoed, "the submitted statement must reach the native peer");
}

#[tokio::test]
async fn postgres_and_yugabyte_rejections_use_sql_received_by_the_wire_peer() {
    for (tag, engine, scheme) in [
        ("postgres", culprit_portable_roster::engine_ids::POSTGRES, "postgres"),
        ("yugabyte", culprit_portable_roster::engine_ids::YUGABYTE, "yugabyte"),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let f = fixture_with_native_source(tag, engine, |_| {
            format!("{scheme}://fixture@127.0.0.1:{port}/db?sslmode=disable")
        });
        let peer = tokio::spawn(async move {
            for _ in 0..FAILING_READS {
                postgres_read(&listener).await;
            }
        });
        assert_disclosure(&f, json!("42P01"), "database.missing-object", true).await;
        peer.await.unwrap();
    }
}

#[tokio::test]
async fn sql_server_rejection_uses_sql_received_by_the_tds_peer() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let f = fixture_with_native_source("mssql", culprit_portable_roster::engine_ids::MSSQL, |_| {
        format!("Server=127.0.0.1,{port};Database=fixture;User ID=fixture;Encrypt=false")
    });
    let peer = tokio::spawn(async move {
        for _ in 0..FAILING_READS {
            let mut socket = tds::login(&listener).await;
            tds::reply(&mut socket, &tds::DONE).await;
            assert!(tds::batch(&mut socket).await.contains("SET LOCK_TIMEOUT"));
            tds::reply(&mut socket, &tds::DONE).await;
            assert!(tds::batch(&mut socket).await.contains("SET SHOWPLAN_XML ON"));
            tds::reply(&mut socket, &tds::DONE).await;
            let sql = tds::batch(&mut socket).await;
            let marker = identifier_from_wire(&sql);
            tds::reply(&mut socket, &tds::rejection(208, &format!("Invalid object name '{marker}'."))).await;
            assert!(tds::batch(&mut socket).await.contains("SET SHOWPLAN_XML OFF"));
            tds::reply(&mut socket, &tds::DONE).await;
            // After a refusal Culprit asks SQL Server to confirm that nothing of the batch still runs.
            tds::packet(&mut socket, 0x06).await;
            tds::reply(&mut socket, &tds::STOPPED).await;
        }
    });
    assert_disclosure(&f, json!(208), "database.missing-object", true).await;
    peer.await.unwrap();
}

mod mysql_wire {
    use super::*;

    pub(super) const SERVER_VERSION: &str = "8.0.40";
    const PROTOCOL_41: u32 = 1 << 9;
    const TRANSACTIONS: u32 = 1 << 13;
    const SECURE_CONNECTION: u32 = 1 << 15;
    const PLUGIN_AUTH: u32 = 1 << 19;
    pub(super) const OK: &[u8] = &[0, 0, 0, 2, 0, 0, 0];

    pub(super) async fn reply(socket: &mut TcpStream, sequence: u8, payload: &[u8]) {
        let mut header = u32::try_from(payload.len()).unwrap().to_le_bytes();
        header[3] = sequence;
        socket.write_all(&header).await.unwrap();
        socket.write_all(payload).await.unwrap();
    }

    pub(super) async fn packet(socket: &mut TcpStream) -> std::io::Result<(u8, Vec<u8>)> {
        let mut header = [0; 4];
        socket.read_exact(&mut header).await?;
        let sequence = header[3];
        header[3] = 0;
        let mut payload = vec![0; u32::from_le_bytes(header) as usize];
        socket.read_exact(&mut payload).await?;
        Ok((sequence, payload))
    }

    pub(super) async fn login(socket: &mut TcpStream) {
        let mut greeting = vec![0x0a];
        greeting.extend_from_slice(SERVER_VERSION.as_bytes());
        greeting.extend_from_slice(b"\0\x01\0\0\0abcdefgh\0");
        let flags = (PROTOCOL_41 | TRANSACTIONS | SECURE_CONNECTION | PLUGIN_AUTH).to_le_bytes();
        greeting.extend_from_slice(&flags[..2]);
        greeting.extend([45, 2, 0]);
        greeting.extend_from_slice(&flags[2..]);
        greeting.push(21);
        greeting.extend([0; 10]);
        greeting.extend_from_slice(b"ijklmnopqrst\0mysql_native_password\0");
        reply(socket, 0, &greeting).await;
        assert_eq!(packet(socket).await.unwrap().0, 1);
        reply(socket, 2, OK).await;
    }

    pub(super) async fn result(socket: &mut TcpStream, columns: &[&str], rows: &[&[Option<&str>]], binary: bool) {
        let mut sequence = 1;
        reply(socket, sequence, &[u8::try_from(columns.len()).unwrap()]).await;
        for column in columns {
            sequence += 1;
            reply(socket, sequence, &column_definition(column)).await;
        }
        sequence += 1;
        reply(socket, sequence, EOF).await;
        for values in rows {
            sequence += 1;
            let mut row = if binary { vec![0; 1 + (columns.len() + 2).div_ceil(8)] } else { Vec::new() };
            for (index, value) in values.iter().enumerate() {
                match (value, binary) {
                    (Some(value), _) => {
                        row.push(u8::try_from(value.len()).unwrap());
                        row.extend(value.as_bytes());
                    }
                    (None, false) => row.push(0xfb),
                    (None, true) => row[1 + (index + 2) / 8] |= 1 << ((index + 2) % 8),
                }
            }
            reply(socket, sequence, &row).await;
        }
        reply(socket, sequence + 1, EOF).await;
    }

    pub(super) const EOF: &[u8] = &[0xfe, 0, 0, 2, 0];

    pub(super) fn column_definition(name: &str) -> Vec<u8> {
        let mut column = b"\x03def\0\0\0".to_vec();
        column.push(u8::try_from(name.len()).unwrap());
        column.extend(name.as_bytes());
        column.extend(b"\0\x0c\x2d\0\xff\xff\0\0\xfd\0\0\0\0\0");
        column
    }

    /// Culprit's second connection, which can stop a statement. Nothing here needs stopping.
    pub(super) async fn control(listener: &TcpListener) -> tokio::task::JoinHandle<()> {
        let (mut control, _) = listener.accept().await.unwrap();
        tokio::spawn(async move {
            login(&mut control).await;
            while let Ok((sequence, payload)) = packet(&mut control).await {
                assert_eq!(sequence, 0);
                if payload[0] == 1 {
                    break;
                }
                assert_eq!(payload[0], 3, "the control connection issues no observation statements");
                assert!(!payload.windows(4).any(|word| word == b"KILL"), "a finished statement was stopped");
                reply(&mut control, 1, OK).await;
            }
        })
    }

    pub(super) async fn serve(listener: &TcpListener, bad_plan: Option<&str>) {
        let (mut socket, _) = listener.accept().await.unwrap();
        login(&mut socket).await;
        let control = control(listener).await;
        read(socket, bad_plan).await;
        control.await.unwrap();
    }

    async fn read(mut socket: TcpStream, bad_plan: Option<&str>) {
        while let Ok((sequence, payload)) = packet(&mut socket).await {
            assert_eq!(sequence, 0);
            let (&command, args) = payload.split_first().unwrap();
            let sql = std::str::from_utf8(args).unwrap();
            let mut statement = sql;
            while let Some((_, rest)) = statement.strip_prefix("/*").and_then(|comment| comment.split_once("*/ ")) {
                statement = rest;
            }
            match command {
                // The driver loads settings first. Culprit then requires an observed version
                // before it can select the session policy and issue the statement.
                0x03 if sql == "SELECT @@max_allowed_packet,@@wait_timeout" => {
                    result(
                        &mut socket,
                        &["@@max_allowed_packet", "@@wait_timeout"],
                        &[&[Some("67108864"), Some("28800")]],
                        false,
                    )
                    .await;
                }
                0x03 if statement.starts_with("SELECT VERSION() AS version") => {
                    result(&mut socket, &["version"], &[&[Some(SERVER_VERSION)]], false).await;
                }
                0x03 if statement.starts_with("SET SESSION ") || statement.starts_with("USE ") => {
                    reply(&mut socket, 1, OK).await
                }
                // Code 1295 makes the real reader use its supported text-protocol fallback.
                0x16 if bad_plan.is_some() => {
                    assert!(sql.contains("EXPLAIN FORMAT=JSON SELECT 1"), "{sql}");
                    reply(&mut socket, 1, b"\xff\x0f\x05#HY000Unsupported prepared statement").await;
                }
                0x03 if bad_plan.is_some() => {
                    assert!(sql.contains("EXPLAIN FORMAT=JSON SELECT 1"), "{sql}");
                    result(&mut socket, &["EXPLAIN"], &[&[bad_plan]], false).await;
                    return;
                }
                // COM_STMT_PREPARE is where the real engine compiles the explanation.
                0x16 | 0x03 => {
                    assert!(sql.contains("EXPLAIN FORMAT=JSON"), "{sql}");
                    let marker = identifier_from_wire(sql);
                    let mut failure = vec![0xff];
                    failure.extend(1146u16.to_le_bytes());
                    failure.extend(b"#42S02");
                    failure.extend(format!("Table '{marker}' doesn't exist").as_bytes());
                    reply(&mut socket, 1, &failure).await;
                    return;
                }
                _ => panic!("unexpected MySQL command {command:#x}: {sql}"),
            }
        }
        panic!("no native MySQL read arrived");
    }
}

#[tokio::test]
async fn mysql_rejection_uses_sql_received_by_the_statement_peer() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let f = fixture_with_native_source("mysql", culprit_portable_roster::engine_ids::MYSQL, |_| {
        format!("mysql://fixture@127.0.0.1:{port}/db?sslmode=disabled")
    });
    let peer = tokio::spawn(async move {
        for _ in 0..FAILING_READS {
            mysql_wire::serve(&listener, None).await;
        }
    });
    assert_disclosure(&f, json!(1146), "database.missing-object", true).await;
    peer.await.unwrap();
}

#[tokio::test]
async fn clickhouse_discards_the_statement_derived_body_at_both_grants() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let f = fixture_with_native_source("clickhouse", culprit_portable_roster::engine_ids::CLICKHOUSE, |_| {
        format!("clickhouse://fixture@127.0.0.1:{port}/db?sslmode=disable")
    });
    let peer = std::thread::spawn(move || {
        let mut count = 0;
        while count < FAILING_READS {
            let (mut socket, _) = listener.accept().unwrap();
            let bytes = http::request(&mut socket).unwrap();
            let request = std::str::from_utf8(&bytes).unwrap();
            let (head, sql) = request.split_once("\r\n\r\n").unwrap();
            let id = head.split_once("query_id=").unwrap().1.split('&').next().unwrap();
            if sql.contains("SELECT version() AS version") {
                let body = r#"{"data":[{"version":"24.8.1"}]}"#;
                write!(
                    socket,
                    "HTTP/1.1 200 OK\r\nX-ClickHouse-Query-Id: {id}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .unwrap();
            } else {
                assert!(sql.contains("EXPLAIN PLAN"), "{sql}");
                let marker = identifier_from_wire(sql);
                let body = format!("Unknown identifier {marker}");
                write!(socket, "HTTP/1.1 404 Not Found\r\nX-ClickHouse-Query-Id: {id}\r\nX-ClickHouse-Exception-Code: 47\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
                count += 1;
            }
        }
    });
    assert_disclosure(&f, json!(47), "database.missing-object", false).await;
    peer.join().unwrap();
}

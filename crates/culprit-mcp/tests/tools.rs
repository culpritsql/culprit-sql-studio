//! The MCP tools against a saved demo report and a replaying provider: shapes, policies, approvals and the audit log.

use culprit_workspace::QuerySession;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use culprit_core::{LiveState, Report};
use culprit_mcp::{CulpritMcp, Options};
use culprit_model::{
    AuthKind, ServerInfo,
    error::Result,
    interactive::{ExplainMode, ResultSet},
    snapshot_options::SnapshotOptions,
};
use culprit_portable_roster::BuiltinPlan as Plan;
use culprit_workspace::{AgentAccess, AuditOutcome, NewConnection, Provider, ProviderReads, Workspace, reports};
use serde_json::{Value, json};

fn report() -> Report {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/mssql-demo.report.json");
    serde_json::from_slice(&std::fs::read(path).expect("fixture")).expect("report")
}

/// Replays the demo report; `run` echoes the batch it was given so tests can see exactly what would execute.
struct Replay {
    report: Arc<Report>,
}

#[path = "../../../tests/support/progress_reply.rs"]
mod progress_reply;

#[tokio::test]
async fn progress_tool_refuses_a_foreign_native_plan_child_under_both_rosters() {
    use culprit_model::{EngineRefusal, error::Error};

    for (narrow, roster) in [
        (true, culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap()),
        (false, culprit_portable_roster::builtin_roster()),
    ] {
        let tag = format!("progress-native-child-{narrow}");
        let fixture = fixture(&tag);
        let args = json!({"connection": progress_reply::CONNECTION, "session": progress_reply::SESSION});
        let roster = Arc::new(roster);
        let expected = serde_json::to_value(Error::from(EngineRefusal::InvalidSource)).unwrap();
        for foreign_child in [false, true] {
            let child = Workspace::create_in(
                fixture.dir.join(foreign_child.to_string()),
                roster.clone(),
                Arc::new(culprit_workspace::secrets::Memory::default()),
            )
            .unwrap();
            let ws = progress_reply::configure(child, foreign_child);
            ws.set_agent_access(progress_reply::CONNECTION, AgentAccess::Query).unwrap();
            let server = CulpritMcp::new(Arc::new(ws), Options::default());
            let (failed, body) = call(&server, "query_progress", args.clone()).await;
            assert_eq!(failed, foreign_child, "{body}");
            if foreign_child {
                assert_eq!(body["error"], expected);
            } else {
                assert_eq!(body["running"], true);
            }
        }
    }
}

#[path = "tools/native_failures.rs"]
mod native_failures;

#[async_trait]
impl culprit_workspace::ScanSource for Replay {
    fn engine(&self) -> culprit_model::Engine {
        culprit_portable_roster::builtin_roster().require(&(culprit_portable_roster::engine_ids::MSSQL)).unwrap()
    }
    fn source_shutdown(&self) -> culprit_protocol::SourceShutdown {
        culprit_protocol::SourceShutdown::Quiescent
    }
    async fn probe(&self) -> Result<ServerInfo> {
        Ok(self.report.snapshot.server.clone())
    }
    async fn acquire(&self, _: &str, _: &SnapshotOptions) -> Result<culprit_core::SnapshotAcquisition> {
        culprit_core::SnapshotAcquisition::from_snapshot(self.report.snapshot.clone())
    }
}

#[async_trait]
impl ProviderReads for Replay {
    async fn stored_plan(&self, _: &str, _: &str) -> Result<Option<Plan>> {
        Ok(None)
    }
}

#[async_trait]
impl QuerySession for Replay {
    async fn explain(&self, _: &str, mode: ExplainMode) -> Result<Plan> {
        assert_eq!(mode, ExplainMode::Estimated, "agents only ever get estimated plans");
        Ok(self.report.snapshot.workload.as_ref().unwrap().queries.iter().find_map(|q| q.plan.clone()).unwrap())
    }
    async fn live(&self) -> Result<LiveState> {
        Ok(LiveState {
            finished: Default::default(),
            activity_census: None,
            session_census: None,
            session_action_route: None,
            notes: Vec::new(),
            taken_at: "2026-10-11T12:00:00Z".into(),
            sessions: vec![],
            waits: vec![],
            session_actions: vec![],
            session_actions_note: None,
            blocking: None,
        })
    }
    async fn run(&self, sql: &str, _: usize) -> Result<ResultSet> {
        Ok(ResultSet {
            columns: vec!["batch".into()],
            rows: vec![vec![json!(sql)]],
            truncated: false,
            elapsed_ms: 1.0,
            messages: vec![],
        })
    }
}

#[async_trait]
impl Provider for Replay {
    async fn explain_hypothetical(&self, sql: &str, _: &[String]) -> Result<Plan> {
        self.explain(sql, ExplainMode::Estimated).await
    }
}

struct Fixture {
    ws: Arc<Workspace>,
    dir: PathBuf,
    secrets: Arc<dyn culprit_workspace::secrets::SecretStore>,
}

impl Fixture {
    fn reopen(&self, roster: Arc<culprit_model::Roster>) -> Workspace {
        Workspace::open_in(&self.ws.paths().config, roster).with_secrets(self.secrets.clone()).unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn fixture(tag: &str) -> Fixture {
    fixture_with_factory(tag, None)
}

fn fixture_with_factory(tag: &str, factory: Option<culprit_workspace::ProviderFactory>) -> Fixture {
    fixture_configured(tag, factory, |ws| ws)
}

fn fixture_configured(
    tag: &str,
    factory: Option<culprit_workspace::ProviderFactory>,
    configure: impl FnOnce(Workspace) -> Workspace,
) -> Fixture {
    let dir = std::env::temp_dir().join(format!("culprit-mcp-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let replay = Arc::new(report());
    let secrets = Arc::new(culprit_workspace::secrets::Memory::default());
    let ws = Workspace::create_in(&dir, Arc::new(culprit_portable_roster::builtin_roster()), secrets.clone())
        .unwrap()
        .with_provider(
            culprit_portable_roster::engine_ids::MSSQL,
            culprit_workspace::ProviderRegistration::new(
                culprit_portable_roster::engine_ids::MSSQL,
                factory.unwrap_or_else(|| Arc::new(move |_, _context| Ok(Box::new(Replay { report: replay.clone() })))),
                culprit_workspace::ProviderConstructionPolicy::DeferredNativeWork,
                Vec::new(),
            )
            .unwrap(),
        )
        .unwrap();
    // The workspace redaction key lives in the in-memory store. Source connections need no credentials.
    for name in ["replay-demo", "replay-hidden"] {
        ws.connections()
            .add(NewConnection {
                name: name.into(),
                input: "Server=localhost,14333;Database=culprit_demo".into(),
                engine: Some(culprit_portable_roster::engine_ids::MSSQL),
                auth: Some(AuthKind::PASSWORD),
                ..Default::default()
            })
            .unwrap();
    }
    // The saved scan is the demo as today's checks see it, so a replayed scan reports the same findings.
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/mssql-demo.report.json");
    reports::save_for_connection(&ws, "replay-demo", &ws.reports().analyze_file(&path).unwrap()).unwrap();
    ws.set_agent_access("replay-hidden", AgentAccess::Off).unwrap();
    Fixture { ws: Arc::new(configure(ws)), dir, secrets }
}

fn server(f: &Fixture, options: Options) -> CulpritMcp {
    CulpritMcp::new(f.ws.clone(), options)
}

/// Call a tool and return (is_error, parsed JSON body).
async fn call(server: &CulpritMcp, tool: &str, args: Value) -> (bool, Value) {
    let args = args.as_object().cloned().unwrap_or_default();
    let result = server.handle("test-agent", tool, args).await;
    let text = result.content[0].as_text().expect("text content").text.clone();
    (result.is_error == Some(true), serde_json::from_str(&text).expect("JSON body"))
}

#[tokio::test]
async fn missing_saved_finding_and_query_win_over_an_unused_excluded_collection() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let full = fixture("excluded-collected-selection");
    let mut report = full.ws.reports().latest("replay-demo", Default::default()).unwrap().unwrap();
    let path = full.ws.reports().directory("replay-demo").unwrap().join(format!("{}.json", report.snapshot.id));
    let evidence = report.evidence.as_mut().unwrap();
    let selected_query = evidence.input.queries()[0].id.clone();
    let mut collected = evidence.input.clone();
    collected.workload.as_mut().unwrap().queries[0].plan = Some(
        culprit_workspace::plan_io::read(
            r#"{"Plan":{"Node Type":"Seq Scan","Relation Name":"orders"}}"#,
            full.ws.roster(),
        )
        .unwrap(),
    );
    evidence.collected = Some(collected);
    reports::save_for_connection(&full.ws, "replay-demo", &report).unwrap();

    let compact = std::fs::read(&path).unwrap();
    let encoded: Value = serde_json::from_slice(&compact).unwrap();
    let mut inline = serde_json::to_value(&report).unwrap();
    inline["_culprit_owner"] = encoded["_culprit_owner"].clone();

    let opened = Arc::new(AtomicUsize::new(0));
    let count = opened.clone();
    let roster =
        Arc::new(culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap());
    // Registration requires an admitted owner. Instrument the actual saved connection so any
    // unintended fallback to a live scan is observed, while the nested plan owner remains excluded.
    assert!(roster.require(&culprit_portable_roster::engine_ids::POSTGRES).is_err());
    let restricted = full
        .reopen(roster)
        .with_provider(
            culprit_portable_roster::engine_ids::MSSQL,
            culprit_workspace::ProviderRegistration::new(
                culprit_portable_roster::engine_ids::MSSQL,
                Arc::new(move |_, _| {
                    count.fetch_add(1, Ordering::SeqCst);
                    Err(culprit_model::error::Error::internal("saved lookup opened a live provider"))
                }),
                culprit_workspace::ProviderConstructionPolicy::DeferredNativeWork,
                Vec::new(),
            )
            .unwrap(),
        )
        .unwrap();
    let restricted = CulpritMcp::new(Arc::new(restricted), Options::default());
    let full = server(&full, Options::default());
    let refused = culprit_model::error::Error::from(culprit_model::EngineRefusal::unknown("postgres"));
    for (encoding, bytes) in [("compact", compact), ("inline", serde_json::to_vec(&inline).unwrap())] {
        std::fs::write(&path, bytes).unwrap();
        for (tool, input) in [
            ("finding", json!({"connection":"replay-demo","id":"missing-finding"})),
            ("query", json!({"connection":"replay-demo","query_id":"missing-query"})),
        ] {
            let expected = call(&full, tool, input.clone()).await;
            assert!(expected.0);
            assert_eq!(expected.1["error"]["code"], "not_found");
            assert_eq!(call(&restricted, tool, input).await, expected, "{encoding} {tool}");
        }

        let hit = json!({"connection":"replay-demo","query_id":selected_query});
        let (failed, body) = call(&full, "query", hit.clone()).await;
        assert!(!failed, "{encoding}: {body}");
        let (failed, body) = call(&restricted, "query", hit).await;
        assert!(failed, "{encoding}: {body}");
        assert_eq!(body["error"], serde_json::to_value(&refused).unwrap(), "{encoding}");
    }
    assert_eq!(opened.load(Ordering::SeqCst), 0);
}

#[test]
fn tool_calls_leave_stack_space_for_structured_database_data() {
    let f = fixture("inline-state");
    let s = server(&f, Options::default());
    let request = s.handle("test-agent", "query_plan", Default::default());
    // Engine futures can retain sizeable context. Propagating that inline into every caller made a normal
    // saved-plan read overflow the test thread's stack while its provider decoded the plan.
    let bytes = std::mem::size_of_val(&request);
    assert!(bytes <= 4096, "a tool call retains {bytes} inline bytes; keep room for provider parsing");
}

#[tokio::test]
async fn read_tools_answer_from_the_saved_report() {
    let f = fixture("read");
    let s = server(&f, Options::default());

    let (err, body) = call(&s, "list_connections", json!({})).await;
    assert!(!err);
    let names: Vec<&str> =
        body["connections"].as_array().unwrap().iter().map(|c| c["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["replay-demo"], "connections with agent access off are hidden");
    assert_eq!(body["connections"][0]["agent_access"], "stats");
    assert!(body["connections"][0].get("host").is_none(), "no host or user goes to agents");

    let (err, body) = call(&s, "findings", json!({ "connection": "replay-demo", "min_severity": "high" })).await;
    assert!(!err, "{body}");
    let findings = body["findings"].as_array().unwrap();
    assert!(!findings.is_empty() && findings.iter().all(|f| f["severity"] == "high"));
    let id = findings[0]["id"].as_str().unwrap().to_string();

    let args = json!({ "connection": "replay-demo", "id": id });
    let (err, body) = call(&s, "finding", args.clone()).await;
    assert!(!err);
    let masked = body["brief"].as_str().unwrap().to_string();
    assert!(masked.contains("## What's happening") && masked.contains("## How to verify"), "{masked}");

    f.ws.set_agent_access("replay-demo", AgentAccess::Query).unwrap();
    let (err, body) = call(&s, "finding", args).await;
    assert!(!err);
    let whole = body["brief"].as_str().unwrap();
    let headings = |brief: &str| -> Vec<String> {
        brief.lines().filter(|line| line.starts_with("## ")).map(str::to_string).collect()
    };
    assert_eq!(headings(&masked), headings(whole), "the default access hides values, not parts of the brief");

    let (err, body) = call(&s, "top_queries", json!({ "connection": "replay-demo", "by": "cpu", "limit": 3 })).await;
    assert!(!err);
    let top = body["queries"].as_array().unwrap();
    assert_eq!(top.len(), 3);
    let query_id = top[0]["id"].as_str().unwrap().to_string();

    let (err, body) = call(&s, "query", json!({ "connection": "replay-demo", "query_id": query_id })).await;
    assert!(!err);
    assert!(body["query"]["text"].as_str().unwrap().len() > 10);

    let (err, body) = call(&s, "query_plan", json!({ "connection": "replay-demo", "query_id": query_id })).await;
    assert!(!err, "{body}");
    assert!(body["tree"].as_str().unwrap().contains("rows est"));

    let (err, body) = call(&s, "explain", json!({ "connection": "replay-demo", "sql": "SELECT 1;" })).await;
    assert!(!err, "{body}");
    assert!(!body["tree"].as_str().unwrap().is_empty(), "{body}");

    let (err, body) = call(&s, "schema", json!({ "connection": "replay-demo" })).await;
    assert!(!err);
    let table = body["tables"][0]["table"].as_str().unwrap().to_string();
    let (err, body) = call(&s, "schema", json!({ "connection": "replay-demo", "table": table })).await;
    assert!(!err, "{body}");
    assert!(!body["columns"].as_array().unwrap().is_empty());
    assert!(!body["indexes"].as_array().unwrap().is_empty());

    let (err, body) = call(&s, "live", json!({ "connection": "replay-demo" })).await;
    assert!(!err);
    assert_eq!((&body["waiting"], &body["incomplete"]), (&json!(0), &json!(false)));

    let (err, body) = call(&s, "dashboard", json!({ "connection": "replay-demo" })).await;
    assert!(!err, "{body}");
    let tiles = body["tiles"].as_array().unwrap();
    assert_eq!(tiles.len(), 14, "every tile, on every engine");
    assert!(tiles.iter().all(|t| !t["takeaway"].as_str().unwrap().is_empty() && t["next"].is_string()));
    let now = tiles.iter().find(|t| t["key"] == "now").unwrap();
    assert_eq!(now["takeaway"], "Nothing is running right now.", "sessions were read once");
    assert_eq!(body["headline"], tiles.iter().find(|t| t["key"] == body["attention"][0]).unwrap()["takeaway"]);

    let (err, body) = call(&s, "finding", json!({ "connection": "replay-demo", "id": "nope" })).await;
    assert!(err);
    assert_eq!(body["error"]["code"], "not_found");
    assert!(body["error"]["hint"].as_str().unwrap().contains("findings"));
}

#[tokio::test]
async fn policies_hide_and_refuse() {
    let f = fixture("policy");
    let s = server(&f, Options::default());
    let (err, body) = call(&s, "findings", json!({ "connection": "replay-hidden" })).await;
    assert!(err);
    // A hidden connection answers exactly like a missing one: its name isn't confirmed.
    let (_, missing) = call(&s, "findings", json!({ "connection": "no-such-connection" })).await;
    assert_eq!(body["error"]["code"], "not_found");
    assert_eq!(
        body["error"]["message"].as_str().unwrap().replace("replay-hidden", "X"),
        missing["error"]["message"].as_str().unwrap().replace("no-such-connection", "X")
    );
    assert_eq!(body["error"]["hint"], missing["error"]["hint"]);

    let only = server(&f, Options { connections: vec!["other".into()], ..Options::default() });
    let (_, body) = call(&only, "list_connections", json!({})).await;
    assert_eq!(body["connections"], json!([]));
    let (err, _) = call(&only, "findings", json!({ "connection": "replay-demo" })).await;
    assert!(err, "--connection limits what the server exposes");

    let (err, body) = call(&s, "run_query", json!({ "connection": "replay-demo", "sql": "SELECT 1" })).await;
    assert!(err);
    assert!(body["error"]["hint"].as_str().unwrap().contains("--agent query"), "stats access never runs SQL");

    let (err, body) = call(&s, "nonexistent", json!({})).await;
    assert!(err);
    assert_eq!(body["error"]["code"], "not_found");
}

#[tokio::test]
async fn run_query_needs_a_read_only_statement_and_a_person() {
    let f = fixture("run");
    f.ws.set_agent_access("replay-demo", AgentAccess::Query).unwrap();
    let s = server(&f, Options { approval_timeout: Duration::from_millis(400), ..Options::default() });

    let (err, body) =
        call(&s, "run_query", json!({ "connection": "replay-demo", "sql": "DELETE FROM shop.orders" })).await;
    assert!(err);
    assert!(body["error"]["message"].as_str().unwrap().contains("read data"), "writes are refused before any approval");

    let (err, body) = call(&s, "run_query", json!({ "connection": "replay-demo", "sql": "SELECT 1" })).await;
    assert!(err);
    assert!(body["error"]["message"].as_str().unwrap().contains("isn't running"));

    // The app is open but nobody answers.
    f.ws.pending_approvals().unwrap();
    let (err, body) = call(&s, "run_query", json!({ "connection": "replay-demo", "sql": "SELECT 1" })).await;
    assert!(err);
    assert!(body["error"]["message"].as_str().unwrap().contains("within 60 seconds"));

    // A person approves exactly what the agent sent.
    let app = {
        let ws = f.ws.clone();
        tokio::spawn(async move {
            loop {
                if let Some(r) = ws.pending_approvals().unwrap().pop() {
                    assert_eq!((r.tool.as_str(), r.client.as_str()), ("run_query", "test-agent"));
                    ws.decide_approval(&r.id, &r.hash, true).unwrap();
                    return r.sql;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
    };
    let s = server(&f, Options { approval_timeout: Duration::from_secs(5), ..Options::default() });
    let (err, body) =
        call(&s, "run_query", json!({ "connection": "replay-demo", "sql": "SELECT TOP 5 email FROM shop.customers;" }))
            .await;
    assert!(!err, "{body}");
    assert_eq!(app.await.unwrap(), "SELECT TOP 5 email FROM shop.customers");
    assert_eq!(body["rows"][0][0], "SELECT TOP 5 email FROM shop.customers");

    let log = f.ws.audit_log(20).unwrap();
    let runs: Vec<_> = log.iter().filter(|e| e.tool == "run_query").collect();
    assert_eq!(runs.len(), 4);
    assert_eq!(
        runs.iter().map(|e| e.outcome).collect::<Vec<_>>(),
        [AuditOutcome::Denied, AuditOutcome::Denied, AuditOutcome::Denied, AuditOutcome::Ok]
    );
    assert!(runs.iter().all(|e| e.sql.is_some() && e.client == "test-agent"));
}

/// Whether a text shows this name or number. The audit keeps a fingerprint of each statement, and any short number can come
/// up by chance among its digits. So a number counts only if it stands alone.
fn shows(text: &str, private: &str) -> bool {
    let is_number = private.bytes().all(|byte| byte.is_ascii_digit());
    let goes_on = |next: Option<char>| next.is_some_and(|next| next.is_ascii_alphanumeric());
    text.match_indices(private).any(|(at, _)| {
        let (before, after) = (&text[..at], &text[at + private.len()..]);
        !is_number || !(goes_on(before.chars().next_back()) || goes_on(after.chars().next()))
    })
}

#[test]
fn a_private_number_is_found_wherever_it_stands_alone_and_a_name_everywhere() {
    for text in ["id = 84621", "id=84621;", "\"84621\"", "(84621,1)", "N'84621'", "9f84621c and 84621"] {
        assert!(shows(text, "84621"), "{text}");
    }
    for text in ["\"9f84621c\"", "\"84621c\"", "184621"] {
        assert!(!shows(text, "84621"), "{text}");
    }
    assert!(shows("9private-orderx", "private-order"));
}

/// No field of the audit may show them, also none that somebody adds later.
fn assert_audit_hides(f: &Fixture, private: &[&str]) {
    let audit = std::fs::read_to_string(f.ws.paths().data.join("audit.jsonl")).unwrap();
    for private in private {
        assert!(!shows(&audit, private), "audit.jsonl shows {private}: {audit}");
    }
}

#[tokio::test]
async fn audit_records_every_call_and_sql_only_where_sent() {
    let f = fixture("audit");
    let s = server(&f, Options::default());
    let sql = "SELECT total FROM shop.orders WHERE label = N'audit-tools-canary' AND id = 424242";
    call(&s, "findings", json!({ "connection": "replay-demo" })).await;
    call(&s, "explain", json!({ "connection": "replay-demo", "sql": sql })).await;
    call(&s, "finding", json!({ "connection": "replay-demo", "id": "missing" })).await;
    let log = f.ws.audit_log(10).unwrap();
    let rows: Vec<_> = log.iter().map(|e| (e.tool.as_str(), e.outcome, e.sql.as_deref())).collect();
    assert_eq!(
        rows,
        [
            ("findings", AuditOutcome::Ok, None),
            ("explain", AuditOutcome::Ok, Some("SELECT total FROM shop.orders WHERE label = '?' AND id = ?")),
            ("finding", AuditOutcome::Error, None)
        ]
    );
    assert!(log.iter().all(|e| e.connection.as_deref() == Some("replay-demo")));
    assert_audit_hides(&f, &["audit-tools-canary", "424242"]);
}

#[test]
fn verify_and_export_close_the_loop() {
    let fixture = fixture("verify");
    // The source fixture is prepared separately; exercise request construction and polling on a bounded stack.
    std::thread::Builder::new()
        .name("mcp-verification".into())
        .stack_size(1024 * 1024)
        .spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(verify_and_export(fixture))
        })
        .unwrap()
        .join()
        .unwrap();
}

async fn verify_and_export(f: Fixture) {
    let s = server(&f, Options::default());
    let (err, body) = call(&s, "findings", json!({ "connection": "replay-demo" })).await;
    assert!(!err, "{body}");
    let id = body["findings"][0]["id"].as_str().unwrap().to_string();

    let (err, body) = call(&s, "export_finding", json!({ "connection": "replay-demo", "finding_id": id })).await;
    assert!(!err, "{body}");
    let md = body["markdown"].as_str().unwrap();
    assert!(md.starts_with("## ") && md.contains("How to verify") || md.contains("**Fix.**"), "{md}");
    assert!(md.contains(" confidence") && md.contains("culprit verify <connection>"), "every export says it all: {md}");
    assert!(!md.contains("replay-demo") && !md.contains("localhost"), "no connection names or hosts in exports");
    assert_eq!(body["redacted"], true);

    // The replayed scan reports the same findings, so the one asked about is still present.
    let (err, body) = call(&s, "verify", json!({ "connection": "replay-demo", "finding_ids": [id] })).await;
    assert!(!err, "{body}");
    assert_eq!(body["findings"][0]["status"], "still-present");
    assert!(body["summary"].as_str().unwrap().starts_with("Still present"));

    let (err, body) = call(&s, "verify", json!({ "connection": "replay-hidden" })).await;
    assert!(err, "agent access off applies to verify too: {body}");
}

#[tokio::test]
async fn finding_rejects_an_export_selector() {
    let f = fixture("finding-selector");
    let s = server(&f, Options::default());
    let (_, list) = call(&s, "findings", json!({ "connection": "replay-demo" })).await;
    let id = list["findings"][0]["id"].as_str().unwrap().to_string();
    let (err, a) = call(&s, "finding", json!({ "connection": "replay-demo", "id": id })).await;
    assert!(!err, "{a}");
    let (err, b) = call(&s, "finding", json!({ "connection": "replay-demo", "finding_id": id })).await;
    assert!(err, "{b}");
}

#[tokio::test]
async fn a_finding_of_an_older_scan_can_be_exported() {
    let f = fixture("export-older-scan");
    let older = report();
    reports::save_for_connection(&f.ws, "replay-demo", &older).unwrap();
    let mut latest = older.clone();
    latest.snapshot.id = "a-later-scan".into();
    latest.snapshot.taken_at = "2099-01-01T00:00:00Z".into();
    // A saved scan is analysed again when it's opened, so a scan without the workload doesn't have the finding.
    latest.snapshot.workload = None;
    latest.summary.workload_assessment = None;
    latest.snapshot.server.capabilities.retain(|capability| !capability.is_workload_source());
    reports::save_for_connection(&f.ws, "replay-demo", &latest).unwrap();
    let s = server(&f, Options::default());
    let id = &older.findings.iter().find(|finding| finding.check.as_str() == "heavy-query").unwrap().id;
    let latest = json!({"connection": "replay-demo", "finding_id": id});
    assert!(call(&s, "export_finding", latest.clone()).await.0, "the latest scan doesn't have it");
    let mut selected = latest;
    selected["report_id"] = json!(older.snapshot.id);
    let (failed, export) = call(&s, "export_finding", selected).await;
    assert!(!failed && export["markdown"].as_str().is_some_and(|text| !text.is_empty()), "{export}");
}

#[tokio::test]
async fn malformed_values_are_not_returned_or_audited() {
    const PRIVATE: &str = "private-argument-value-7419";
    let f = fixture("invalid-values");
    f.ws.set_agent_access("replay-demo", AgentAccess::Query).unwrap();
    let s = server(&f, Options::default());
    for (tool, mut args, audited_connection, said) in [
        (
            "findings",
            json!({"category": PRIVATE}),
            None,
            "`category` can't be used. Choose one of these: indexes, queries, maintenance, configuration, posture.",
        ),
        (
            "findings",
            json!({"connection":PRIVATE, "window":PRIVATE}),
            None,
            "`window` can't be used. \"[redacted]\" isn't a window: write it as 6h, 90m, 2d or 1d12h.",
        ),
        ("plan_insights", json!({"connection":PRIVATE}), None, "Pass query_id or sql"),
        ("scan", json!({"window": PRIVATE}), None, "`window` can't be used"),
        (
            "dashboard",
            json!({"window": "91d"}),
            None,
            "`window` can't be used. \"[redacted]\" is longer than the 90 days",
        ),
        ("waits", json!({"seconds": PRIVATE}), None, "`seconds` can't be used. It has to be a whole number."),
        (
            "query_progress",
            json!({"session":PRIVATE}),
            Some("replay-demo"),
            "`session` can't be used. It isn't a session id of this engine.",
        ),
        ("mark", json!({"text":PRIVATE,"at":PRIVATE}), None, "`at` can't be used. Write a time with its time zone"),
        ("events", json!({"since":PRIVATE}), None, "`since` can't be used. Write a time with its time zone"),
        ("cloud_metrics", json!({"until":PRIVATE}), None, "`until` can't be used. Write a time with its time zone"),
        ("what_changed", json!({"since":PRIVATE}), None, "`since` can't be used. Write a time with its time zone"),
        ("verify", json!({"finding_ids":PRIVATE}), None, "`finding_ids` can't be used. It has to be a list."),
        (
            "run_query",
            json!({"sql":format!("SELECT '{PRIVATE}'; SELECT 2")}),
            Some("replay-demo"),
            "`sql` can't be used. This text holds more than one statement",
        ),
        (
            "explain",
            json!({"sql":"SELECT 1","with_indexes":[format!("SELECT '{PRIVATE}'")]}),
            Some("replay-demo"),
            "`with_indexes` can't be used. Each entry has to be one CREATE INDEX statement.",
        ),
        (
            "explain",
            json!({"sql":format!("SELECT '{PRIVATE}'"),"with_indexes":[17]}),
            None,
            "`with_indexes` can't be used. It has to be text.",
        ),
        (
            "plan_insights",
            json!({"sql":format!("SELECT '{PRIVATE}'; SELECT 2")}),
            Some("replay-demo"),
            "`sql` can't be used. This text holds more than one statement",
        ),
        ("findings", json!({"limit": -7419}), None, "`limit` can't be used. It has to be at least 0."),
        ("scan", json!({"window_days": 74_190_000_000_u64}), None, "`window_days` can't be used. It can be"),
        ("finding", json!({}), None, "`id` is missing"),
        ("schema", json!({PRIVATE: PRIVATE}), None, "These exist: `connection`, `report_id`, `table`, `window`"),
        (
            "events",
            json!({"since":"2026-10-11T14:05:00Z","until":"2026-10-11T14:05:00Z"}),
            None,
            "`since` can't be used",
        ),
    ] {
        args.as_object_mut().unwrap().entry("connection").or_insert(json!("replay-demo"));
        let (failed, result) = call(&s, tool, args).await;
        assert!(failed, "{tool}");
        assert_eq!(result["error"]["code"], "invalid_input", "{tool}");
        let message = result["error"]["message"].as_str().unwrap();
        assert!(message.contains(said), "{tool}: {message}");
        assert!(!["7419", PRIVATE].iter().any(|private| result.to_string().contains(private)), "{tool}");
        let entry = f.ws.audit_log(1).unwrap().pop().unwrap();
        assert_eq!(entry.tool, tool);
        assert_eq!(entry.connection.as_deref(), audited_connection, "{tool}");
        assert!(entry.sql.is_none() && entry.with_indexes.is_none(), "{tool}");
        assert!(!serde_json::to_string(&entry).unwrap().contains(PRIVATE), "{tool}");
    }
}

#[tokio::test]
async fn provider_invalid_input_keeps_the_operational_diagnostic_and_statement_audit() {
    let f = fixture_with_factory(
        "operational-invalid-input",
        Some(Arc::new(|_, _| Err(culprit_model::error::Error::invalid("replay provider diagnostic")))),
    );
    let s = server(&f, Options::default());
    let args = json!({"connection":"replay-demo","sql":"SELECT 1"});
    let (failed, result) = call(&s, "explain", args).await;
    assert!(failed);
    assert_eq!(result["error"], json!(culprit_model::error::Error::invalid("replay provider diagnostic")));
    let entry = f.ws.audit_log(1).unwrap().pop().unwrap();
    assert_eq!(entry.connection.as_deref(), Some("replay-demo"));
    assert_eq!(entry.sql.as_deref(), Some("SELECT ?"));
    assert_eq!(entry.sql_len, Some("SELECT 1".len()));
}

#[tokio::test]
async fn capped_denial_keeps_its_operational_audit_row() {
    let f = fixture_with_factory(
        "oversized-denial",
        Some(Arc::new(|_, _| {
            Err(culprit_model::error::Error::new(culprit_model::error::ErrorCode::PermissionDenied, "access refused")
                .with_hint("x".repeat(65536)))
        })),
    );
    let (failed, reply) =
        call(&server(&f, Options::default()), "explain", json!({"connection":"replay-demo","sql":"SELECT 1"})).await;
    assert!(failed);
    assert_eq!(reply["error"]["message"], "The answer is larger than 64.0 KB, so it wasn't sent.");
    let rows = f.ws.audit_log(10).unwrap();
    assert_eq!(rows.len(), 1);
    let row = &rows[0];
    assert_eq!(row.outcome, AuditOutcome::Denied);
    assert_eq!(row.message.as_deref(), Some("permission_denied"));
    assert!(!row.message.as_deref().unwrap_or("").contains("access refused"));
    assert_eq!(row.sql.as_deref(), Some("SELECT ?"));
    assert_eq!(row.sql_len, Some("SELECT 1".len()));
}

#[tokio::test]
async fn query_caps_the_disclosed_parameters_after_applying_the_current_grant() {
    let f = fixture("published-query-cap");
    let mut saved = report();
    let q = saved.snapshot.workload.as_mut().unwrap().queries.iter_mut().find(|q| q.id == "263").unwrap();
    let private = "private-value".repeat(8192);
    q.parameters = Some(format!("@p = N'{private}'"));
    reports::save_for_connection(&f.ws, "replay-demo", &saved).unwrap();
    let s = server(&f, Options::default());
    let args = json!({"connection":"replay-demo","query_id":"263"});
    let (failed, masked) = call(&s, "query", args.clone()).await;
    assert!(!failed, "{masked}");
    assert_eq!(masked["query"]["parameters"], "?");
    f.ws.set_agent_access("replay-demo", AgentAccess::Query).unwrap();
    let (failed, capped) = call(&s, "query", args).await;
    assert!(failed);
    assert_eq!(capped["error"]["message"], "The answer is larger than 64.0 KB, so it wasn't sent.");
}

#[path = "tools/acquisition.rs"]
mod acquisition;

#[path = "tools/disclosure.rs"]
mod disclosure;

#[path = "tools/settlement.rs"]
mod settlement;

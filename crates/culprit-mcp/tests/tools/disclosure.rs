use super::*;
use culprit_model::{
    AuthKind, ServerInfo,
    error::Result,
    interactive::{ExplainMode, ResultSet},
    snapshot_options::SnapshotOptions,
};
use culprit_portable_roster::BuiltinPlan as Plan;
use culprit_workspace::reports::fixtures::ReportFixture;
use std::sync::{Mutex, mpsc};

const CONNECTION: &str = "replay-demo";
const QUERY_ID: &str = "263";
const SQL: &str = "SELECT total FROM shop.orders WHERE label = N'private-order' AND id = 84621";
const MASKED: &str = "SELECT total FROM shop.orders WHERE label = '?' AND id = ?";
const PARAMETERS: &str = "@p int = 84621";
const COMPILED: &str = "@p = N'private-compiled'";
const FIX_CONNECTION: &str = "local-shop";
const UNBOUND_FIX_SQL: &str = "SELECT $label$fixture_literal$label$";

#[derive(Clone, Copy, PartialEq)]
enum ReadPause {
    Replay,
    Provider,
    Shutdown,
}

struct ReadGate {
    pause_at: ReadPause,
    started: mpsc::Sender<()>,
    resume: Mutex<mpsc::Receiver<()>>,
}

impl ReadGate {
    fn pause(&self) {
        self.started.send(()).unwrap();
        self.resume.lock().unwrap().recv_timeout(Duration::from_secs(10)).expect("resume read");
    }
}

struct LiveReplay {
    inner: Replay,
    gate: Option<Arc<ReadGate>>,
}

#[async_trait]
impl ProviderReads for LiveReplay {
    fn engine(&self) -> culprit_model::Engine {
        self.inner.engine()
    }
    async fn probe(&self) -> Result<ServerInfo> {
        self.inner.probe().await
    }
    async fn acquire(&self, name: &str, options: &SnapshotOptions) -> Result<culprit_core::SnapshotAcquisition> {
        self.inner.acquire(name, options).await
    }
    async fn stored_plan(&self, _: &str, _: &str) -> Result<Option<Plan>> {
        Ok(None)
    }
    fn source_shutdown(&self) -> culprit_protocol::SourceShutdown {
        // Live has already validated the native route. Finalization still precedes MCP publication.
        if let Some(gate) = self.gate.as_ref().filter(|gate| gate.pause_at == ReadPause::Shutdown) {
            gate.pause();
        }
        self.inner.source_shutdown()
    }
}

#[async_trait]
impl Provider for LiveReplay {
    async fn run(&self, sql: &str, limit: usize) -> Result<ResultSet> {
        self.inner.run(sql, limit).await
    }
    async fn explain(&self, _: &str, _: ExplainMode) -> Result<Plan> {
        Ok(self.inner.report.snapshot.workload.as_ref().unwrap().query(QUERY_ID).unwrap().plan.clone().unwrap())
    }
    async fn live(&self) -> Result<LiveState> {
        if let Some(gate) = self.gate.as_ref().filter(|gate| gate.pause_at == ReadPause::Provider) {
            gate.pause();
        }
        let mut live = self.inner.live().await?;
        live.sessions = [
            json!({"id":"41","state":"running","sql":SQL}),
            json!({"id":"42","state":"waiting","blocked_by":"41","sql":SQL}),
            json!({"id":"43","state":"waiting","blocked_by":"42","sql":SQL}),
        ]
        .map(|row| serde_json::from_value(row).unwrap())
        .into();
        live.blocking = culprit_core::blocking::analyze_in(self.engine().spec(), &live.sessions, &[], &[]);
        // The native tree can have its own session context, independent of the current session rows.
        let chain = &mut live.blocking.as_mut().unwrap().chains[0];
        chain.tree.children[0].context.as_mut().unwrap().sql = Some("SELECT N'private-tree'".into());
        Ok(live)
    }
}

fn disclosure_fixture(tag: &str, gate: Option<Arc<ReadGate>>) -> Fixture {
    disclosure_fixture_with_plan(tag, gate, |_| {})
}

fn disclosure_fixture_with_plan(tag: &str, gate: Option<Arc<ReadGate>>, edit: impl FnOnce(&mut Plan)) -> Fixture {
    let mut saved = report();
    let query = saved.snapshot.workload.as_mut().unwrap().queries.iter_mut().find(|q| q.id == QUERY_ID).unwrap();
    query.text = SQL.into();
    query.parameters = Some(PARAMETERS.into());
    query.plans[0].compiled = Some(COMPILED.into());
    edit(query.plan.as_mut().unwrap());
    let saved = Arc::new(saved);
    let replay = saved.clone();
    let replay_gate = gate.as_ref().filter(|gate| gate.pause_at == ReadPause::Replay).cloned();
    let factory: culprit_workspace::ProviderFactory =
        Arc::new(move |_, _| Ok(Box::new(LiveReplay { inner: Replay { report: replay.clone() }, gate: gate.clone() })));
    let f = fixture_configured(tag, Some(factory), |ws| match replay_gate {
        Some(gate) => ws.with_check(gate),
        None => ws,
    });
    reports::save_for_connection(&f.ws, CONNECTION, &saved).unwrap();
    f
}

async fn success(server: &CulpritMcp, tool: &str, args: Value) -> Value {
    let (error, value) = call(server, tool, args).await;
    assert!(!error, "{tool}: {value}");
    value
}

// SHA-256 of the entire canonical JSON response for this replay, including typed session maintenance.
fn assert_base_response(response: &Value, expected: &str) {
    assert_eq!(culprit_model::plan::digest(response.to_string().as_bytes()), expected, "{response}");
}

/// What the shared copy of the latest report says. The tools show the same by default.
fn shared_report(f: &Fixture, connection: &str) -> culprit_core::Report {
    let report = f.ws.reports().latest(connection, Default::default()).unwrap().unwrap();
    let roster = culprit_portable_roster::builtin_roster();
    let admitted = culprit_workspace::resolve_report(&report, &roster).unwrap();
    culprit_workspace::presentation::disclosure::report(&admitted).unwrap()
}

fn assert_no_literals(response: &Value) {
    for value in ["private-order", "84621", "private-tree", "private-compiled"] {
        assert!(!response.to_string().contains(value), "Stats disclosed {value}");
    }
}

#[derive(Default)]
struct UnboundFix {
    runs: std::sync::atomic::AtomicUsize,
}

impl UnboundFix {
    fn runs(&self) -> usize {
        self.runs.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn check_id() -> culprit_model::CheckId {
        culprit_model::CheckId::parse("test.unbound-fix").unwrap()
    }
}

impl culprit_core::Check for UnboundFix {
    fn info_in(&self, _: culprit_model::CheckEngines<'_>) -> culprit_model::finding::CheckInfo {
        culprit_model::finding::CheckInfo {
            id: Self::check_id(),
            title: "Test fix".into(),
            category: culprit_model::finding::Category::Configuration,
            engines: vec![culprit_portable_roster::engine_ids::SQLITE],
            requires: vec![],
            description: String::new(),
        }
    }

    fn run_in(
        &self,
        _: &culprit_core::SnapshotDraft,
        _: culprit_model::engine_access::EngineAccess,
        _: culprit_model::engine_access::CheckPlans<'_>,
    ) -> Vec<culprit_core::Finding> {
        self.runs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let check = Self::check_id();
        let finding = culprit_model::finding::Finding {
            id: culprit_model::FindingId::new(&check, "orders").unwrap(),
            check,
            category: culprit_model::finding::Category::Configuration,
            severity: culprit_model::Severity::Low,
            actionability: Default::default(),
            confidence: culprit_model::finding::Confidence::Medium,
            title: "Test fix".into(),
            summary: "Review the statement".into(),
            subject: culprit_model::finding::Subject {
                kind: culprit_model::finding::SubjectKind::Database,
                name: "orders".into(),
            },
            impact: Default::default(),
            metrics: vec![],
            queries: vec![],
            fix: Some(culprit_model::Fix {
                summary: "Review the statement".into(),
                sql: Some(culprit_model::SuggestedSql::user_statement(UNBOUND_FIX_SQL)),
                cost: None,
            }),
            verify: vec![],
            verification_basis: Default::default(),
            caveats: vec![],
            last_seen: None,
            inactive: false,
            facts: culprit_model::finding::FindingFacts {
                cause: Some(culprit_model::finding::FindingCause::StatisticsCapture),
                ..Default::default()
            },
        };
        vec![culprit_core::Finding::from(finding)]
    }
}

fn expected_plugin_finding_id(
    masker: &culprit_workspace::presentation::mask::IdentityMasker<'_>,
    raw_id: &str,
) -> String {
    // Only built-in prefixes are public. A plug-in identity must cover both the check and its subject.
    let token = masker.mask(culprit_model::SensitiveKind::NativeIdentity, raw_id);
    assert!(culprit_model::RedactionToken::parse(&token).is_ok());
    format!("finding:{token}")
}

fn unbound_fix_fixture(tag: &str) -> (Fixture, culprit_core::Finding, Arc<UnboundFix>) {
    let check = Arc::new(UnboundFix::default());
    let f = fixture_configured(tag, None, |ws| ws.with_check(check.clone()));
    f.ws.connections()
        .add(NewConnection {
            name: FIX_CONNECTION.into(),
            input: "orders.db".into(),
            engine: Some(culprit_portable_roster::engine_ids::SQLITE),
            auth: Some(AuthKind::NONE),
            ..Default::default()
        })
        .unwrap();
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/sqlite-demo.json");
    let report = f.ws.reports().analyze_file(&fixture).unwrap();
    reports::save_for_connection(&f.ws, FIX_CONNECTION, &report).unwrap();
    let finding = report.findings.into_iter().find(|f| f.check == "test.unbound-fix").unwrap();
    assert_eq!(finding.fix.as_ref().unwrap().sql, Some(culprit_model::SuggestedSql::user_statement(UNBOUND_FIX_SQL)));
    (f, finding, check)
}

#[tokio::test]
async fn finding_list_detail_and_export_disclose_fix_sql_by_current_grant() {
    let (f, finding, _) = unbound_fix_fixture("unbound-fix");
    let server = server(&f, Options::default());
    let id = finding.id.as_str();
    let list_args = json!({"connection": FIX_CONNECTION, "limit": 100});
    let detail_args = json!({"connection": FIX_CONNECTION, "id": id});
    let export_args = json!({"connection": FIX_CONNECTION, "finding_id": id, "redact": false});

    f.ws.set_agent_access(FIX_CONNECTION, AgentAccess::Query).unwrap();
    let mut original_list = success(&server, "findings", list_args.clone()).await;
    let shared = shared_report(&f, FIX_CONNECTION);
    let entries = original_list["findings"].as_array_mut().unwrap();
    assert!(entries.iter().any(|entry| entry["id"] == id));
    assert_eq!(entries.len(), shared.findings.len());
    for (entry, shared) in entries.iter_mut().zip(&shared.findings) {
        assert!(entry.get("fix").is_none() && entry.get("fix_sql").is_none());
        entry["title"] = json!(shared.title);
        entry["impact"]["label"] = json!(shared.impact.label);
    }
    let original_detail = success(&server, "finding", detail_args.clone()).await;
    assert_eq!(original_detail["finding"]["id"], id);
    assert_eq!(original_detail["finding"]["severity"], json!(finding.severity));
    assert_eq!(original_detail["finding"]["fix"]["sql"], UNBOUND_FIX_SQL);
    assert!(original_detail["brief"].as_str().unwrap().contains(UNBOUND_FIX_SQL));
    let original = success(&server, "export_finding", export_args.clone()).await;
    assert_eq!(original["redacted"], false);
    let original_markdown = original["markdown"].as_str().unwrap();
    assert!(original_markdown.contains(UNBOUND_FIX_SQL));

    f.ws.set_agent_access(FIX_CONNECTION, AgentAccess::Stats).unwrap();
    let stats_list = success(&server, "findings", list_args).await;
    let tokenized_id =
        expected_plugin_finding_id(&f.ws.agent_read(FIX_CONNECTION).unwrap().identity_masker().unwrap(), id);
    let stats_entry = stats_list["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["id"] == tokenized_id)
        .expect("redacted findings list must carry the route-specific plug-in token");
    assert_ne!(tokenized_id, id);
    let orig_entry = original_list["findings"].as_array().unwrap().iter().find(|entry| entry["id"] == id).unwrap();
    for field in ["severity", "confidence", "category", "inactive", "title", "impact"] {
        assert_eq!(stats_entry[field], orig_entry[field], "field {field} must match across levels");
    }

    let stats_detail = success(&server, "finding", json!({"connection": FIX_CONNECTION, "id": &tokenized_id})).await;
    assert!(!stats_detail.to_string().contains("orders"), "redacted finding detail leaked table name: {stats_detail}");
    assert_eq!(stats_detail["finding"]["id"], tokenized_id);
    assert!(!stats_detail.to_string().contains("fixture_literal"), "{stats_detail}");
    // The plug-in wrote its own words, and they have no recipe.
    assert_eq!(stats_detail["finding"]["title"], "…");
    assert!(stats_detail["brief"].as_str().unwrap().contains("## What's happening\n\n…"), "{stats_detail}");

    let (failed, denied) = call(&server, "export_finding", export_args).await;
    assert!(failed, "{denied}");
    assert_eq!(denied["error"]["code"], "permission_denied");
    let redacted =
        success(&server, "export_finding", json!({"connection": FIX_CONNECTION, "finding_id": &tokenized_id})).await;
    assert_eq!(redacted["redacted"], true);
    let markdown = redacted["markdown"].as_str().unwrap();
    assert!(markdown.starts_with("## "));
    assert!(!markdown.contains("fixture_literal"));
    assert!(!markdown.contains("orders"), "redacted finding markdown leaked table name: {markdown}");
    assert!(!markdown.contains("```sql"));
    assert!(markdown.contains(&tokenized_id) && markdown.contains("low · Optional improvement"));
    assert!(original_markdown.contains(id) && original_markdown.contains("Optional improvement · low impact"));
    let saved = reports::latest(&f.ws.reports().directory(FIX_CONNECTION).unwrap(), None).unwrap().unwrap();
    assert_eq!(saved.findings.iter().find(|entry| entry.id == finding.id), Some(&finding));
}

#[tokio::test]
async fn copied_report_cannot_issue_or_resolve_the_saved_owners_finding_links() {
    let (f, finding, _) = unbound_fix_fixture("detached-finding-links");
    f.ws.set_agent_access(FIX_CONNECTION, AgentAccess::Stats).unwrap();
    let server = server(&f, Options::default());
    let owner = f.ws.agent_read(FIX_CONNECTION).unwrap();
    let public_id = expected_plugin_finding_id(&owner.identity_masker().unwrap(), finding.id.as_str());
    let args = json!({"connection": FIX_CONNECTION, "id": &public_id});
    let owned = success(&server, "finding", args.clone()).await;
    assert_eq!(owned["finding"]["id"], public_id);

    // Keep the content and file location identical. The copy has no saved-route provenance.
    let directory = f.ws.reports().directory(FIX_CONNECTION).unwrap();
    let saved = reports::latest(&directory, None).unwrap().unwrap();
    reports::save(&directory, &saved).unwrap();
    let list = success(&server, "findings", json!({"connection": FIX_CONNECTION, "limit": 100})).await;
    let detached_id = format!("finding:{}", culprit_model::REDACTED_PLACEHOLDER);
    assert!(list["findings"].as_array().unwrap().iter().any(|entry| entry["id"] == detached_id));
    assert!(!list.to_string().contains(&public_id));
    let (failed, error) = call(&server, "finding", args).await;
    assert!(failed, "{error}");
    let detail = success(&server, "finding", json!({"connection": FIX_CONNECTION, "id": &detached_id})).await;
    assert_eq!(detail["finding"]["id"], detached_id);
    let export =
        success(&server, "export_finding", json!({"connection": FIX_CONNECTION, "finding_id": &detached_id})).await;
    assert!(export["markdown"].as_str().unwrap().contains(&detached_id));
    assert!(!export.to_string().contains(&public_id));
}

#[tokio::test]
async fn dashboard_statistics_withholds_the_same_finding_fix_on_stats() {
    let (f, finding, check) = unbound_fix_fixture("unbound-dashboard-fix");
    let server = server(&f, Options::default());
    let args = json!({"connection": FIX_CONNECTION, "live": false});

    f.ws.set_agent_access(FIX_CONNECTION, AgentAccess::Query).unwrap();
    let runs = check.runs();
    let full = success(&server, "dashboard", args.clone()).await;
    assert_eq!(check.runs(), runs + 1, "one replay selects the full dashboard");
    f.ws.set_agent_access(FIX_CONNECTION, AgentAccess::Stats).unwrap();
    let runs = check.runs();
    let stats = success(&server, "dashboard", args).await;
    assert_eq!(check.runs(), runs + 1, "redaction must use the same selected findings");
    let findings = |reply: &Value| {
        reply["tiles"].as_array().unwrap().iter().find(|tile| tile["key"] == "findings").unwrap().clone()
    };
    let public = findings(&stats);
    assert_eq!(public["metrics"], findings(&full)["metrics"]);
    let high = public["metrics"].as_array().unwrap().iter().find(|metric| metric["key"] == "high").unwrap();
    assert_eq!(high["label"], culprit_model::t!("view.dashboard.findings.metric.high"));
    assert_eq!(high["text"], high["value"].as_f64().unwrap().to_string());
    let pair = format!("{} {}", high["label"].as_str().unwrap(), high["text"].as_str().unwrap());
    assert!(public["takeaway"].as_str().unwrap().contains(&pair));
    let tile = |reply: &Value| {
        reply["tiles"].as_array().unwrap().iter().find(|tile| tile["key"] == "statistics").unwrap().clone()
    };
    let full = tile(&full);
    let stats = tile(&stats);
    assert_eq!(full["items"][0]["finding_id"], finding.id.as_str());
    assert_eq!(full["fix_sql"], UNBOUND_FIX_SQL);
    let tokenized_id = stats["items"][0]["finding_id"].as_str().unwrap();
    let masker = f.ws.agent_read(FIX_CONNECTION).unwrap().identity_masker().unwrap();
    assert_eq!(tokenized_id, expected_plugin_finding_id(&masker, finding.id.as_str()));
    assert_ne!(tokenized_id, finding.id.as_str());
    assert_eq!(stats["items"][0]["status"], full["items"][0]["status"]);
    assert_eq!(stats.get("fix_sql"), Some(&Value::Null));
    assert!(!stats.to_string().contains("fixture_literal"));
    assert!(!stats.to_string().contains("orders"), "redacted dashboard tile leaked table name: {stats}");
    let resolved = success(&server, "finding", json!({"connection": FIX_CONNECTION, "id": tokenized_id})).await;
    assert_eq!(resolved["finding"]["id"], tokenized_id);
}

#[tokio::test]
async fn lint_withholds_the_fix_sql_on_stats() {
    let f = fixture("lint-fix-disclosure");
    let name = "lint-orders";
    f.ws.connections()
        .add(NewConnection {
            name: name.into(),
            input: "postgresql://localhost/demo".into(),
            engine: Some(culprit_portable_roster::engine_ids::POSTGRES),
            auth: Some(AuthKind::NONE),
            ..Default::default()
        })
        .unwrap();
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/postgres-demo.json");
    let report = f.ws.reports().analyze_file(&fixture).unwrap();
    reports::save_for_connection(&f.ws, name, &report).unwrap();
    let sql = "CREATE INDEX /* fixture_literal */ idx_review ON public.orders (id);";
    let args = json!({"connection": name, "sql": sql});
    let s = server(&f, Options::default());

    f.ws.set_agent_access(name, AgentAccess::Query).unwrap();
    let mut full = success(&s, "lint_sql", args.clone()).await;
    let expected = sql.replacen("CREATE INDEX", "CREATE INDEX CONCURRENTLY", 1);
    assert_eq!(full["total"], 1);
    let finding = &mut full["findings"][0];
    assert_eq!(finding["id"], "sql-lint:blocking-index:public.orders");
    assert_eq!(finding["fix"]["sql"], expected);
    finding["fix"]["sql"] = Value::Null;
    let quoted = finding["summary"].as_str().unwrap().replace("CREATE INDEX idx_review ON public.orders (id)", "…");
    finding["summary"] = json!(quoted);

    f.ws.set_agent_access(name, AgentAccess::Stats).unwrap();
    let stats = success(&s, "lint_sql", args).await;
    assert!(!stats.to_string().contains("fixture_literal") && !stats.to_string().contains("idx_review"), "{stats}");
    let masker = f.ws.agent_read(name).unwrap().identity_masker().unwrap();
    let orders_token = masker.mask(culprit_model::SensitiveKind::NativeIdentity, "public.orders");
    assert!(
        !stats.to_string().contains(&orders_token),
        "lint_sql must never sign caller SQL with workspace key: {stats}"
    );
    assert!(
        !stats["findings"].to_string().contains("redacted-"),
        "lint_sql findings must not carry keyed tokens: {stats}"
    );
    assert_eq!(stats["findings"][0]["id"], "lint:sql-lint:1");
    let raw_db = full["database"].as_str().unwrap().to_owned();
    let masked_db = masker.mask(culprit_model::SensitiveKind::DatabaseName, &raw_db);
    assert_eq!(stats["database"], masked_db, "lint_sql must mask database on Stats: {stats}");
    assert_ne!(stats["database"], raw_db);
    full["database"] = json!(masked_db);
    full["findings"][0]["id"] = json!("lint:sql-lint:1");
    assert_eq!(stats, full);
}

#[tokio::test]
async fn no_workload_note_is_masked_on_stats_and_disclosed_on_query() {
    const CANARY: &str = "CANARY_NO_WORKLOAD_DATABASE_SECRET";
    let f = fixture("no-workload-disclosure");
    let mut saved = report();
    saved.snapshot.workload = None;
    saved.summary.workload_assessment = None;
    saved.snapshot.server.capabilities.retain(|capability| !capability.is_workload_source());
    saved.snapshot.server.missing.retain(|missing| !missing.capability.is_workload_source());
    saved
        .snapshot
        .server
        .missing
        .push(culprit_model::MissingCapability::new(culprit_model::Capability::IntervalHistory, CANARY));
    saved.summary.no_workload = saved.snapshot.no_workload_reason();
    saved.summary.no_workload_message = saved.snapshot.no_workload_message();
    assert_eq!(saved.summary.no_workload.as_deref(), Some(CANARY));
    reports::save_for_connection(&f.ws, "replay-demo", &saved).unwrap();
    let s = server(&f, Options::default());

    f.ws.set_agent_access("replay-demo", AgentAccess::Stats).unwrap();
    let top_stats = success(&s, "top_queries", json!({"connection": "replay-demo"})).await;
    assert_eq!(top_stats["no_workload"], culprit_model::t!("core.redact.capability_omitted"));
    assert!(!top_stats.to_string().contains(CANARY));
    let conns_stats = success(&s, "list_connections", json!({})).await;
    let demo_stats =
        conns_stats["connections"].as_array().unwrap().iter().find(|c| c["name"] == "replay-demo").unwrap();
    assert_eq!(demo_stats["latest_scan"]["no_query_history"], "…");
    assert!(!conns_stats.to_string().contains(CANARY));

    f.ws.set_agent_access("replay-demo", AgentAccess::Query).unwrap();
    let top_query = success(&s, "top_queries", json!({"connection": "replay-demo"})).await;
    assert_eq!(top_query["no_workload"], CANARY);
    let conns_query = success(&s, "list_connections", json!({})).await;
    let demo_query =
        conns_query["connections"].as_array().unwrap().iter().find(|c| c["name"] == "replay-demo").unwrap();
    assert_eq!(demo_query["latest_scan"]["no_query_history"], CANARY);
}

#[tokio::test]
async fn deadlocks_tool_rejects_out_of_range_since_hours() {
    let f = fixture("deadlocks-since-bounds");
    let s = server(&f, Options::default());
    for bad in [0.0, 0.001, -1.0, 2161.0, 99999.0] {
        let (failed, body) = call(&s, "deadlocks", json!({"connection": "replay-demo", "since_hours": bad})).await;
        assert!(failed, "since_hours={bad} must be rejected: {body}");
        assert_eq!(body["error"]["code"], "invalid_input", "since_hours={bad}: {body}");
    }
}

#[tokio::test]
async fn query_discloses_only_the_permitted_statement_and_compiled_values() {
    let f = disclosure_fixture("query-disclosure", None);
    let s = server(&f, Options::default());
    let args = json!({"connection":CONNECTION,"query_id":QUERY_ID});
    f.ws.set_agent_access(CONNECTION, AgentAccess::Query).unwrap();
    let mut original = success(&s, "query", args.clone()).await;
    assert_base_response(&original, "d83cdf7416b0917d521348c28485776456953e0a96b504f79b657cb354e70265");
    let mut exact = args.clone();
    exact["report_id"] = json!(f.ws.reports().history(CONNECTION).unwrap()[0].id);
    assert_eq!(success(&s, "query", exact).await, original);
    let row = &mut original["query"];
    assert_eq!(row["text"], SQL);
    assert_eq!(row["parameters"], PARAMETERS);
    assert_eq!(row["plans"][0]["compiled"], COMPILED);
    // The engine's own word for a step. Masking keeps it only when the engine declares it.
    assert_eq!(row["hottest_operator"]["op"], "Nested Loops");
    row["text"] = json!(MASKED);
    row["parameters"] = json!("?");
    for variant in row["plans"].as_array_mut().unwrap() {
        variant["compiled"] = Value::Null;
    }
    let shared = shared_report(&f, CONNECTION);
    let mut shown = shared.findings.iter().filter(|finding| finding.queries.iter().any(|query| query.id == QUERY_ID));
    for finding in original["findings"].as_array_mut().unwrap() {
        finding["title"] = json!(shown.next().unwrap().title);
    }
    assert_eq!(original["scan"]["server"]["database"], "culprit_demo");
    let masked_db =
        f.ws.agent_read(CONNECTION)
            .unwrap()
            .identity_masker()
            .unwrap()
            .mask(culprit_model::SensitiveKind::DatabaseName, "culprit_demo");
    original["scan"]["server"]["database"] = json!(masked_db);
    f.ws.set_agent_access(CONNECTION, AgentAccess::Stats).unwrap();
    let stats = success(&s, "query", args).await;
    assert_no_literals(&stats);
    assert_ne!(stats["scan"]["server"]["database"], "culprit_demo");
    assert_eq!(stats, original, "measurements, findings and plan identity must match after disclosure");
}

#[tokio::test]
async fn the_plans_for_a_saved_query_keep_the_original_insights_nodes_and_recommendations() {
    let f = disclosure_fixture("plan-parity", None);
    let s = server(&f, Options::default());
    let args = json!({"connection":CONNECTION,"query_id":QUERY_ID});
    for (tool, digest) in [
        ("query_plan", "3fdf3a5ccd24df48dff9eb31a34a34aed160cadb27cc20614fe69855f631b5a7"),
        ("plan_insights", "aa367ed72a15c5008d0fdf6306ce3c17f5e8fed2774e90bffc3d72eb8dd2d328"),
    ] {
        f.ws.set_agent_access(CONNECTION, AgentAccess::Query).unwrap();
        let mut original = success(&s, tool, args.clone()).await;
        assert_base_response(&original, digest);
        let insights = original["insights"].as_array().unwrap();
        let rules_and_nodes: Vec<_> = insights.iter().map(|insight| (&insight["rule"], &insight["nodes"])).collect();
        assert_eq!(json!(rules_and_nodes), json!([["nested-loops", [1, 4]], ["parallelism-blocked", [0]]]));
        assert!(original["tree"].as_str().is_some_and(|tree| !tree.is_empty()));
        if tool == "plan_insights" {
            assert!(insights.iter().any(|i| i["fix"].is_string()));
        }
        f.ws.set_agent_access(CONNECTION, AgentAccess::Stats).unwrap();
        let mut stats = success(&s, tool, args.clone()).await;
        assert_no_literals(&stats);
        if tool == "plan_insights" {
            assert!(original["note"].as_str().is_some_and(|note| !note.is_empty()));
            assert_eq!(stats["note"], "…");
            original["note"] = json!("…");
        }
        let tree = stats.as_object_mut().unwrap().remove("tree").unwrap();
        let tree = tree.as_str().unwrap();
        assert!(tree.contains("Join") && tree.contains("Scan"), "{tool}: {tree}");
        assert!(!tree.contains("Nested Loops") && !tree.contains("Index Scan"), "{tool}: {tree}");
        original.as_object_mut().unwrap().remove("tree");
        for insight in original["insights"].as_array_mut().unwrap() {
            for key in ["title", "detail", "fix", "verify"] {
                if insight[key].as_str().is_some_and(|text| !text.is_empty()) {
                    insight[key] = json!("…");
                }
            }
        }
        assert_eq!(stats, original, "{tool}");
    }
}

#[tokio::test]
async fn retained_plan_tools_preserve_the_acquisition_note_and_withheld_sql() {
    let f = disclosure_fixture_with_plan("retained-plan-advice", None, |plan| {
        plan.edit_portable(|plan| {
            use culprit_model::{PlanRelationName, SqlIdent, plan::PlanIndexHint};
            plan.index_hints.push(PlanIndexHint {
                target: Some(PlanRelationName {
                    catalog: None,
                    schema: Some(SqlIdent::new("dbo")?),
                    relation: SqlIdent::new("orders")?,
                }),
                equality: vec![SqlIdent::new("status")?],
                inequality: vec![],
                include: vec![],
                impact_pct: 75.0,
            });
            Ok(())
        })
        .unwrap();
        plan.facts_mut().recorded_execution = Some(culprit_model::changes::Period {
            start: "2026-11-22T12:00:00Z".into(),
            end: "2026-11-22T12:01:00Z".into(),
        });
    });
    let s = server(&f, Options::default());
    let args = json!({"connection":CONNECTION,"query_id":QUERY_ID});
    f.ws.set_agent_access(CONNECTION, AgentAccess::Query).unwrap();
    let detail = success(&s, "plan_insights", args.clone()).await;
    let summary = success(&s, "query_plan", args.clone()).await;
    assert_eq!(detail["note"], summary["note"]);
    assert!(detail["note"].as_str().unwrap().contains("2026-11-22T12:00:00Z"));
    f.ws.set_agent_access(CONNECTION, AgentAccess::Stats).unwrap();
    let detail = success(&s, "plan_insights", args.clone()).await;
    let summary = success(&s, "query_plan", args).await;
    assert_eq!(detail["note"], summary["note"]);
    assert_eq!(detail["note"], "…");
    for reply in [&detail, &summary] {
        let items = reply["insights"].as_array().unwrap();
        assert!(items.iter().any(|i| i["rule"] == "missing-index-hint"));
        assert!(items.iter().all(|i| i["severity"] == "low" && i["fix_sql"].is_null()));
    }
}

fn masked_live_response(
    tool: &str,
    mut original: Value,
    masker: &culprit_workspace::presentation::mask::IdentityMasker<'_>,
) -> Value {
    let tok = |id: &str| masker.mask(culprit_model::SensitiveKind::SessionId, id);
    let (t41, t42, t43) = (tok("41"), tok("42"), tok("43"));
    if tool == "live" {
        let sessions = original["sessions"].as_array_mut().unwrap();
        assert_eq!(sessions.len(), 3);
        assert_eq!(sessions[0]["id"], "42");
        assert_eq!(sessions[0]["blocked_by"], "41");
        assert_eq!(sessions[1]["id"], "43");
        assert_eq!(sessions[1]["blocked_by"], "42");
        assert_eq!(sessions[2]["id"], "41");
        assert!(sessions[2]["blocked_by"].is_null());
        sessions[0]["id"] = json!(&t42);
        sessions[0]["blocked_by"] = json!(&t41);
        sessions[1]["id"] = json!(&t43);
        sessions[1]["blocked_by"] = json!(&t42);
        sessions[2]["id"] = json!(&t41);
        for session in sessions {
            assert_eq!(session["sql"], SQL);
            session["sql"] = json!(MASKED);
        }
    } else {
        let chain = &mut original["chains"][0];
        assert_eq!(chain["head"], "41");
        chain["head"] = json!(&t41);
        if chain["headline"] != "" {
            chain["headline"] = json!("…");
        }
        if chain["advice"] != "" {
            chain["advice"] = json!("…");
        }
        // The native capture records no maintenance classification on any participant.
        for node in ["", "/children/0", "/children/0/children/0"] {
            assert_eq!(chain["tree"].pointer(&format!("{node}/context/maintenance")), None);
        }
        let root = &mut chain["tree"];
        assert_eq!(root["session"], "41");
        root["session"] = json!(&t41);
        root["context"]["id"] = json!(&t41);
        assert_eq!(root["context"]["sql"], SQL);
        root["context"]["sql"] = json!(MASKED);
        let child = &mut root["children"][0];
        assert_eq!(child["session"], "42");
        child["session"] = json!(&t42);
        child["context"]["id"] = json!(&t42);
        child["context"]["blocked_by"] = json!(&t41);
        assert_eq!(child["context"]["sql"], "SELECT N'private-tree'");
        child["context"]["sql"] = json!("SELECT '?'");
        let leaf = &mut child["children"][0];
        assert_eq!(leaf["session"], "43");
        leaf["session"] = json!(&t43);
        leaf["context"]["id"] = json!(&t43);
        leaf["context"]["blocked_by"] = json!(&t42);
        assert_eq!(leaf["context"]["sql"], SQL);
        leaf["context"]["sql"] = json!(MASKED);
    }
    original
}

#[tokio::test]
async fn live_and_blocking_disclose_only_the_permitted_session_and_tree_sql() {
    let f = disclosure_fixture("live-disclosure", None);
    let s = server(&f, Options::default());
    let args = json!({"connection":CONNECTION});
    let masker = f.ws.agent_read(CONNECTION).unwrap().identity_masker().unwrap();
    let mut stats_live = Value::Null;
    let mut stats_blocking = Value::Null;
    for (tool, digest) in [
        ("live", "6cb1e3985fe5a4c2fb04aa343a17fa30cc2dc8c5ee0740da7c760ea19e4d3d2b"),
        ("blocking", "2b1b7d38e3beb704770e5d7f7ea9f8a3d66da4dbfc11467e97b5888f64a6b3f8"),
    ] {
        f.ws.set_agent_access(CONNECTION, AgentAccess::Query).unwrap();
        let original = success(&s, tool, args.clone()).await;
        assert_base_response(&original, digest);
        let expected = masked_live_response(tool, original, &masker);
        f.ws.set_agent_access(CONNECTION, AgentAccess::Stats).unwrap();
        let stats = success(&s, tool, args.clone()).await;
        assert_no_literals(&stats);
        for raw_id in ["\"41\"", "\"42\"", "\"43\""] {
            assert!(!stats.to_string().contains(raw_id), "{tool} leaked raw session id {raw_id}: {stats}");
        }
        assert_eq!(stats, expected, "{tool} changed something other than masked statement/identity/prose fields");
        if tool == "live" {
            stats_live = stats;
        } else {
            stats_blocking = stats;
        }
    }
    // Stable session linkage across `live` and `blocking` chains.
    let live_blocker_id = stats_live["sessions"][2]["id"].clone();
    let live_middle_id = stats_live["sessions"][0]["id"].clone();
    let live_leaf_id = stats_live["sessions"][1]["id"].clone();
    assert_eq!(stats_live["sessions"][0]["blocked_by"], live_blocker_id);
    assert_eq!(stats_live["sessions"][1]["blocked_by"], live_middle_id);
    let chain = &stats_blocking["chains"][0];
    assert_eq!(chain["head"], live_blocker_id);
    assert_eq!(chain["tree"]["session"], live_blocker_id);
    assert_eq!(chain["tree"]["children"][0]["session"], live_middle_id);
    assert_eq!(chain["tree"]["children"][0]["children"][0]["session"], live_leaf_id);
}

// A saved query has no provider await. Pause inside its normal report recheck instead.
impl culprit_core::Check for ReadGate {
    fn info_in(&self, _engines: culprit_model::CheckEngines<'_>) -> culprit_model::finding::CheckInfo {
        culprit_model::finding::CheckInfo {
            id: culprit_model::CheckId::parse("paused-report-read").expect("declared check ID"),
            title: "Paused report read".into(),
            category: culprit_model::finding::Category::Configuration,
            engines: vec![culprit_portable_roster::engine_ids::MSSQL],
            requires: vec![],
            description: String::new(),
        }
    }

    fn run_in(
        &self,
        _: &culprit_core::SnapshotDraft,
        _engine: culprit_model::engine_access::EngineAccess,
        _plans: culprit_model::engine_access::CheckPlans<'_>,
    ) -> Vec<culprit_core::Finding> {
        self.pause();
        vec![]
    }
}

async fn paused_read(
    tool: &str,
    tag: &str,
    initial: AgentAccess,
    options: Options,
    edit: impl FnOnce(&Workspace) + Send + 'static,
) -> (bool, Value) {
    let (response, reached) = gated_read(
        tool,
        tag,
        options,
        ReadPause::Shutdown,
        |ws| {
            ws.set_agent_access(CONNECTION, initial).unwrap();
        },
        edit,
    )
    .await;
    assert!(reached, "{tool} did not reach its read gate");
    response
}

async fn gated_read(
    tool: &str,
    tag: &str,
    options: Options,
    pause_at: ReadPause,
    setup: impl FnOnce(&Workspace),
    edit: impl FnOnce(&Workspace) + Send + 'static,
) -> ((bool, Value), bool) {
    let (started, reached) = mpsc::channel();
    let (resume, receiver) = mpsc::channel();
    let pause_at = if tool == "query" { ReadPause::Replay } else { pause_at };
    let gate = Arc::new(ReadGate { pause_at, started, resume: Mutex::new(receiver) });
    let f = disclosure_fixture(&format!("{tag}-{tool}"), Some(gate.clone()));
    let s = server(&f, options);
    let args = if tool == "query" {
        json!({"connection":CONNECTION,"query_id":QUERY_ID})
    } else {
        json!({"connection":CONNECTION})
    };
    setup(&f.ws);
    let writer = f.reopen(std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
    let change = std::thread::spawn(move || match reached.recv_timeout(Duration::from_secs(10)) {
        Ok(()) => {
            edit(&writer);
            resume.send(()).unwrap();
            true
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => false,
        Err(mpsc::RecvTimeoutError::Timeout) => panic!("read did not settle"),
    });
    let response = call(&s, tool, args).await;
    drop((s, f, gate));
    (response, change.join().unwrap())
}

#[tokio::test]
async fn editing_the_grant_hides_in_flight_reads_of_the_same_connection() {
    for tool in ["query", "live", "blocking"] {
        for (initial, current) in [
            (AgentAccess::Query, AgentAccess::Stats),
            (AgentAccess::Query, AgentAccess::Off),
            (AgentAccess::Stats, AgentAccess::Query),
        ] {
            let (error, value) = paused_read(tool, "grant-change", initial, Options::default(), move |ws| {
                ws.set_agent_access(CONNECTION, current).unwrap();
            })
            .await;
            assert_no_literals(&value);
            assert!(error, "{tool}: {value}");
            assert_eq!(value["error"]["code"], "not_found");
        }
    }
}

async fn assert_alias_reassignment(tool: &str) {
    let (error, value) = paused_read(tool, "reassigned", AgentAccess::Stats, Options::default(), |ws| {
        let original_id = ws.connections().id(CONNECTION).unwrap();
        ws.connections().rename(CONNECTION, "original-source").unwrap();
        ws.connections().rename("replay-hidden", CONNECTION).unwrap();
        ws.set_agent_access(CONNECTION, AgentAccess::Query).unwrap();
        assert_ne!(ws.connections().id(CONNECTION).unwrap(), original_id);
        assert_eq!(ws.connections().id("original-source").unwrap(), original_id);
    })
    .await;
    assert_no_literals(&value);
    assert!(error, "{tool}: {value}");
    assert_eq!(value["error"]["code"], "not_found");
    assert_eq!(value["error"]["message"], format!("No connection named '{CONNECTION}'"));
}

#[tokio::test]
async fn query_alias_reassignment_hides_the_reply() {
    assert_alias_reassignment("query").await;
}

#[tokio::test]
async fn live_alias_reassignment_hides_the_reply() {
    assert_alias_reassignment("live").await;
}

#[tokio::test]
async fn blocking_alias_reassignment_hides_the_reply() {
    assert_alias_reassignment("blocking").await;
}

#[tokio::test]
async fn removing_the_original_connection_hides_all_three_in_flight_responses() {
    for tool in ["query", "live", "blocking"] {
        let (error, value) = paused_read(tool, "removed", AgentAccess::Query, Options::default(), |ws| {
            ws.connections().remove(CONNECTION).unwrap().report_retirement.unwrap();
            ws.connections().rename("replay-hidden", CONNECTION).unwrap();
            ws.set_agent_access(CONNECTION, AgentAccess::Query).unwrap();
        })
        .await;
        assert!(error, "{tool}");
        assert_eq!(value["error"]["code"], "not_found");
        assert_no_literals(&value);
    }
}

#[tokio::test]
async fn renaming_the_original_outside_the_allowlist_hides_its_in_flight_response() {
    for tool in ["query", "live", "blocking"] {
        let options = Options { connections: vec![CONNECTION.into()], ..Default::default() };
        let (error, value) = paused_read(tool, "allowlisted", AgentAccess::Query, options, |ws| {
            ws.connections().rename(CONNECTION, "outside").unwrap();
            ws.connections().rename("replay-hidden", CONNECTION).unwrap();
            ws.set_agent_access(CONNECTION, AgentAccess::Query).unwrap();
        })
        .await;
        assert!(error, "{tool}");
        assert_eq!(value["error"]["code"], "not_found");
        assert_no_literals(&value);
    }
}

#[tokio::test]
async fn identity_ambiguity_refuses_before_reading_any_source() {
    for tool in ["query", "live", "blocking"] {
        let ((error, value), reached) = gated_read(
            tool,
            "duplicate-id",
            Options::default(),
            ReadPause::Shutdown,
            |ws| {
                ws.set_agent_access("replay-hidden", AgentAccess::Query).unwrap();
                let path = ws.paths().connections_file();
                let text = std::fs::read_to_string(&path).unwrap();
                let other = format!("id = {:?}", ws.connections().id("replay-hidden").unwrap());
                let duplicate = format!("id = {:?}", ws.connections().id(CONNECTION).unwrap());
                assert_eq!(text.matches(&other).count(), 1);
                // Bypass the checked store API to reproduce a malformed file on disk.
                std::fs::write(path, text.replacen(&other, &duplicate, 1)).unwrap();
            },
            |_| {},
        )
        .await;
        assert!(!reached, "{tool} read from a source with two owners for its ID");
        assert!(error, "{tool}");
        assert_eq!(
            value["error"],
            json!(culprit_model::error::Error::internal(culprit_model::t!("mcp.error.store_unavailable")))
        );
        assert_no_literals(&value);
    }
}

#[tokio::test]
async fn identity_refusals_hide_whether_the_old_alias_was_reassigned_during_live_collection() {
    for tool in ["live", "blocking"] {
        let mut refusals = Vec::new();
        for occupied in [false, true] {
            let (response, reached) = gated_read(
                tool,
                "moved-during-read",
                Options::default(),
                ReadPause::Provider,
                |_| {},
                move |ws| {
                    ws.connections().rename(CONNECTION, "original-source").unwrap();
                    if occupied {
                        ws.connections().rename("replay-hidden", CONNECTION).unwrap();
                    }
                },
            )
            .await;
            assert!(reached && response.0);
            refusals.push(response);
        }
        assert_eq!(refusals[0], refusals[1], "{tool}");
    }
}

const HYPOTHETICAL_INDEXES: [&str; 2] = [
    "CREATE INDEX by_total\n  ON shop.orders (total) WHERE label = N'private-index-canary'",
    "CREATE INDEX  by_status ON shop.orders (status) WHERE code = 99412",
];
const MASKED_HYPOTHETICAL_INDEXES: [&str; 2] = [
    "CREATE INDEX by_total\n  ON shop.orders (total) WHERE label = '?'",
    "CREATE INDEX  by_status ON shop.orders (status) WHERE code = ?",
];

#[tokio::test]
async fn audit_keeps_hypothetical_statements_and_primary_sql_for_approved_and_denied_calls() {
    let denied: culprit_workspace::ProviderFactory = Arc::new(|_, _| {
        Err(culprit_model::error::Error::new(culprit_model::error::ErrorCode::PermissionDenied, "replay denied"))
    });
    for (tag, factory, outcome) in
        [("index-allowed", None, AuditOutcome::Ok), ("index-denied", Some(denied), AuditOutcome::Denied)]
    {
        let f = fixture_with_factory(tag, factory);
        let (error, value) = call(
            &server(&f, Options::default()),
            "explain",
            json!({"connection":"replay-demo","sql":SQL,"with_indexes":HYPOTHETICAL_INDEXES}),
        )
        .await;
        assert_eq!(error, outcome == AuditOutcome::Denied, "{value}");
        let rows = f.ws.audit_log(10).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].outcome, outcome);
        assert_eq!(rows[0].sql.as_deref(), Some(MASKED));
        assert_eq!(rows[0].sql_len, Some(SQL.len()));
        assert_eq!(rows[0].with_indexes.as_ref().unwrap(), &MASKED_HYPOTHETICAL_INDEXES);
        let raw_file = std::fs::read_to_string(f.ws.paths().data.join("audit.jsonl")).unwrap();
        for canary in ["private-order", "84621", "private-index-canary", "99412", "unrelated-canary"] {
            assert!(!raw_file.contains(canary), "audit.jsonl leaked {canary}");
        }
    }
}

#[tokio::test]
async fn an_unknown_explain_field_refuses_the_call_without_auditing_any_arguments() {
    let f = fixture("index-undeclared-field");
    let (failed, result) = call(
        &server(&f, Options::default()), "explain",
        json!({"connection":CONNECTION,"sql":SQL,"with_indexes":HYPOTHETICAL_INDEXES,"unused_secret":"unrelated-canary"}),
    ).await;
    assert!(failed);
    assert_eq!(result["error"]["code"], "invalid_input");
    assert!(!result.to_string().contains("unrelated-canary"));
    let rows = f.ws.audit_log(10).unwrap();
    assert_eq!(rows.len(), 1);
    let entry = &rows[0];
    assert_eq!(entry.tool, "explain");
    assert_eq!(entry.outcome, AuditOutcome::Error);
    assert!(entry.connection.is_none() && entry.sql.is_none() && entry.with_indexes.is_none());
    assert!(!serde_json::to_string(entry).unwrap().contains("unrelated-canary"));
}

#[tokio::test]
async fn audit_omits_indexes_for_ordinary_explains_and_empty_lists() {
    let f = fixture("audit-empty-indexes");
    let s = server(&f, Options::default());
    for args in
        [json!({"connection":CONNECTION,"sql":SQL}), json!({"connection":CONNECTION,"sql":SQL,"with_indexes":[]})]
    {
        success(&s, "explain", args).await;
    }
    let entries = f.ws.audit_log(10).unwrap();
    assert_eq!(entries.len(), 2);
    for entry in entries {
        assert_eq!(entry.sql.as_deref(), Some(MASKED));
        assert_eq!(entry.sql_len, Some(SQL.len()));
        assert!(serde_json::to_value(entry).unwrap().get("with_indexes").is_none());
    }
    let raw_file = std::fs::read_to_string(f.ws.paths().data.join("audit.jsonl")).unwrap();
    for canary in ["private-order", "84621"] {
        assert!(!raw_file.contains(canary), "audit.jsonl leaked {canary}");
    }
}

#[test]
fn audit_row_without_hypothetical_indexes_keeps_its_original_bytes() {
    let encoded = r#"{"ts":"2026-10-11T12:00:00Z","client":"client","tool":"explain","connection":"shop","outcome":"ok","duration_ms":1.0,"sql":"SELECT 1"}"#;
    let row: culprit_workspace::AuditEntry = serde_json::from_str(encoded).unwrap();
    assert_eq!(serde_json::to_string(&row).unwrap(), encoded);
}

#[tokio::test]
async fn verify_never_signs_unknown_caller_ids_on_stats() {
    let f = fixture("verify-no-signing-oracle");
    let s = server(&f, Options::default());

    // Capture a real raw identity-bearing finding ID under Query, then verify at Stats that probing it
    // answers identically to an unknown ID and never discloses its workspace token.
    f.ws.set_agent_access(CONNECTION, AgentAccess::Query).unwrap();
    let granted_list = success(&s, "findings", json!({ "connection": CONNECTION, "limit": 100 })).await;
    let raw_real_id = granted_list["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find_map(|entry| {
            let id = entry["id"].as_str()?;
            id.starts_with("missing-index:").then(|| id.to_owned())
        })
        .expect("mssql-demo fixture has a missing-index table finding");

    f.ws.set_agent_access(CONNECTION, AgentAccess::Stats).unwrap();
    let list = success(&s, "findings", json!({ "connection": CONNECTION, "limit": 100 })).await;
    let real_id = list["findings"][0]["id"].as_str().unwrap().to_owned();
    let raw_real_tokenized = list["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find_map(|entry| {
            let id = entry["id"].as_str()?;
            id.starts_with("missing-index:redacted-").then(|| id.to_owned())
        })
        .expect("missing-index finding must be tokenized on Stats");
    assert_ne!(real_id, raw_real_tokenized, "real_id should be distinct from raw_real_id so token absence is asserted");

    let forged_token = format!("missing-index:redacted-{}", "0".repeat(64));
    let probes = [raw_real_id.as_str(), "x:public.orders", "x:public.customers", forged_token.as_str()];
    let body = success(
        &s,
        "verify",
        json!({
            "connection": CONNECTION,
            "finding_ids": [real_id, probes[0], probes[1], probes[2], probes[3]],
        }),
    )
    .await;

    let findings = body["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 5, "{body}");
    assert_eq!(findings[0]["id"], real_id);
    assert_eq!(findings[0]["status"], "still-present");

    let masker = f.ws.agent_read(CONNECTION).unwrap().identity_masker().unwrap();
    let orders_token = masker.mask(culprit_model::SensitiveKind::NativeIdentity, "public.orders");
    let customers_token = masker.mask(culprit_model::SensitiveKind::NativeIdentity, "public.customers");
    let raw_reply = body.to_string();
    assert!(!raw_reply.contains(&raw_real_id), "verify echoed probed real raw id: {body}");
    assert!(!raw_reply.contains(&raw_real_tokenized), "verify disclosed token for probed real raw id: {body}");
    assert!(!raw_reply.contains(&orders_token), "verify signed attacker string public.orders: {body}");
    assert!(!raw_reply.contains(&customers_token), "verify signed attacker string public.customers: {body}");
    assert!(!raw_reply.contains("public.orders"), "verify echoed attacker string public.orders: {body}");
    assert!(!raw_reply.contains("public.customers"), "verify echoed attacker string public.customers: {body}");
    assert!(!raw_reply.contains(&forged_token), "verify echoed forged token: {body}");

    for entry in &findings[1..] {
        assert_eq!(entry["status"], "unknown", "{entry}");
        assert_eq!(entry["id"], "[unknown]", "{entry}");
        assert_eq!(entry["title"], culprit_model::REDACTED_PLACEHOLDER, "{entry}");
        assert!(entry["before"].is_null(), "{entry}");
        assert!(entry["after"].is_null(), "{entry}");
    }

    // Granted callers keep their original unknown-ID echo semantics.
    f.ws.set_agent_access(CONNECTION, AgentAccess::Query).unwrap();
    let granted = success(&s, "verify", json!({ "connection": CONNECTION, "finding_ids": ["x:public.orders"] })).await;
    assert_eq!(granted["findings"][0]["status"], "unknown");
    assert_eq!(granted["findings"][0]["id"], "x:public.orders");
}

#[tokio::test]
async fn rejected_selectors_are_visible_only_to_the_granted_query_owner_and_never_audited() {
    const SELECTOR: &str = "private-selector-7941";
    const PLAN: &str = "private-plan-3598";
    let f = fixture("rejected-selector");
    let s = server(&f, Options::default());
    for access in [AgentAccess::Stats, AgentAccess::Query] {
        f.ws.set_agent_access(CONNECTION, access).unwrap();
        for (tool, args) in [
            ("findings", json!({"connection": CONNECTION, "report_id": SELECTOR})),
            ("finding", json!({"connection": CONNECTION, "id": SELECTOR})),
            ("export_finding", json!({"connection": CONNECTION, "finding_id": SELECTOR})),
            ("query", json!({"connection": CONNECTION, "query_id": SELECTOR})),
            ("schema", json!({"connection": CONNECTION, "table": SELECTOR})),
            ("query_plan", json!({"connection": CONNECTION, "query_id": SELECTOR})),
            ("query_plan", json!({"connection": CONNECTION, "query_id": SELECTOR, "plan_id": PLAN})),
            ("plan_insights", json!({"connection": CONNECTION, "query_id": SELECTOR, "plan_id": PLAN})),
        ] {
            let has_plan = args.get("plan_id").is_some();
            let (failed, body) = call(&s, tool, args).await;
            assert!(failed, "{tool}: {body}");
            assert_eq!(body["error"]["code"], "not_found", "{tool}: {body}");
            let granted = access == AgentAccess::Query;
            let response = body.to_string();
            assert_eq!(response.contains(SELECTOR), granted, "{tool}: {body}");
            assert_eq!(response.contains(PLAN), granted && has_plan, "{tool}: {body}");
            let audit = f.ws.audit_log(1).unwrap().pop().unwrap();
            assert_eq!(audit.tool, tool);
            let row = serde_json::to_string(&audit).unwrap();
            assert!(!row.contains(SELECTOR) && !row.contains(PLAN), "{tool}: {row}");
        }
    }
}

#[tokio::test]
async fn stats_finding_lookup_refuses_raw_identity_bearing_ids_across_finding_export_and_verify() {
    let f = fixture("raw-id-probe-oracle");
    let s = server(&f, Options::default());

    // Read the raw IDs under Query so we have a real identity-bearing finding and an identity-free query finding.
    f.ws.set_agent_access(CONNECTION, AgentAccess::Query).unwrap();
    let granted_list = success(&s, "findings", json!({ "connection": CONNECTION, "limit": 100 })).await;
    let granted_findings = granted_list["findings"].as_array().unwrap();
    let raw_table_id = granted_findings
        .iter()
        .find_map(|entry| {
            let id = entry["id"].as_str()?;
            id.starts_with("missing-index:").then(|| id.to_owned())
        })
        .expect("mssql-demo fixture has a missing-index table finding");
    let query_id = granted_findings
        .iter()
        .find_map(|entry| {
            let id = entry["id"].as_str()?;
            id.starts_with("big-result:").then(|| id.to_owned())
        })
        .expect("mssql-demo fixture has a big-result query finding");

    // Switch to Stats: obtain the tokenized ID from `findings`.
    f.ws.set_agent_access(CONNECTION, AgentAccess::Stats).unwrap();
    let stats_list = success(&s, "findings", json!({ "connection": CONNECTION, "limit": 100 })).await;
    let tokenized_table_id = stats_list["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find_map(|entry| {
            let id = entry["id"].as_str()?;
            id.starts_with("missing-index:redacted-").then(|| id.to_owned())
        })
        .expect("missing-index finding must be tokenized on Stats");
    assert_ne!(tokenized_table_id, raw_table_id);

    // Probing with the raw identity-bearing ID MUST NOT match on `finding`, `export_finding`, or `verify`.
    let (failed, body) = call(&s, "finding", json!({ "connection": CONNECTION, "id": &raw_table_id })).await;
    assert!(failed, "finding must refuse raw identity-bearing ID on Stats: {body}");
    assert_eq!(body["error"]["code"], "not_found");
    assert!(!body.to_string().contains(&tokenized_table_id));
    assert!(!body.to_string().contains(&raw_table_id));

    let (failed, body) =
        call(&s, "export_finding", json!({ "connection": CONNECTION, "finding_id": &raw_table_id })).await;
    assert!(failed, "export_finding must refuse raw identity-bearing ID on Stats: {body}");
    assert_eq!(body["error"]["code"], "not_found");
    assert!(!body.to_string().contains(&tokenized_table_id));
    assert!(!body.to_string().contains(&raw_table_id));

    let verified =
        success(&s, "verify", json!({ "connection": CONNECTION, "finding_ids": [&raw_table_id, &tokenized_table_id] }))
            .await;
    let verified_findings = verified["findings"].as_array().unwrap();
    assert_eq!(verified_findings.len(), 2, "{verified}");
    assert_eq!(verified_findings[0]["status"], "unknown", "raw ID probe must not resolve on verify: {verified}");
    assert_eq!(verified_findings[0]["id"], "[unknown]");
    assert_eq!(verified_findings[1]["status"], "still-present", "tokenized ID must still verify: {verified}");
    assert_eq!(verified_findings[1]["id"], tokenized_table_id);

    // Positive controls: tokenized table ID and identity-free query ID still work on Stats; raw ID works on Query.
    let detail = success(&s, "finding", json!({ "connection": CONNECTION, "id": &tokenized_table_id })).await;
    assert_eq!(detail["finding"]["id"], tokenized_table_id);
    let query_detail = success(&s, "finding", json!({ "connection": CONNECTION, "id": &query_id })).await;
    assert_eq!(query_detail["finding"]["id"], query_id);

    f.ws.set_agent_access(CONNECTION, AgentAccess::Query).unwrap();
    let granted_detail = success(&s, "finding", json!({ "connection": CONNECTION, "id": &raw_table_id })).await;
    assert_eq!(granted_detail["finding"]["id"], raw_table_id);
}

const SWEEP_SAMPLE_XEL: &[u8] =
    include_bytes!("../../../engines/mssql/portable/src/plan/test_support/mssql-events.sample.xel");

fn sweep_base64_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut encoded = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        encoded.push(ALPHABET[(b0 >> 2) as usize] as char);
        encoded.push(ALPHABET[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        encoded.push(if chunk.len() > 1 { ALPHABET[(((b1 & 0x0F) << 2) | (b2 >> 6)) as usize] as char } else { '=' });
        encoded.push(if chunk.len() > 2 { ALPHABET[(b2 & 0x3F) as usize] as char } else { '=' });
    }
    encoded
}

struct SweepCloudMetrics {
    resource: String,
    tier: Option<String>,
    summary: String,
    notes: Vec<String>,
}

#[async_trait]
impl culprit_cloud::MetricsProvider for SweepCloudMetrics {
    fn name(&self) -> &str {
        "sweep-cloud-metrics"
    }
    fn recognizes(&self, _: &culprit_cloud::CloudConnection) -> bool {
        true
    }
    async fn resolve(&self, _: &culprit_cloud::CloudConnection) -> Result<Value> {
        Ok(Value::Null)
    }
    async fn read(&self, _: &Value, start: f64, end: f64) -> Result<culprit_model::cloud::CloudSignals> {
        let iso = |t: f64| chrono::DateTime::from_timestamp(t as i64, 0).unwrap().to_rfc3339();
        Ok(culprit_model::cloud::CloudSignals {
            provider: culprit_model::cloud::CloudProvider::Azure,
            service: "azure-sql".into(),
            resource: self.resource.clone(),
            tier: self.tier.clone(),
            start: iso(start),
            end: iso(end),
            period_seconds: 60,
            summary: self.summary.clone(),
            series: vec![],
            episodes: vec![],
            notes: self.notes.clone(),
            fetched_at: iso(end),
        })
    }
}

struct SweepWarehouse {
    selector: culprit_protocol::PublishedResourceSelector,
    resources: culprit_core::PublishedResources,
    incident: culprit_core::IncidentReadReport,
    fleet: culprit_protocol::WarehouseFleetReport,
    ref_a: culprit_protocol::DiagnosticEvidenceRef,
    ref_b: culprit_protocol::DiagnosticEvidenceRef,
    plan_a: Plan,
    plan_b: Plan,
}

impl SweepWarehouse {
    fn new(plan_canary: &str) -> Self {
        use culprit_core::telemetry::{SnapshotDataset, TelemetryCollection};
        use culprit_core::{
            DerivedIncident, DerivedIncidentQuery, IncidentReadReport, PublishedDatabaseResource, PublishedResources,
        };
        use culprit_model::{
            coverage::StateSourceCoverage,
            plan::{DefinitionPayload, digest},
            time::SourceContinuity,
        };
        use culprit_model::{
            derived_diagnosis::{DerivedAttributionStatus, DerivedDisplayContext},
            plan::NodeKind,
        };
        use culprit_protocol::{
            IncidentDatabaseSelector, IncidentReadGap, PublishedResourceCoverage, PublishedResourceGap,
            PublishedResourcePosition, PublishedResourceTime, WarehouseFleetFreshness, WarehouseFleetReport,
            WarehouseFleetRequest, WarehouseFleetRowFacts, WarehouseFleetSummary,
            reports::incident_history_report::IncidentHistoryReport,
        };
        let db = culprit_model::identity::DatabaseIdentity::server(
            culprit_portable_roster::engine_ids::MSSQL,
            "ExactDB",
            "fixture.invalid",
            14333,
            None,
        );
        let selector = culprit_protocol::PublishedResourceSelector {
            namespace_id: digest(b"sweep controlled archive namespace"),
            database: IncidentDatabaseSelector::from_route(&db).unwrap(),
        };
        let resources = PublishedResources {
            as_of: "2020-01-01T13:00:00Z".into(),
            window: None,
            resources: vec![PublishedDatabaseResource {
                position: PublishedResourcePosition {
                    resource_id: digest(b"sweep-resource"),
                    source_id: digest(b"sweep-source"),
                    range_id: digest(b"sweep-range"),
                },
                logical_source_id: digest(b"sweep-logical-source"),
                selector: selector.clone(),
                engine: culprit_portable_roster::engine_ids::MSSQL,
                database_name: "ExactDB".into(),
                connection_alias: None,
                source_name: "Original counters".into(),
                collection: TelemetryCollection::Snapshot(SnapshotDataset::Operational),
                continuity: SourceContinuity::Unverified,
                collected_from: "2020-01-01T12:00:00Z".into(),
                collected_until: "2020-01-01T12:00:01Z".into(),
                native_time: PublishedResourceTime::Unknown,
                coverage: PublishedResourceCoverage::Snapshot {
                    sources: vec![StateSourceCoverage::observed("original-counter".into(), 1, false)],
                },
            }],
            next: None,
            discovery_complete: false,
            gaps: vec![PublishedResourceGap::MoreCandidates],
            candidate_rows: 1,
            archive_work: Default::default(),
            recovery_metadata_reads: 1,
        };
        let sample: Value = serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/incident-history.sample.json"
        )))
        .unwrap();
        let mut history: IncidentHistoryReport = serde_json::from_value(sample["ongoing"].clone()).unwrap();
        let resolved: IncidentHistoryReport = serde_json::from_value(sample["resolved"].clone()).unwrap();
        history.entries.extend(resolved.entries);
        let mut entry = history.entries[0].clone();
        let ref_a =
            entry.original.clone().or_else(|| entry.evidence.iter().find_map(|row| row.reference.clone())).unwrap();
        entry.original = Some(ref_a.clone());
        let mut ref_b = ref_a.clone();
        ref_b.manifest_sha256 = "b".repeat(64);
        let mssql_grammar = culprit_portable_roster::builtin_roster()
            .require(&culprit_portable_roster::engine_ids::MSSQL)
            .unwrap()
            .grammar();
        let query = DerivedIncidentQuery {
            causal_role: None,
            identity: None,
            sql: DefinitionPayload::sql_with_grammar("SELECT name FROM dbo.orders", mssql_grammar),
            caller: None,
            evidence: vec![ref_a.clone()],
        };
        let messages: culprit_protocol::derived_diagnosis::messages::DerivedIncidentMessages = serde_json::from_str(
            include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/incident-history.sample.messages.json")),
        )
        .unwrap();
        let incident = IncidentReadReport {
            database: selector.database.clone(),
            from: "2020-01-01T11:55:00Z".into(),
            until: "2020-01-01T12:05:00Z".into(),
            recorded_before: "2020-01-01T13:00:00Z".into(),
            discovery_complete: false,
            incidents: vec![DerivedIncident {
                analysis_id: digest(b"sweep formatter analysis"),
                database: Some(selector.database.clone()),
                display: DerivedDisplayContext {
                    connection_alias: "saved-route".into(),
                    environment: None,
                    database_name: None,
                },
                entry,
                original_interval: None,
                revision_reference: ref_a.clone(),
                victim_summary: messages.victim_summary.render(),
                affected_queries: vec![query.clone()],
                culprit_queries: vec![],
                candidate_queries: vec![query],
                attribution_status: DerivedAttributionStatus::CandidatesOnly,
                mechanism: None,
                developer_action: messages.developer_action.render(),
                verification: messages.verification.render(),
                caller: None,
                messages,
            }],
            analyses: vec![],
            history,
            relationships: vec![],
            gaps: vec![IncidentReadGap::CandidateLimit],
            archive_work: Default::default(),
            candidate_rows: 1,
        };
        let fleet = WarehouseFleetReport {
            request: WarehouseFleetRequest { as_of: "2026-11-25T12:05:00Z".into(), ..Default::default() },
            summary: WarehouseFleetSummary {
                evaluated_resources: 1,
                attention_resources: 1,
                active_incidents: 1,
                high_finding_resources: 1,
                regression_resources: 1,
                stale_or_partial_resources: 0,
            },
            rows: vec![
                WarehouseFleetRowFacts {
                    resource_id: digest(b"sweep-fleet-r1"),
                    selector: selector.clone(),
                    engine: culprit_portable_roster::engine_ids::MSSQL,
                    database_name: "ExactDB".into(),
                    connection_alias: Some("orders-prod".into()),
                    environment: Some("production".into()),
                    shared_group: None,
                    freshness: WarehouseFleetFreshness::Observed,
                    latest_collected_from: "2026-11-25T12:00:00Z".into(),
                    latest_collected_until: "2026-11-25T12:01:00Z".into(),
                    latest_observed_from: Some("2026-11-25T11:55:00Z".into()),
                    latest_observed_until: Some("2026-11-25T12:00:00Z".into()),
                    active_incidents: 1,
                    uncertain_incidents: 0,
                    high_findings: 2,
                    actionable_findings: 3,
                    recent_regressions: 1,
                    recent_changes: 2,
                    input_read_complete: true,
                    limitations: vec![],
                    telemetry: None,
                }
                .into_row(),
            ],
            next: None,
            discovery_complete: true,
            gaps: vec![],
            candidate_rows: 1,
            archive_work: Default::default(),
            qualifications: vec![],
            collector_targets: None,
        };
        let demo = report();
        let mut plan_a = demo.snapshot.workload.unwrap().queries.into_iter().find_map(|q| q.plan).unwrap();
        plan_a
            .edit_portable(|plan_fields| {
                plan_fields.root.kind = NodeKind::Seek;
                plan_fields.root.op = "Index Seek".into();
                plan_fields.root.object = Some("dbo.Orders".into());
                plan_fields.root.predicate = Some(format!("[dbo].[Orders].[Email] = '{plan_canary}'"));
                plan_fields.root.subtree_cost = 0.5;
                plan_fields.root.self_cost = 0.5;
                plan_fields.root.est_rows = 10.0;
                plan_fields.total_cost = 0.5;
                Ok(())
            })
            .unwrap();
        let mut plan_b = plan_a.clone();
        plan_b
            .edit_portable(|plan_fields| {
                plan_fields.root.kind = NodeKind::Scan;
                plan_fields.root.op = "Clustered Index Scan".into();
                plan_fields.root.predicate =
                    Some(format!("CONVERT_IMPLICIT(nvarchar(50), [CustomerCode], 0) = '{plan_canary}'"));
                plan_fields.root.subtree_cost = 48.0;
                plan_fields.root.self_cost = 48.0;
                plan_fields.root.est_rows = 250_000.0;
                plan_fields.total_cost = 48.0;
                Ok(())
            })
            .unwrap();
        Self { selector, resources, incident, fleet, ref_a, ref_b, plan_a, plan_b }
    }
}

impl culprit_workspace::WarehouseFleetReader for SweepWarehouse {
    fn fleet<'a>(
        &'a self,
        request: &'a culprit_protocol::WarehouseFleetRequest,
        _: &'a tokio_util::sync::CancellationToken,
    ) -> culprit_workspace::WarehouseFleetTask<'a> {
        let mut out = self.fleet.clone();
        out.request = request.clone();
        Box::pin(async move { Ok(out) })
    }
}

impl culprit_workspace::WarehouseIncidentReader<culprit_workspace::BuiltinWarehouseReplies> for SweepWarehouse {
    fn resources<'a>(
        &'a self,
        _: &'a culprit_protocol::PublishedResourceRequest,
        _: &'a tokio_util::sync::CancellationToken,
    ) -> culprit_workspace::WarehouseResourcesTask<'a> {
        let out = self.resources.clone();
        Box::pin(async move { Ok(out) })
    }
    fn window<'a>(
        &'a self,
        query: &'a culprit_protocol::WarehouseWindowQuery,
        _: &'a tokio_util::sync::CancellationToken,
    ) -> culprit_workspace::WarehouseWindowTask<'a> {
        let out = culprit_core::WarehouseWindowReport {
            request: query.clone(),
            discovery_complete: false,
            originals: vec![],
            workload: culprit_core::WindowWorkload::NotRequested,
            next: None,
            incidents: self.incident.clone(),
            incident_limitations: vec![],
            published: vec![],
            gaps: vec![culprit_protocol::WarehouseWindowGap::MorePublishedAnalyses],
            archive_work: self.incident.archive_work.clone(),
            qualifications: vec![culprit_model::t!("window.reader.more")],
            telemetry: None,
        };
        Box::pin(async move { Ok(out) })
    }
    fn incident<'a>(
        &'a self,
        _: &'a culprit_protocol::PublishedResourceSelector,
        _: &'a str,
        _: &'a tokio_util::sync::CancellationToken,
    ) -> culprit_workspace::WarehouseIncidentTask<'a> {
        let out = self.incident.clone();
        Box::pin(async move { Ok(out) })
    }
    fn artifacts<'a>(
        &'a self,
        query: &'a culprit_protocol::WarehouseArtifactQuery,
        _: &'a tokio_util::sync::CancellationToken,
    ) -> culprit_workspace::WarehouseArtifactsTask<'a> {
        use culprit_model::plan::{DefinitionPayload, REDACTION_VERSION, digest};
        use culprit_protocol::DefinitionContentKind;
        const SHOWPLAN: &str = "<ShowPlanXML/>";
        use culprit_core::{WarehouseArtifactRecord, WarehouseArtifactReport, WarehouseDefinitionArtifact};
        use culprit_protocol::{
            WarehouseArtifactGap, WarehouseArtifactScope, WarehouseArtifactText, WarehouseArtifactTextRead,
            WindowNativeClock,
        };
        let out = match query.text {
            WarehouseArtifactTextRead::Complete => {
                let requested = query.references.first().cloned().unwrap_or_else(|| self.ref_a.clone());
                let plan = if requested == self.ref_a { self.plan_a.clone() } else { self.plan_b.clone() };
                let payload = DefinitionPayload::from_redacted_text(SHOWPLAN.into());
                WarehouseArtifactReport {
                    query: query.clone(),
                    records: vec![WarehouseArtifactRecord {
                        reference: requested,
                        engine: culprit_portable_roster::engine_ids::MSSQL,
                        scope: WarehouseArtifactScope::Database {
                            database: self.selector.database.clone(),
                            label: "ExactDB".into(),
                        },
                        source: "mssql.query-store".into(),
                        native_clock: WindowNativeClock::Unknown,
                        collected_from: "2026-11-25T11:00:00Z".into(),
                        collected_until: "2026-11-25T12:00:00Z".into(),
                        artifacts: vec![WarehouseDefinitionArtifact {
                            location: "/plan".into(),
                            kind: DefinitionContentKind::Plan,
                            label: "Execution plan".into(),
                            payload: WarehouseArtifactText::Complete { payload },
                            matches_requested_sql: false,
                            plan: Some(Box::new(plan)),
                            limitations: vec![],
                        }],
                        linked_from: vec![],
                    }],
                    gaps: vec![],
                    qualifications: vec!["original scope".into()],
                    archive_work: self.incident.archive_work.clone(),
                }
            }
            WarehouseArtifactTextRead::Inventory { .. } => {
                let requested = query.references.first().cloned().unwrap_or_else(|| self.ref_a.clone());
                WarehouseArtifactReport {
                    query: query.clone(),
                    records: vec![WarehouseArtifactRecord {
                        reference: requested,
                        engine: culprit_portable_roster::engine_ids::MSSQL,
                        scope: WarehouseArtifactScope::Database {
                            database: self.selector.database.clone(),
                            label: "ExactDB".into(),
                        },
                        source: "mssql.query-store".into(),
                        native_clock: WindowNativeClock::Unknown,
                        collected_from: "2026-11-25T11:00:00Z".into(),
                        collected_until: "2026-11-25T12:00:00Z".into(),
                        artifacts: vec![WarehouseDefinitionArtifact {
                            location: "/plan".into(),
                            kind: DefinitionContentKind::Plan,
                            label: "Execution plan".into(),
                            payload: WarehouseArtifactText::Metadata {
                                sha256: digest(SHOWPLAN.as_bytes()),
                                redaction_version: REDACTION_VERSION,
                                bytes: SHOWPLAN.len() as u64,
                                characters: u32::try_from(SHOWPLAN.chars().count()).unwrap(),
                                next: None,
                            },
                            matches_requested_sql: false,
                            plan: None,
                            limitations: vec![],
                        }],
                        linked_from: vec![],
                    }],
                    gaps: vec![],
                    qualifications: vec![culprit_model::t!("artifact.reader.partial")],
                    archive_work: self.incident.archive_work.clone(),
                }
            }
            _ => WarehouseArtifactReport {
                query: query.clone(),
                records: vec![],
                gaps: vec![WarehouseArtifactGap::NoDefinitionPayload {
                    reference: Box::new(query.references[0].clone()),
                }],
                qualifications: vec![culprit_model::t!("artifact.reader.partial")],
                archive_work: self.incident.archive_work.clone(),
            },
        };
        Box::pin(async move { Ok(out) })
    }
}

async fn sweep_mssql_local_capture(
    ws: &Workspace,
    connection: &str,
    database_canary: &str,
    login_canary: &str,
    host_canary: &str,
    app_canary: &str,
) -> (
    culprit_native_collector::collector::analytical::test_support::LocalCaptureFixture,
    Arc<dyn culprit_workspace::LocalCaptureReader>,
) {
    use culprit_core::telemetry::TelemetryRecord;
    use culprit_model::plan::{ActivityClient, DefinitionPayload};
    use culprit_native_collector::collector::{
        analytical::test_support::LocalCaptureFixture,
        outbox::{CaptureRoute, CompletedCaptureBudget},
    };
    use culprit_protocol::SourceShutdown;
    use culprit_workspace::OutboxCaptureReader;
    use culprit_workspace::fixture_admission::{
        cases::MssqlMetadataQueueCase, recorded::mssql_metadata_queue_evidence,
    };

    let (mut source, mut rows) = mssql_metadata_queue_evidence(MssqlMetadataQueueCase::RunningHolder);
    // A request-database actor has to name the capture's database. Retarget the source and the focus
    // together so the planted name still exports, then put client and statement canaries on gate and holder.
    if let culprit_protocol::CollectionTarget::Database(identity) = &mut source.target {
        identity.database = database_canary.to_owned();
    }
    if let culprit_core::telemetry::SourceObservation::Activity {
        header: Some(culprit_core::telemetry::ActivityCaptureHeader::FocusedBlocking { result }),
        ..
    } = &mut source.observation
    {
        if let culprit_protocol::CollectionTarget::Database(identity) = &mut result.focus.target {
            identity.database = database_canary.to_owned();
        }
        result.focus.original.database = Some(database_canary.to_owned());
    }
    for row in &mut rows {
        let TelemetryRecord::Activity(obs) = row else { continue };
        obs.database = Some(database_canary.to_owned());
    }
    for row in rows.iter_mut().skip(1) {
        let TelemetryRecord::Activity(obs) = row else { continue };
        obs.client = Some(ActivityClient {
            application: Some(app_canary.into()),
            user: Some(login_canary.into()),
            host: Some(host_canary.into()),
        });
        obs.statement =
            DefinitionPayload::from_redacted_text(format!("SELECT id FROM shop.orders WHERE login = '{login_canary}'"));
    }
    let admitted = ws.agent_read(connection).unwrap();
    let saved = admitted.local_capture_route();
    let route = CaptureRoute { id: saved.id, generation: saved.generation };
    let capture_fixture = LocalCaptureFixture::with_shutdown_on(source, rows, SourceShutdown::Quiescent, route).await;
    assert_eq!(
        capture_fixture.manifest.status,
        culprit_protocol::CollectionStatus::Complete,
        "planted blocking capture must be a finished original: integrity={}, queries={:?}, plans={:?}, unavailable={}",
        capture_fixture.manifest.references.integrity_complete,
        capture_fixture.manifest.references.queries,
        capture_fixture.manifest.references.plans,
        capture_fixture.manifest.references.unavailable_payloads
    );
    drop(admitted);
    let reader: Arc<dyn culprit_workspace::LocalCaptureReader> = Arc::new(
        OutboxCaptureReader::delivery(
            capture_fixture.outbox.as_ref().unwrap().delivery(),
            CompletedCaptureBudget::default(),
            Arc::new(culprit_portable_roster::builtin_roster()),
        )
        .unwrap(),
    );
    (capture_fixture, reader)
}

#[tokio::test]
async fn every_mcp_tool_on_stats_never_computes_workspace_token_from_caller_input() {
    const CANARY: &str = "canary_caller_secret_table_9182";
    const PG_CONN: &str = "sweep-pg";

    let base = Arc::new(report());
    let factory: culprit_workspace::ProviderFactory =
        Arc::new(move |_, _| Ok(Box::new(CanarySweepProvider { inner: Replay { report: base.clone() } })));
    let cloud = Arc::new(SweepCloudMetrics {
        resource: "fixture-resource".into(),
        tier: None,
        summary: "fixture cloud summary".into(),
        notes: vec![],
    });
    let f = fixture_configured("mcp-tool-no-caller-token-sweep", Some(factory), |ws| {
        ws.with_cloud_metrics_provider(cloud.clone())
    });
    f.ws.connections()
        .add(NewConnection {
            name: PG_CONN.into(),
            input: "postgresql://localhost/demo".into(),
            engine: Some(culprit_portable_roster::engine_ids::POSTGRES),
            auth: Some(AuthKind::NONE),
            ..Default::default()
        })
        .unwrap();
    let pg_fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/postgres-demo.json");
    let pg_report = f.ws.reports().analyze_file(&pg_fixture).unwrap();
    reports::save_for_connection(&f.ws, PG_CONN, &pg_report).unwrap();
    f.ws.set_agent_access(CONNECTION, AgentAccess::Stats).unwrap();
    f.ws.set_agent_access(PG_CONN, AgentAccess::Stats).unwrap();

    let (_capture_fixture, capture_reader) =
        sweep_mssql_local_capture(&f.ws, CONNECTION, "fixture_db", "fixture_login", "fixture.invalid", "fixture_app")
            .await;
    let warehouse = Arc::new(SweepWarehouse::new("fixture-plan-literal"));
    let delegation =
        Arc::new(culprit_mcp::WarehouseDelegation::read_only(warehouse.clone()).with_fleet(warehouse.clone()));
    let s = server(&f, Options::default()).with_local_captures(capture_reader).with_warehouse(delegation);

    let masker = f.ws.agent_read(CONNECTION).unwrap().identity_masker().unwrap();
    let pg_masker = f.ws.agent_read(PG_CONN).unwrap().identity_masker().unwrap();
    let candidates = [
        CANARY.to_owned(),
        format!("public.{CANARY}"),
        format!("dbo.{CANARY}"),
        format!("idx_{CANARY}"),
        format!("missing-index:{CANARY}"),
        format!("missing-index:public.{CANARY}"),
        format!("sql-lint:blocking-index:public.{CANARY}"),
        format!("deploy {CANARY}"),
        format!("/tmp/{CANARY}.xel"),
    ];
    let mut forbidden_tokens = Vec::new();
    for route in [&masker, &pg_masker] {
        for &kind in culprit_model::SensitiveKind::ALL {
            forbidden_tokens.extend(candidates.iter().map(|value| route.mask(kind, value)));
        }
    }

    let xel_b64 = sweep_base64_encode(SWEEP_SAMPLE_XEL);
    let probes: Vec<(&str, Value, bool)> = vec![
        ("list_connections", json!({}), true),
        ("scan", json!({ "connection": CONNECTION, "window": CANARY }), false),
        ("dashboard", json!({ "connection": CONNECTION, "window": CANARY, "live": false }), false),
        ("findings", json!({ "connection": CONNECTION, "report_id": CANARY }), false),
        ("finding", json!({ "connection": CONNECTION, "id": format!("missing-index:public.{CANARY}") }), false),
        ("top_queries", json!({ "connection": CONNECTION, "report_id": CANARY }), false),
        ("query", json!({ "connection": CONNECTION, "query_id": CANARY }), false),
        ("query_plan", json!({ "connection": CONNECTION, "query_id": CANARY }), false),
        ("plan_insights", json!({ "connection": CONNECTION, "query_id": CANARY }), false),
        (
            "plan_insights",
            json!({ "connection": CONNECTION, "sql": format!("SELECT * FROM public.{CANARY} WHERE id = 1") }),
            true,
        ),
        ("last_actual_plan", json!({ "connection": CONNECTION, "query_id": CANARY }), false),
        ("what_changed", json!({ "connection": CONNECTION, "workload_population": CANARY }), false),
        ("events", json!({ "connection": CONNECTION, "since": CANARY }), false),
        ("cloud_metrics", json!({ "connection": CONNECTION, "since": CANARY }), false),
        ("mark", json!({ "connection": CONNECTION, "text": format!("deploy {CANARY}") }), true),
        (
            "explain",
            json!({ "connection": CONNECTION, "sql": format!("SELECT * FROM public.{CANARY} WHERE id = 1") }),
            true,
        ),
        ("live", json!({ "connection": CANARY }), false),
        ("blocking", json!({ "connection": CANARY }), false),
        ("deadlocks", json!({ "connection": CANARY }), false),
        ("waits", json!({ "connection": CONNECTION, "report_id": CANARY }), false),
        ("waits", json!({ "connection": CONNECTION, "now": true, "seconds": 1 }), true),
        ("query_progress", json!({ "connection": CONNECTION, "session": CANARY }), false),
        ("schema", json!({ "connection": CONNECTION, "table": format!("public.{CANARY}") }), false),
        ("index_advice", json!({ "connection": CANARY }), false),
        (
            "verify",
            json!({ "connection": CONNECTION, "finding_ids": [format!("missing-index:public.{CANARY}"), format!("x:{CANARY}")] }),
            true,
        ),
        (
            "export_finding",
            json!({ "connection": CONNECTION, "finding_id": format!("missing-index:public.{CANARY}") }),
            false,
        ),
        (
            "lint_sql",
            json!({ "connection": PG_CONN, "sql": format!("CREATE INDEX idx_{CANARY} ON public.orders (id);") }),
            true,
        ),
        ("drift", json!({ "a": CONNECTION, "b": CANARY }), false),
        ("run_query", json!({ "connection": CONNECTION, "sql": format!("SELECT * FROM public.{CANARY}") }), false),
        (
            "window",
            json!({
                "resource": warehouse.selector,
                "from": "2020-01-01T11:00:00Z",
                "until": "2020-01-01T13:00:00Z",
                "as_of": "2020-01-01T14:00:00Z",
            }),
            true,
        ),
        (
            "artifacts",
            json!({
                "resource": warehouse.selector,
                "references": [&warehouse.ref_a],
                "full_payloads": true,
            }),
            true,
        ),
        ("incident", json!({ "resource": warehouse.selector, "around": "2020-01-01T12:00:00Z" }), true),
        ("resources", json!({ "as_of": "2020-01-01T13:00:00Z" }), true),
        ("fleet_attention", json!({ "as_of": "2026-11-25T12:05:00Z" }), true),
        ("warehouse_plan_insights", json!({ "resource": warehouse.selector, "reference": &warehouse.ref_b }), true),
        (
            "warehouse_plan_compare",
            json!({
                "resource": warehouse.selector,
                "plan_a": &warehouse.ref_a,
                "plan_b": &warehouse.ref_b,
                "label_a": CANARY,
                "label_b": format!("public.{CANARY}"),
            }),
            true,
        ),
        (
            "analyze_capture",
            json!({ "connection": CONNECTION, "observation_id": CANARY, "analysis": "blocking" }),
            false,
        ),
        (
            "analyze_event_xml",
            json!({
                "xml": format!(
                    "<events><event name=\"attention\" package=\"sqlserver\" timestamp=\"2020-01-01T12:00:00Z\"><action name=\"sql_text\" package=\"sqlserver\"><value>SELECT '{CANARY}'</value></action></event></events>"
                )
            }),
            true,
        ),
        ("analyze_event_xel", json!({ "xel_base64": xel_b64 }), true),
    ];

    let mut seen = std::collections::BTreeSet::new();
    for (tool, args, must_succeed) in &probes {
        seen.insert((*tool).to_owned());
        let (failed, body) = call(&s, tool, args.clone()).await;
        if *must_succeed {
            assert!(!failed, "tool `{tool}` probe must reach handler and succeed: {body}");
        }
        if *tool == "lint_sql" {
            assert!(body["total"].as_u64().unwrap_or(0) >= 1, "expected lint finding for canary SQL: {body}");
        }
        let serialized = body.to_string();
        for token in &forbidden_tokens {
            assert!(
                !serialized.contains(token),
                "tool `{tool}` on Stats returned workspace-keyed token derived from caller input: {body}"
            );
        }
    }
    let registered: std::collections::BTreeSet<String> =
        CulpritMcp::registered_tool_names().into_iter().map(str::to_owned).collect();
    let advertised: std::collections::BTreeSet<String> = s.advertised_tool_names().into_iter().collect();
    assert_eq!(seen, registered, "caller-token sweep must cover the exact set of registered MCP tools");
    assert_eq!(seen, advertised, "caller-token sweep server must advertise every registered MCP tool");
}

struct TypedSubjectVerifyCheck;

impl culprit_core::Check for TypedSubjectVerifyCheck {
    fn info_in(&self, _: culprit_model::CheckEngines<'_>) -> culprit_model::finding::CheckInfo {
        culprit_model::finding::CheckInfo {
            id: culprit_model::CheckId::parse("test.typed-subject").unwrap(),
            title: "Typed subject test".into(),
            category: culprit_model::finding::Category::Configuration,
            engines: vec![culprit_portable_roster::engine_ids::MSSQL],
            requires: vec![],
            description: String::new(),
        }
    }

    fn run_in(
        &self,
        _: &culprit_core::SnapshotDraft,
        _: culprit_model::engine_access::EngineAccess,
        _: culprit_model::engine_access::CheckPlans<'_>,
    ) -> Vec<culprit_core::Finding> {
        let check = culprit_model::CheckId::parse("test.typed-subject").unwrap();
        let make = |id: &str, kind: culprit_model::finding::SubjectKind, name: &str| {
            culprit_core::Finding::from(culprit_model::finding::Finding {
                id: culprit_model::FindingId::parse(id).unwrap(),
                check: check.clone(),
                category: culprit_model::finding::Category::Configuration,
                severity: culprit_model::Severity::Low,
                actionability: Default::default(),
                confidence: culprit_model::finding::Confidence::Medium,
                title: "Typed subject finding".into(),
                summary: "Review subject masking".into(),
                subject: culprit_model::finding::Subject { kind, name: name.into() },
                impact: Default::default(),
                metrics: vec![],
                queries: vec![],
                fix: None,
                verify: vec![],
                verification_basis: Default::default(),
                caveats: vec![],
                last_seen: None,
                inactive: false,
                facts: Default::default(),
            })
        };
        vec![
            make(
                "config:dbo.secret_table_heuristic_trap",
                culprit_model::finding::SubjectKind::Table,
                "dbo.secret_table_heuristic_trap",
            ),
            make("test.typed-subject:bucket-alpha", culprit_model::finding::SubjectKind::Query, "bucket-alpha"),
        ]
    }
}

#[tokio::test]
async fn verify_masks_finding_ids_by_typed_subject_not_check_name_heuristic() {
    let f = fixture_configured("verify-typed-subject", None, |ws| ws.with_check(Arc::new(TypedSubjectVerifyCheck)));
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/mssql-demo.report.json");
    let analyzed = f.ws.reports().analyze_file(&path).unwrap();
    reports::save_for_connection(&f.ws, CONNECTION, &analyzed).unwrap();
    f.ws.set_agent_access(CONNECTION, AgentAccess::Stats).unwrap();

    let s = server(&f, Options::default());
    let body = success(&s, "verify", json!({ "connection": CONNECTION })).await;
    let masker = f.ws.agent_read(CONNECTION).unwrap().identity_masker().unwrap();
    let expected_table_id = format!(
        "config:{}",
        masker.mask(culprit_model::SensitiveKind::NativeIdentity, "dbo.secret_table_heuristic_trap")
    );
    let verified_ids: Vec<&str> =
        body["findings"].as_array().unwrap().iter().filter_map(|entry| entry["id"].as_str()).collect();

    assert!(
        verified_ids.contains(&expected_table_id.as_str()),
        "table-subject finding with config: prefix must be tokenized by Subject, not check-name heuristic: {body}"
    );
    assert!(
        !body.to_string().contains("secret_table_heuristic_trap"),
        "verify leaked raw table identity via check-name heuristic skip list: {body}"
    );
    assert!(
        verified_ids.contains(&"test.typed-subject:bucket-alpha"),
        "query-subject finding with unlisted check name must stay unmasked by Subject: {body}"
    );
}

struct CanarySweepProvider {
    inner: Replay,
}

fn deadlock_advice_sql(body: &Value) -> &str {
    body["deadlocks"][1]["fixes"]
        .as_array()
        .unwrap()
        .iter()
        .find_map(|fix| fix["sql"].as_str())
        .expect("recorded database-level deadlock advice")
}

#[async_trait]
impl ProviderReads for CanarySweepProvider {
    fn engine(&self) -> culprit_model::Engine {
        self.inner.engine()
    }
    fn source_shutdown(&self) -> culprit_protocol::SourceShutdown {
        culprit_protocol::SourceShutdown::Quiescent
    }
    async fn probe(&self) -> Result<ServerInfo> {
        self.inner.probe().await
    }
    async fn acquire(&self, name: &str, options: &SnapshotOptions) -> Result<culprit_core::SnapshotAcquisition> {
        self.inner.acquire(name, options).await
    }
    async fn stored_plan(&self, query_id: &str, plan_id: &str) -> Result<Option<Plan>> {
        self.inner.stored_plan(query_id, plan_id).await
    }
    async fn last_actual_plan(
        &self,
        request: &culprit_protocol::RetainedActualPlanRequest,
    ) -> Result<culprit_core::telemetry::RetainedActualPlan> {
        use culprit_core::telemetry::RetainedActualPlan;
        use culprit_model::{
            identity::{NativeIdentity, NativeQueryIdentity, SharedResourceIdentity, SharedResourceKind},
            workload::StatementOrigin,
        };
        use culprit_mssql_portable::reports::statements::CachedStatementIdentity;
        use culprit_protocol::{CollectionTarget, NativeReadContext, SourcePartition};
        request.validate()?;
        let mut plan =
            self.inner.report.snapshot.workload.as_ref().unwrap().queries.iter().find_map(|q| q.plan.clone()).unwrap();
        plan.edit_portable(|plan_fields| {
            plan_fields.kind = culprit_model::plan::PlanKind::Actual;
            plan_fields.root.predicate = Some("[shop].[orders].[login] = 'canary_secret_login_9214'".into());
            Ok(())
        })?;
        let target = request.expected_target.clone().unwrap_or_else(|| {
            let mut db = culprit_model::identity::DatabaseIdentity::server(
                culprit_portable_roster::engine_ids::MSSQL,
                "canary_secret_database_8471",
                "canary_secret_host_6352.internal",
                1433,
                None,
            );
            db.incarnation = Some("owned-sweep-incarnation".into());
            CollectionTarget::Database(db)
        });
        let query = request.expected_query.clone().unwrap_or_else(|| NativeQueryIdentity {
            query_id: request.query_id.clone(),
            qualifiers: [
                ("context_settings_id".into(), "5".into()),
                ("object_id".into(), "0".into()),
                ("query_hash".into(), "0123456789ABCDEF".into()),
                ("initial_compile_at".into(), "2026-10-09T06:00:00.000000000Z".into()),
            ]
            .into(),
        });
        let read = NativeReadContext {
            target,
            partition: SourcePartition::InstanceLocal {
                member: Some(SharedResourceIdentity {
                    engine: culprit_portable_roster::engine_ids::MSSQL,
                    kind: SharedResourceKind::Instance,
                    namespace: NativeIdentity::new("owned-sweep-machine"),
                    native: NativeIdentity::new("owned-sweep-instance"),
                }),
                epoch: Some("owned-sweep-process-epoch".into()),
            },
            observed_from: "2026-10-10T00:00:00Z".into(),
            observed_until: "2026-10-10T00:00:01Z".into(),
            database_writable: Some(true),
        };
        let identity = CachedStatementIdentity {
            plan_handle: "0x0102".into(),
            sql_handle: "0x0304".into(),
            statement_start_bytes: 0,
            statement_end_bytes: -1,
            created_without_offset: "2026-10-09T06:00:00.003".into(),
            plan_generation: "1".into(),
        };
        let provenance = serde_json::from_value(json!({
            "read":read,
            "statement":{
                "identity":identity,
                "database_id":7,
                "query_hash":null,
                "origin":StatementOrigin::Application,
                "monitoring_template_id":null,
                "source_text_bytes":null,
                "source_text_complete":false
            },
            "query":query,
            "native_plan":request.expected_plan,
        }))
        .expect("valid retained plan provenance");
        Ok(RetainedActualPlan { plan, provenance })
    }
    async fn wait_sample(&self, seconds: u32) -> Result<culprit_core::WaitSample> {
        Ok(culprit_core::WaitSample {
            engine: culprit_portable_roster::engine_ids::MSSQL,
            taken_at: "2026-10-11T12:00:00Z".into(),
            seconds: f64::from(seconds),
            method: "CANARY_ENGINE_ERR_WAIT_METHOD_canary_secret_host_6352.internal".into(),
            total_ms: 20.0,
            categories: vec![culprit_core::WaitStat {
                mechanism: None,
                category: "IO".into(),
                wait_type: Some("PAGEIOLATCH_SH".into()),
                wait_ms: Some(20.0),
                tasks: Some(1.0),
            }],
            signals: vec![culprit_model::resources::Signal {
                key: "cpu".into(),
                label: "CANARY_ENGINE_ERR_SIGNAL_canary_secret_app_5109".into(),
                value: 42.0,
                unit: culprit_model::resources::SignalUnit::Percent,
                scope: culprit_model::waits::SignalScope::Sampled,
                healthy: Some("CANARY_ENGINE_ERR_HEALTHY_canary_secret_database_8471".into()),
                status: culprit_model::resources::SignalStatus::Good,
                measurement_scope: None,
                healthy_message: Some(culprit_model::i18n::Message::from(
                    "CANARY_ENGINE_ERR_CONTEXT_canary_secret_app_8334",
                )),
                label_message: culprit_model::i18n::Message::from("CANARY_ENGINE_ERR_SIGNAL_canary_secret_app_5109"),
            }],
            active_sessions: Some(1.0),
            notes: vec!["CANARY_ENGINE_ERR_WAIT_NOTE_canary_secret_login_9214".into()],
        })
    }
    async fn deadlocks_in(
        &self,
        since_hours: f64,
        engine: culprit_model::engine_access::EngineAccess,
    ) -> Result<culprit_model::deadlock::DeadlockReport> {
        use culprit_model::{
            MeasurementScope,
            deadlock::{Deadlock, DeadlockFix, DeadlockProcess, DeadlockReport, DeadlockResource, LockHolder},
        };
        // Preserve the unrecorded provider story and its literal-bearing statement as separate leak controls.
        let mut raw = Deadlock::new(
            "system_health",
            Some("2026-10-11T12:00:00Z".into()),
            vec![DeadlockProcess {
                id: "9876543".into(),
                session: Some("9876543".into()),
                victim: true,
                statement: Some(SQL.into()),
                procedure: Some("canary_secret_database_8471.shop.sp_order".into()),
                login: Some("canary_secret_login_9214".into()),
                host: Some("canary_secret_host_6352.internal".into()),
                application: Some("canary_secret_app_5109".into()),
                database: Some("canary_secret_database_8471".into()),
                isolation: Some("read committed".into()),
                wait_mode: Some("U".into()),
                log_used: Some(4096.0),
            }],
            vec![DeadlockResource {
                id: "res1".into(),
                kind: "keylock".into(),
                object: Some("canary_secret_database_8471.shop.orders".into()),
                index: Some("canary_secret_database_8471.shop.orders.ix_orders_cust".into()),
                holders: vec![LockHolder { process: "9876542".into(), mode: Some("X".into()) }],
                waiters: vec![LockHolder { process: "9876543".into(), mode: Some("S".into()) }],
            }],
        );
        raw.id = "deadlock-9876543-canary_secret_host_6352.internal".into();
        raw.objects = vec!["canary_secret_database_8471.shop.orders".into()];
        raw.headline = "Deadlock involving canary_secret_login_9214 on canary_secret_database_8471".into();
        raw.explanation = "Session 9876543 from canary_secret_app_5109".into();
        raw.fixes.push(DeadlockFix {
            title: "Fix for canary_secret_table_7731".into(),
            detail: "Detail for canary_secret_login_9214".into(),
            finding: Some("missing-index:shop.canary_secret_table_7731(id)".into()),
            ..Default::default()
        });

        // A genuine key lookup gives the owner a recorded story and database-sensitive typed SQL.
        let mut classified = raw.clone();
        classified.id = "deadlock-lookup-canary_secret_host_6352.internal".into();
        classified.processes.push(DeadlockProcess {
            id: "9876542".into(),
            session: Some("9876542".into()),
            ..Default::default()
        });
        classified.resources.push(DeadlockResource {
            id: "res2".into(),
            kind: "keylock".into(),
            object: Some("canary_secret_database_8471.shop.orders".into()),
            index: Some("PK_orders".into()),
            holders: vec![LockHolder { process: "9876543".into(), mode: Some("S".into()) }],
            waiters: vec![LockHolder { process: "9876542".into(), mode: Some("X".into()) }],
        });
        culprit_model::deadlock::classify_in(engine.profile(), &mut classified);
        assert!(classified.messages.headline.is_some() && classified.messages.explanation.is_some());
        assert!(
            classified
                .fixes
                .iter()
                .any(|fix| fix.sql.is_some() && fix.messages.title.is_some() && fix.messages.detail.is_some())
        );
        Ok(DeadlockReport {
            scope: Some(MeasurementScope::Database),
            source: "system_health".into(),
            since_hours,
            counted: Some(2.0),
            counted_since: Some("2026-10-11T00:00:00Z".into()),
            note: Some("CANARY_ENGINE_ERR_DEADLOCK_NOTE_3319".into()),
            deadlocks: vec![raw, classified],
            ..Default::default()
        })
    }
    async fn query_progress(&self, session: &str, _with_plan: bool) -> Result<culprit_core::QueryProgress> {
        // An independent session point carries no request key. This reply is the running-request shape, so the
        // planted key survives presentation and Stats can prove it is masked.
        let mut progress = culprit_core::QueryProgress::unobserved(
            session,
            culprit_portable_roster::engine_ids::MSSQL,
            "2026-10-11T12:00:00Z".into(),
        );
        progress.running = Some(true);
        progress.elapsed_ms = Some(125.0);
        progress.statement = Some(SQL.into());
        progress.request_key = Some("canary_req_key_4027".into());
        progress.note = Some("CANARY_ENGINE_ERR_PROGRESS_NOTE_3319".into());
        Ok(progress)
    }
    async fn period_stats(
        &self,
        baseline: &culprit_model::changes::Period,
        recent: &culprit_model::changes::Period,
        _population: Option<&culprit_model::identity::NativeIdentity>,
    ) -> Result<Option<culprit_model::changes::PeriodData>> {
        use culprit_model::changes::{PeriodData, PeriodStats, QueryPeriods};
        Ok(Some(PeriodData {
            source: culprit_model::workload::TimelineSource::IntervalHistory,
            population: None,
            baseline: baseline.clone(),
            recent: recent.clone(),
            baseline_total: PeriodStats::measured(100.0, 200.0),
            recent_total: PeriodStats::measured(100.0, 8000.0),
            baseline_coverage: 1.0,
            queries: vec![QueryPeriods {
                query_id: QUERY_ID.into(),
                text: SQL.into(),
                baseline: Some(PeriodStats::measured(100.0, 200.0)),
                recent: Some(PeriodStats::measured(100.0, 8000.0)),
                ..Default::default()
            }],
            notes: vec!["CANARY_ENGINE_ERR_CHANGES_NOTE_3319".into()],
            unavailable: None,
            periods_from_scans: None,
        }))
    }
    async fn recorded_changes_in(
        &self,
        _since: &str,
        _engine: culprit_model::engine_access::EngineAccess,
    ) -> Result<Vec<culprit_core::ChangeEvent>> {
        let recent_at =
            (chrono::Utc::now() - chrono::Duration::minutes(30)).to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let mut ev = culprit_core::ChangeEvent::new(
            culprit_model::events::EventKind::Mark,
            culprit_model::events::EventSource::Mark,
            "canary_secret_app_5109",
            &recent_at,
            "Deploy by canary_secret_login_9214",
        )
        .table(culprit_model::events::EventTable::new(
            "canary_secret_database_8471.shop",
            "canary_secret_database_8471.orders",
        ))
        .object("canary_secret_app_5109")
        .detail("CANARY_ENGINE_ERR_EVENT_DETAIL_3319");
        ev.by = Some("canary_secret_login_9214".into());
        Ok(vec![ev])
    }
}

#[async_trait]
impl Provider for CanarySweepProvider {
    async fn run(&self, sql: &str, limit: usize) -> Result<ResultSet> {
        self.inner.run(sql, limit).await
    }
    async fn explain(&self, sql: &str, mode: ExplainMode) -> Result<Plan> {
        let mut plan = self.inner.explain(sql, mode).await?;
        plan.edit_portable(|plan_fields| {
            plan_fields.root.predicate = Some("[shop].[orders].[login] = 'canary_secret_login_9214'".into());
            Ok(())
        })?;
        Ok(plan)
    }
    async fn live(&self) -> Result<LiveState> {
        let mut live = self.inner.live().await?;
        live.notes = vec!["CANARY_ENGINE_ERR_LIVE_NOTE_3319".into()];
        live.sessions = [
            json!({
                "id": "9876542",
                "state": "running",
                "user": "canary_secret_login_9214",
                "host": "canary_secret_host_6352.internal",
                "application": "canary_secret_app_5109",
                "sql": SQL,
            }),
            json!({
                "id": "9876543",
                "state": "waiting",
                "blocked_by": "9876542",
                "user": "canary_secret_login_9214",
                "host": "canary_secret_host_6352.internal",
                "application": "canary_secret_app_5109",
                "sql": SQL,
            }),
        ]
        .map(|row| serde_json::from_value(row).unwrap())
        .into();
        live.blocking = culprit_core::blocking::analyze_in(self.engine().spec(), &live.sessions, &[], &[]);
        Ok(live)
    }
}

struct CanaryFindingCheck;

impl culprit_core::Check for CanaryFindingCheck {
    fn info_in(&self, _: culprit_model::CheckEngines<'_>) -> culprit_model::finding::CheckInfo {
        culprit_model::finding::CheckInfo {
            id: culprit_model::CheckId::parse("test.canary-table").unwrap(),
            title: "Canary table finding".into(),
            category: culprit_model::finding::Category::Indexes,
            engines: vec![culprit_portable_roster::engine_ids::MSSQL],
            requires: vec![],
            description: String::new(),
        }
    }
    fn evidence_in(
        &self,
        _: &culprit_core::SnapshotDraft,
        _: culprit_model::engine_access::EngineAccess,
    ) -> culprit_model::check_evidence::CheckEvidence {
        culprit_model::check_evidence::CheckEvidence::Available
    }

    fn run_in(
        &self,
        _: &culprit_core::SnapshotDraft,
        _: culprit_model::engine_access::EngineAccess,
        _: culprit_model::engine_access::CheckPlans<'_>,
    ) -> Vec<culprit_core::Finding> {
        let check = culprit_model::CheckId::parse("test.canary-table").unwrap();
        let facts = culprit_model::finding::FindingFacts {
            index_advice: Some(culprit_model::finding::IndexAdviceRole::Add),
            ..Default::default()
        };
        vec![culprit_core::Finding::from(culprit_model::finding::Finding {
            id: culprit_model::FindingId::new(&check, "shop.canary_secret_table_7731").unwrap(),
            check,
            category: culprit_model::finding::Category::Indexes,
            severity: culprit_model::Severity::High,
            actionability: Default::default(),
            confidence: culprit_model::finding::Confidence::High,
            title: "Missing index on shop.canary_secret_table_7731".into(),
            summary: "Reads scan shop.canary_secret_table_7731".into(),
            subject: culprit_model::finding::Subject {
                kind: culprit_model::finding::SubjectKind::Table,
                name: "shop.canary_secret_table_7731".into(),
            },
            impact: Default::default(),
            metrics: vec![],
            queries: vec![],
            fix: None,
            verify: vec![],
            verification_basis: Default::default(),
            caveats: vec![],
            last_seen: None,
            inactive: false,
            facts,
        })]
    }
}

#[tokio::test]
async fn every_mcp_tool_on_stats_masks_planted_canaries_across_all_identities() {
    const DATABASE_CANARY: &str = "canary_secret_database_8471";
    const LOGIN_CANARY: &str = "canary_secret_login_9214";
    const HOST_CANARY: &str = "canary_secret_host_6352.internal";
    const APPLICATION_CANARY: &str = "canary_secret_app_5109";
    const SESSION_CANARY: &str = "9876543";
    const BLOCKER_SESSION: &str = "9876542";
    const REQUEST_KEY_CANARY: &str = "canary_req_key_4027";
    const FINDING_ID_CANARY: &str = "canary_secret_table_7731";
    const ENGINE_ERR_CANARY: &str = "CANARY_ENGINE_ERR_";
    const SQL_LITERAL_CANARY: &str = "private-order";
    const XEL_CANARY: &str = "private-xel-error-canary";
    const CANARY_CONN: &str = "canary-primary";
    const CANARY_STAGING: &str = "canary-staging";

    let mut base = report();
    base.snapshot.id = "custom_scan_canary_secret_database_8471".into();
    base.snapshot.taken_at = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Nanos, true);
    base.snapshot.server.database = DATABASE_CANARY.into();
    base.snapshot.server.version = format!("16.0.4295.3 ({HOST_CANARY})");
    let mut identity = base.snapshot.identity.clone().unwrap_or_else(|| {
        culprit_model::identity::DatabaseIdentity::server(
            culprit_portable_roster::engine_ids::MSSQL,
            DATABASE_CANARY,
            HOST_CANARY,
            1433,
            None,
        )
    });
    identity.database = DATABASE_CANARY.into();
    identity.incarnation = Some("owned-sweep-incarnation".into());
    base.snapshot.identity = Some(identity);
    base.snapshot.options = None;
    base.snapshot.runtime_populations = None;
    if let Some(workload) = base.snapshot.workload.as_mut() {
        workload.population = None;
        workload.population_catalog = None;
        workload.set_source_label(format!("CANARY_ENGINE_ERR_COVERAGE_{DATABASE_CANARY}"));
        let q0 = workload.queries.iter_mut().find(|q| q.id == QUERY_ID).expect("fixture has QUERY_ID");
        q0.text = SQL.into();
        q0.native_identity = Some(culprit_model::identity::NativeQueryIdentity {
            query_id: "7001".into(),
            qualifiers: [
                ("context_settings_id".into(), "5".into()),
                ("object_id".into(), "0".into()),
                ("query_hash".into(), "0123456789ABCDEF".into()),
                ("initial_compile_at".into(), "2026-10-09T06:00:00.000000000Z".into()),
            ]
            .into(),
        });
        q0.plan
            .as_mut()
            .expect("fixture query has plan")
            .edit_portable(|plan_fields| {
                plan_fields.root.predicate = Some(format!("[shop].[orders].[login] = '{LOGIN_CANARY}'"));
                Ok(())
            })
            .unwrap();
        let q_idx = workload
            .queries
            .iter_mut()
            .find(|q| q.query_hash.as_deref() == Some("0x11CC33E7EA9F4952"))
            .expect("fixture has missing-index workload query");
        assert_ne!(q_idx.id, QUERY_ID);
        q_idx.text =
            format!("SELECT total FROM shop.orders WHERE shipped_at > '2026-01-01' AND login = '{LOGIN_CANARY}'");
    }
    if let Some(pressure) = base.snapshot.pressure.as_mut()
        && let Some(file) = pressure.files.first_mut()
    {
        file.name = format!("/var/mssql/{DATABASE_CANARY}.ldf");
        file.database = Some(DATABASE_CANARY.into());
    }
    if let Some(source) =
        base.snapshot.sources.iter_mut().find(|source| source.source == culprit_model::coverage::sources::TABLES)
    {
        source.state = culprit_model::coverage::SourceState::Partial;
        source.reason = Some(culprit_model::LocalizedText::raw("CANARY_ENGINE_ERR_TABLES_SOURCE_3319"));
    }
    base.snapshot.tables[0].native = Some(culprit_core::NativeTableFacts::Mssql(Default::default()));
    base.snapshot.tables[0].mssql_mut().unwrap().full_text = serde_json::from_value(json!({
        "availability":culprit_mssql_portable::reports::catalog::MssqlCatalogAvailability::Available,
        "index":{
            "unique_index_id":1,
            "catalog_id":2,
            "enabled":true,
            "change_tracking":"automatic",
            "last_crawl_completed":true
        }
    }))
    .expect("valid native full-text configuration");
    let table_name = base.snapshot.tables[0].qualified();
    let replay_report = Arc::new(base.clone());
    let factory: culprit_workspace::ProviderFactory =
        Arc::new(move |_, _| Ok(Box::new(CanarySweepProvider { inner: Replay { report: replay_report.clone() } })));
    let cloud = Arc::new(SweepCloudMetrics {
        resource: HOST_CANARY.into(),
        tier: Some(format!("CANARY_ENGINE_ERR_TIER_{APPLICATION_CANARY}")),
        summary: format!("CANARY_ENGINE_ERR_CLOUD_SUMMARY {LOGIN_CANARY}"),
        notes: vec![format!("CANARY_ENGINE_ERR_CLOUD_NOTE {DATABASE_CANARY}")],
    });
    let f = fixture_configured("stats-all-tools-canary-sweep", Some(factory), |ws| {
        ws.with_check(Arc::new(CanaryFindingCheck)).with_cloud_metrics_provider(cloud.clone())
    });
    for (alias, db) in [(CANARY_CONN, DATABASE_CANARY), (CANARY_STAGING, DATABASE_CANARY)] {
        f.ws.connections()
            .add(NewConnection {
                name: alias.into(),
                input: format!("Server={HOST_CANARY},1433;Database={db}").into(),
                engine: Some(culprit_portable_roster::engine_ids::MSSQL),
                auth: Some(AuthKind::PASSWORD),
                ..Default::default()
            })
            .unwrap();
        f.ws.set_agent_access(alias, AgentAccess::Query).unwrap();
    }
    let mut analyzed = culprit_core::analysis::analyze_admitted(
        base.snapshot.clone(),
        &[Arc::new(CanaryFindingCheck) as Arc<dyn culprit_core::Check>],
        f.ws.roster(),
        f.ws.roster().require(&culprit_portable_roster::engine_ids::MSSQL).unwrap(),
    )
    .unwrap();
    let mut complete_catalog_snap = base.snapshot.clone();
    complete_catalog_snap.id = "custom_scan_canary_complete_catalog_8472".into();
    if let Some(source) = complete_catalog_snap
        .sources
        .iter_mut()
        .find(|source| source.source == culprit_model::coverage::sources::TABLES)
    {
        source.state = culprit_model::coverage::SourceState::Collected;
        source.reason = None;
    }
    let mut analyzed_complete_catalog = culprit_core::analysis::analyze_admitted(
        complete_catalog_snap,
        &[Arc::new(CanaryFindingCheck) as Arc<dyn culprit_core::Check>],
        f.ws.roster(),
        f.ws.roster().require(&culprit_portable_roster::engine_ids::MSSQL).unwrap(),
    )
    .unwrap();
    let mut staging_snap = base.snapshot.clone();
    staging_snap.server.version = "16.0.4175.1".into();
    let staging_report = culprit_core::analysis::analyze_admitted(
        staging_snap,
        &[],
        f.ws.roster(),
        f.ws.roster().require(&culprit_portable_roster::engine_ids::MSSQL).unwrap(),
    )
    .unwrap();
    let mut next_analyzed_ts = chrono::Utc::now() + chrono::Duration::seconds(2);
    let mut save_analyzed = |analyzed: &mut culprit_core::Report| {
        next_analyzed_ts =
            next_analyzed_ts.max(chrono::Utc::now() + chrono::Duration::seconds(2)) + chrono::Duration::seconds(1);
        analyzed.snapshot.taken_at = next_analyzed_ts.to_rfc3339_opts(chrono::SecondsFormat::Nanos, true);
        analyzed.rebind_section_provenance();
        reports::save_for_connection(&f.ws, CANARY_CONN, analyzed).unwrap();
        assert_eq!(
            f.ws.reports().latest(CANARY_CONN, Default::default()).unwrap().unwrap().snapshot.id,
            analyzed.snapshot.id,
            "re-saved analyzed report must replace latest.json"
        );
    };
    save_analyzed(&mut analyzed);
    reports::save_for_connection(&f.ws, CANARY_STAGING, &staging_report).unwrap();
    f.ws.set_agent_access(CONNECTION, AgentAccess::Stats).unwrap();

    // Seed a recent canary mark before calling `events` / `what_changed` (R44a-H7).
    let recent_mark_at =
        (chrono::Utc::now() - chrono::Duration::minutes(20)).to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    f.ws.timeline()
        .mark(
            &f.ws.connections().select(CANARY_CONN).unwrap(),
            &format!("Deploy {LOGIN_CANARY} on {DATABASE_CANARY}"),
            Some(&recent_mark_at),
            LOGIN_CANARY,
        )
        .unwrap();

    let (capture_fixture, capture_reader) =
        sweep_mssql_local_capture(&f.ws, CANARY_CONN, DATABASE_CANARY, LOGIN_CANARY, HOST_CANARY, APPLICATION_CANARY)
            .await;
    let raw_capture_id = capture_fixture.manifest.capture.observation_id.clone();

    let warehouse = Arc::new(SweepWarehouse::new(LOGIN_CANARY));
    let delegation =
        Arc::new(culprit_mcp::WarehouseDelegation::read_only(warehouse.clone()).with_fleet(warehouse.clone()));
    let s = server(&f, Options::default()).with_local_captures(capture_reader).with_warehouse(delegation.clone());

    let masker = f.ws.agent_read(CANARY_CONN).unwrap().identity_masker().unwrap();
    let expected_db_token = masker.mask(culprit_model::SensitiveKind::DatabaseName, DATABASE_CANARY);
    let staging_masker = f.ws.agent_read(CANARY_STAGING).unwrap().identity_masker().unwrap();
    let expected_staging_db_token = staging_masker.mask(culprit_model::SensitiveKind::DatabaseName, DATABASE_CANARY);
    assert_ne!(expected_db_token, expected_staging_db_token, "different routes must not correlate");
    let expected_session_token = masker.mask(culprit_model::SensitiveKind::SessionId, SESSION_CANARY);
    let expected_blocker_token = masker.mask(culprit_model::SensitiveKind::SessionId, BLOCKER_SESSION);
    let expected_report_id_token = masker.mask(culprit_model::SensitiveKind::ScanId, &base.snapshot.id);
    let raw_finding_id = format!("test.canary-table:shop.{FINDING_ID_CANARY}");
    let expected_finding_token = expected_plugin_finding_id(&masker, &raw_finding_id);
    assert_ne!(expected_finding_token, expected_plugin_finding_id(&staging_masker, &raw_finding_id));

    let xml_payload = format!(
        "<events><event name=\"attention\" package=\"sqlserver\" timestamp=\"2020-01-01T12:00:00Z\"><action name=\"sql_text\" package=\"sqlserver\"><value>SELECT '{DATABASE_CANARY}' WHERE login = '{LOGIN_CANARY}'</value></action></event></events>"
    );
    let xel_b64 = sweep_base64_encode(SWEEP_SAMPLE_XEL);

    // -------------------------------------------------------------------------
    // Phase 1 (R43b-H13 / R44a-H6): Granted pre-check at `AgentAccess::Query`.
    // Every registered tool must reach its handler, succeed, and expose its
    // planted canary (or strip its document/warehouse plan canary) before we
    // switch to `AgentAccess::Stats`.
    // -------------------------------------------------------------------------
    let granted_invocations: Vec<(&str, Value, Option<&str>)> = vec![
        ("list_connections", json!({}), Some(DATABASE_CANARY)),
        ("dashboard", json!({ "connection": CANARY_CONN, "live": true }), Some(DATABASE_CANARY)),
        ("scan", json!({ "connection": CANARY_CONN }), Some(DATABASE_CANARY)),
        ("findings", json!({ "connection": CANARY_CONN, "limit": 100 }), Some(FINDING_ID_CANARY)),
        ("finding", json!({ "connection": CANARY_CONN, "id": &raw_finding_id }), Some(FINDING_ID_CANARY)),
        ("top_queries", json!({ "connection": CANARY_CONN }), Some(SQL_LITERAL_CANARY)),
        ("query", json!({ "connection": CANARY_CONN, "query_id": QUERY_ID }), Some(SQL_LITERAL_CANARY)),
        ("query_plan", json!({ "connection": CANARY_CONN, "query_id": QUERY_ID }), Some(LOGIN_CANARY)),
        ("plan_insights", json!({ "connection": CANARY_CONN, "query_id": QUERY_ID }), Some(LOGIN_CANARY)),
        (
            "plan_insights",
            json!({ "connection": CANARY_CONN, "sql": "SELECT id FROM shop.orders WHERE id = 1" }),
            Some(LOGIN_CANARY),
        ),
        ("last_actual_plan", json!({ "connection": CANARY_CONN, "query_id": QUERY_ID }), Some(LOGIN_CANARY)),
        ("what_changed", json!({ "connection": CANARY_CONN }), Some(LOGIN_CANARY)),
        ("events", json!({ "connection": CANARY_CONN }), Some(LOGIN_CANARY)),
        ("cloud_metrics", json!({ "connection": CANARY_CONN }), Some(HOST_CANARY)),
        ("mark", json!({ "connection": CANARY_CONN, "text": "deploy v2" }), None),
        (
            "explain",
            json!({ "connection": CANARY_CONN, "sql": "SELECT id FROM shop.orders WHERE id = 1" }),
            Some(LOGIN_CANARY),
        ),
        ("live", json!({ "connection": CANARY_CONN }), Some(LOGIN_CANARY)),
        ("blocking", json!({ "connection": CANARY_CONN }), Some(LOGIN_CANARY)),
        ("deadlocks", json!({ "connection": CANARY_CONN }), Some(DATABASE_CANARY)),
        ("waits", json!({ "connection": CANARY_CONN }), Some(DATABASE_CANARY)),
        ("waits", json!({ "connection": CANARY_CONN, "now": true, "seconds": 1 }), Some(LOGIN_CANARY)),
        ("query_progress", json!({ "connection": CANARY_CONN, "session": SESSION_CANARY }), Some(REQUEST_KEY_CANARY)),
        ("schema", json!({ "connection": CANARY_CONN, "table": &table_name }), Some(DATABASE_CANARY)),
        ("schema", json!({ "connection": CANARY_CONN }), Some(DATABASE_CANARY)),
        ("index_advice", json!({ "connection": CANARY_CONN }), Some(LOGIN_CANARY)),
        ("verify", json!({ "connection": CANARY_CONN }), Some(FINDING_ID_CANARY)),
        (
            "export_finding",
            json!({ "connection": CANARY_CONN, "finding_id": &raw_finding_id, "redact": false }),
            Some(FINDING_ID_CANARY),
        ),
        (
            "lint_sql",
            json!({ "connection": CANARY_CONN, "sql": "CREATE INDEX ix_test ON shop.orders (id);" }),
            Some(DATABASE_CANARY),
        ),
        ("drift", json!({ "a": CANARY_CONN, "b": CANARY_STAGING }), Some(DATABASE_CANARY)),
        (
            "window",
            json!({ "resource": warehouse.selector, "from": "2020-01-01T11:00:00Z", "until": "2020-01-01T13:00:00Z", "as_of": "2020-01-01T14:00:00Z" }),
            None,
        ),
        (
            "artifacts",
            json!({ "resource": warehouse.selector, "references": [&warehouse.ref_a], "full_payloads": true }),
            None,
        ),
        ("incident", json!({ "resource": warehouse.selector, "around": "2020-01-01T12:00:00Z" }), None),
        ("resources", json!({ "as_of": "2020-01-01T13:00:00Z" }), None),
        ("fleet_attention", json!({ "as_of": "2026-11-25T12:05:00Z" }), None),
        ("warehouse_plan_insights", json!({ "resource": warehouse.selector, "reference": &warehouse.ref_b }), None),
        (
            "warehouse_plan_compare",
            json!({ "resource": warehouse.selector, "plan_a": &warehouse.ref_a, "plan_b": &warehouse.ref_b, "label_a": "Plan A", "label_b": "Plan B" }),
            None,
        ),
        (
            "analyze_capture",
            json!({ "connection": CANARY_CONN, "observation_id": &raw_capture_id, "analysis": "blocking" }),
            Some(LOGIN_CANARY),
        ),
        ("analyze_event_xml", json!({ "xml": &xml_payload }), None),
        ("analyze_event_xel", json!({ "xel_base64": &xel_b64 }), None),
    ];

    let mut granted_seen = std::collections::BTreeSet::new();
    for (tool, args, expected_canary) in &granted_invocations {
        if *tool == "dashboard" {
            // Re-save `analyzed` so `dashboard` sees the custom non-timestamp report_id & coverage canary.
            save_analyzed(&mut analyzed);
        } else if *tool == "index_advice" {
            // Save the collected-catalog variant so `index_advice` emits candidates (R49a-H3),
            // while keeping `analyzed` (`TABLES = Partial`) for `schema`'s `full_text.source_reason` check.
            save_analyzed(&mut analyzed_complete_catalog);
        }
        granted_seen.insert((*tool).to_owned());
        let body = success(&s, tool, args.clone()).await;
        if *tool == "scan" || *tool == "index_advice" {
            // Restore custom non-timestamp `analyzed` after `scan` or `index_advice`.
            save_analyzed(&mut analyzed);
        }
        if let Some(canary) = expected_canary {
            assert!(
                body.to_string().contains(canary),
                "granted pre-check for `{tool}` on Query must expose planted canary `{canary}`: {body}"
            );
        }
        match *tool {
            "deadlocks" => {
                assert_eq!(body["deadlocks"][0]["processes"][0]["statement"], SQL);
                assert_eq!(body["deadlocks"][0]["fixes"][0]["detail"], "Detail for canary_secret_login_9214");
                assert_eq!(
                    deadlock_advice_sql(&body),
                    "ALTER DATABASE [canary_secret_database_8471] SET READ_COMMITTED_SNAPSHOT ON WITH ROLLBACK IMMEDIATE;"
                );
            }
            "dashboard" => {
                assert_eq!(body["report_id"], base.snapshot.id);
                assert!(
                    body["coverage"].as_str().unwrap_or_default().contains(ENGINE_ERR_CANARY),
                    "dashboard on Query must expose coverage canary: {body}"
                );
            }
            "index_advice" => {
                assert!(
                    !body["candidates"].as_array().unwrap().is_empty(),
                    "index_advice on Query must return at least one candidate with canary query: {body}"
                );
            }
            "artifacts" => {
                assert!(
                    !body["records"].as_array().unwrap().is_empty(),
                    "artifacts Inventory on Query must return at least one metadata record: {body}"
                );
            }
            "what_changed" | "events" => {
                assert!(
                    !body["events"].as_array().unwrap().is_empty(),
                    "{tool} on Query must return at least one planted recent event: {body}"
                );
            }
            "resources" => assert_eq!(body["resources"].as_array().unwrap().len(), 1),
            "fleet_attention" => {
                assert_eq!(body["rows"].as_array().unwrap().len(), 1);
                assert_eq!(body["rows"][0]["recent_changes"], 2);
                assert_eq!(body["rows"][0]["recent_regressions"], 1);
                assert_eq!(body["rows"][0]["needs_attention"], true);
            }
            "incident" => assert!(!body["incidents"].as_array().unwrap().is_empty()),
            "warehouse_plan_insights" => {
                assert_eq!(body["engine"], "mssql");
                assert!(!body.to_string().contains(LOGIN_CANARY));
            }
            "warehouse_plan_compare" => {
                assert!(!body["changes"].as_array().unwrap().is_empty());
                assert!(!body.to_string().contains(LOGIN_CANARY));
            }
            "analyze_event_xml" => {
                assert!(!body["evidence"]["fact"]["data"]["observations"].as_array().unwrap().is_empty());
                assert!(!body.to_string().contains(DATABASE_CANARY));
                assert!(!body.to_string().contains(LOGIN_CANARY));
            }
            "analyze_event_xel" => {
                assert!(!body.to_string().contains(XEL_CANARY));
            }
            _ => {}
        }
    }
    // Approve and run `run_query` on Query so every registered MCP tool succeeds in the granted pre-check.
    {
        granted_seen.insert("run_query".to_owned());
        // Record the synchronous app-running heartbeat before spawning the approver (R47b-H4).
        f.ws.pending_approvals().unwrap();
        let ws_approve = f.ws.clone();
        let approver = tokio::spawn(async move {
            for _ in 0..400 {
                if let Some(request) = ws_approve.pending_approvals().unwrap().pop() {
                    ws_approve.decide_approval(&request.id, &request.hash, true).unwrap();
                    return;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });
        let run_body = success(
            &s,
            "run_query",
            json!({ "connection": CANARY_CONN, "sql": format!("SELECT '{LOGIN_CANARY}' AS v") }),
        )
        .await;
        approver.await.unwrap();
        assert!(run_body.to_string().contains(LOGIN_CANARY), "run_query on Query must return canary: {run_body}");
    }

    // -------------------------------------------------------------------------
    // Phase 2: Switch to `AgentAccess::Stats` and sweep every registered tool.
    // -------------------------------------------------------------------------
    f.ws.set_agent_access(CANARY_CONN, AgentAccess::Stats).unwrap();
    f.ws.set_agent_access(CANARY_STAGING, AgentAccess::Stats).unwrap();
    save_analyzed(&mut analyzed);
    // `set_agent_access` bumps `saved_generation`, so bind a fresh local capture fixture on the new generation (R47b-H6).
    let (capture_fixture_stats, capture_reader_stats) =
        sweep_mssql_local_capture(&f.ws, CANARY_CONN, DATABASE_CANARY, LOGIN_CANARY, HOST_CANARY, APPLICATION_CANARY)
            .await;
    let raw_capture_id_stats = capture_fixture_stats.manifest.capture.observation_id.clone();
    let expected_capture_token_stats = masker.mask(culprit_model::SensitiveKind::ObservationId, &raw_capture_id_stats);
    let s_stats = server(&f, Options::default()).with_local_captures(capture_reader_stats).with_warehouse(delegation);

    let all_canaries = [
        DATABASE_CANARY,
        LOGIN_CANARY,
        HOST_CANARY,
        APPLICATION_CANARY,
        SESSION_CANARY,
        BLOCKER_SESSION,
        REQUEST_KEY_CANARY,
        FINDING_ID_CANARY,
        ENGINE_ERR_CANARY,
        SQL_LITERAL_CANARY,
        XEL_CANARY,
    ];

    let invocations: Vec<(&str, Value, bool)> = vec![
        ("list_connections", json!({}), true),
        ("dashboard", json!({ "connection": CANARY_CONN, "live": true }), true),
        ("scan", json!({ "connection": CANARY_CONN }), true),
        ("findings", json!({ "connection": CANARY_CONN, "limit": 100 }), true),
        ("finding", json!({ "connection": CANARY_CONN, "id": &expected_finding_token }), true),
        ("top_queries", json!({ "connection": CANARY_CONN }), true),
        ("query", json!({ "connection": CANARY_CONN, "query_id": QUERY_ID }), true),
        ("query_plan", json!({ "connection": CANARY_CONN, "query_id": QUERY_ID }), true),
        ("plan_insights", json!({ "connection": CANARY_CONN, "query_id": QUERY_ID }), true),
        ("plan_insights", json!({ "connection": CANARY_CONN, "sql": "SELECT id FROM shop.orders WHERE id = 1" }), true),
        ("last_actual_plan", json!({ "connection": CANARY_CONN, "query_id": QUERY_ID }), true),
        ("what_changed", json!({ "connection": CANARY_CONN }), true),
        ("events", json!({ "connection": CANARY_CONN }), true),
        ("cloud_metrics", json!({ "connection": CANARY_CONN }), true),
        ("mark", json!({ "connection": CANARY_CONN, "text": "deploy v2" }), true),
        ("explain", json!({ "connection": CANARY_CONN, "sql": "SELECT id FROM shop.orders WHERE id = 1" }), true),
        ("live", json!({ "connection": CANARY_CONN }), true),
        ("blocking", json!({ "connection": CANARY_CONN }), true),
        ("deadlocks", json!({ "connection": CANARY_CONN }), true),
        ("waits", json!({ "connection": CANARY_CONN }), true),
        ("waits", json!({ "connection": CANARY_CONN, "now": true, "seconds": 1 }), true),
        ("query_progress", json!({ "connection": CANARY_CONN, "session": &expected_session_token }), true),
        ("schema", json!({ "connection": CANARY_CONN, "table": &table_name }), true),
        ("schema", json!({ "connection": CANARY_CONN }), true),
        ("index_advice", json!({ "connection": CANARY_CONN }), true),
        ("verify", json!({ "connection": CANARY_CONN, "finding_ids": [&expected_finding_token] }), true),
        ("export_finding", json!({ "connection": CANARY_CONN, "finding_id": &expected_finding_token }), true),
        ("lint_sql", json!({ "connection": CANARY_CONN, "sql": "CREATE INDEX ix_test ON shop.orders (id);" }), true),
        ("drift", json!({ "a": CANARY_CONN, "b": CANARY_STAGING }), true),
        ("run_query", json!({ "connection": CANARY_CONN, "sql": "SELECT 1" }), false),
        (
            "window",
            json!({ "resource": warehouse.selector, "from": "2020-01-01T11:00:00Z", "until": "2020-01-01T13:00:00Z", "as_of": "2020-01-01T14:00:00Z" }),
            true,
        ),
        (
            "artifacts",
            json!({ "resource": warehouse.selector, "references": [&warehouse.ref_a], "full_payloads": true }),
            true,
        ),
        ("incident", json!({ "resource": warehouse.selector, "around": "2020-01-01T12:00:00Z" }), true),
        ("resources", json!({ "as_of": "2020-01-01T13:00:00Z" }), true),
        ("fleet_attention", json!({ "as_of": "2026-11-25T12:05:00Z" }), true),
        ("warehouse_plan_insights", json!({ "resource": warehouse.selector, "reference": &warehouse.ref_b }), true),
        (
            "warehouse_plan_compare",
            json!({ "resource": warehouse.selector, "plan_a": &warehouse.ref_a, "plan_b": &warehouse.ref_b, "label_a": "Plan A", "label_b": "Plan B" }),
            true,
        ),
        (
            "analyze_capture",
            json!({ "connection": CANARY_CONN, "observation_id": &expected_capture_token_stats, "analysis": "blocking" }),
            true,
        ),
        ("analyze_event_xml", json!({ "xml": &xml_payload }), true),
        ("analyze_event_xel", json!({ "xel_base64": &xel_b64 }), true),
    ];

    let mut seen = std::collections::BTreeSet::new();
    let mut live_reply = Value::Null;
    let mut blocking_reply = Value::Null;
    let mut progress_reply = Value::Null;
    for (tool, args, must_succeed) in &invocations {
        if *tool == "dashboard" {
            // Re-save `analyzed` right before `dashboard` so `report_id` is the non-timestamp custom ID (R44a-H8, R47b-H5).
            save_analyzed(&mut analyzed);
        } else if *tool == "index_advice" {
            save_analyzed(&mut analyzed_complete_catalog);
        }
        seen.insert((*tool).to_owned());
        let (failed, body) = call(&s_stats, tool, args.clone()).await;
        if *tool == "scan" || *tool == "index_advice" {
            save_analyzed(&mut analyzed);
        }
        if *must_succeed {
            assert!(!failed, "expected `{tool}` to succeed in canary sweep on Stats: {body}");
        } else if *tool == "run_query" {
            assert!(failed, "run_query must fail on Stats: {body}");
            assert_eq!(
                body["error"]["code"], "permission_denied",
                "run_query on Stats must return permission_denied: {body}"
            );
        }
        let serialized = body.to_string();
        for canary in all_canaries {
            assert!(!serialized.contains(canary), "tool `{tool}` on Stats leaked canary `{canary}`: {body}");
        }
        match *tool {
            "list_connections" => {
                let row = body["connections"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|c| c["name"] == CANARY_CONN)
                    .expect("canary connection listed");
                assert_eq!(row["database"], expected_db_token, "list_connections must mask database on Stats: {row}");
            }
            "dashboard" => {
                assert_eq!(body["database"], expected_db_token, "dashboard must mask database on Stats: {body}");
                assert_eq!(
                    body["report_id"], expected_report_id_token,
                    "dashboard must mask non-timestamp report_id to its ScanId token: {body}"
                );
                assert_eq!(body["coverage"], "…", "dashboard must withhold coverage canary on Stats: {body}");
            }
            "findings" | "top_queries" | "query" | "schema" => {
                assert_eq!(
                    body["scan"]["server"]["database"], expected_db_token,
                    "{tool} scan_header must mask database"
                );
                if *tool == "schema" && args.get("table").is_some() {
                    assert!(body["full_text"]["source_reason"].is_null(), "schema leaked full_text.source_reason");
                }
            }
            "what_changed" | "events" => {
                assert!(
                    !body["events"].as_array().unwrap().is_empty(),
                    "{tool} on Stats must still return planted recent event(s) (masked): {body}"
                );
            }
            "live" => live_reply = body,
            "blocking" => blocking_reply = body,
            "query_progress" => progress_reply = body,
            "deadlocks" => {
                assert_eq!(
                    deadlock_advice_sql(&body),
                    "ALTER DATABASE [database] SET READ_COMMITTED_SNAPSHOT ON WITH ROLLBACK IMMEDIATE;"
                );
                assert!(body["deadlocks"][0]["objects"].as_array().unwrap().contains(&json!("shop.orders")));
                assert_eq!(body["deadlocks"][0]["processes"][0]["session"], expected_session_token);
                let lock = &body["deadlocks"][0]["resources"][0];
                assert_eq!(lock["object"], "shop.orders", "deadlocks lock object must strip DB qualifier: {lock}");
                assert_eq!(lock["index"], "ix_orders_cust", "deadlocks lock index must keep leaf index name: {lock}");
                assert_eq!(
                    lock["holders"][0]["process"], expected_blocker_token,
                    "deadlocks holders must link to blocker session token: {lock}"
                );
                assert_eq!(
                    lock["waiters"][0]["process"], expected_session_token,
                    "deadlocks waiters must link to waiter session token: {lock}"
                );
            }
            "index_advice" => {
                let candidates = body["candidates"].as_array().unwrap();
                assert!(!candidates.is_empty(), "index_advice on Stats must still return candidates: {body}");
                for cand in candidates {
                    if let Some(fid) = cand["finding_id"].as_str() {
                        assert!(
                            fid.contains("redacted-"),
                            "index_advice candidate finding_id must be masked on Stats: {cand}"
                        );
                    }
                }
            }
            "artifacts" => {
                assert!(
                    !body["records"].as_array().unwrap().is_empty(),
                    "artifacts Inventory on Stats must return metadata record(s): {body}"
                );
            }
            "verify" => {
                assert_eq!(body["findings"][0]["id"], expected_finding_token, "verify must round-trip finding token");
                assert_eq!(body["findings"][0]["status"], "still-present", "verify token must match finding: {body}");
            }
            "drift" => {
                assert_eq!(body["a"]["database"], expected_db_token);
                assert_eq!(body["b"]["database"], expected_staging_db_token);
            }
            _ => {}
        }
    }

    // Round 43a/47b token round-trip refusal controls on Stats: raw observation_id, raw session, and raw finding_id are refused.
    let (raw_cap_failed, raw_cap_body) = call(
        &s_stats,
        "analyze_capture",
        json!({ "connection": CANARY_CONN, "observation_id": &raw_capture_id_stats, "analysis": "blocking" }),
    )
    .await;
    assert!(raw_cap_failed, "analyze_capture must refuse raw observation_id on Stats: {raw_cap_body}");
    assert_eq!(raw_cap_body["error"]["code"], "not_found", "{raw_cap_body}");

    let (raw_prog_failed, raw_prog_body) =
        call(&s_stats, "query_progress", json!({ "connection": CANARY_CONN, "session": SESSION_CANARY })).await;
    assert!(raw_prog_failed, "query_progress must refuse raw session on Stats: {raw_prog_body}");
    assert_eq!(raw_prog_body["error"]["code"], "not_found", "{raw_prog_body}");

    save_analyzed(&mut analyzed);
    let raw_verify_body =
        success(&s_stats, "verify", json!({ "connection": CANARY_CONN, "finding_ids": [&raw_finding_id] })).await;
    assert!(
        !raw_verify_body.to_string().contains(FINDING_ID_CANARY),
        "verify must not echo raw finding_id on Stats: {raw_verify_body}"
    );
    assert_eq!(raw_verify_body["findings"][0]["id"], "[unknown]");
    assert_eq!(raw_verify_body["findings"][0]["status"], "unknown");

    // Verify stable session-token linkage across `live`, `blocking`, and `query_progress`.
    assert_eq!(progress_reply["session"], expected_session_token);
    assert!(progress_reply["session_context"].is_null(), "query_progress must withhold session_context on Stats");
    assert_eq!(
        progress_reply["request_key"],
        masker.mask(culprit_model::SensitiveKind::NativeIdentity, REQUEST_KEY_CANARY)
    );
    let live_sessions = live_reply["sessions"].as_array().unwrap();
    let live_waiter = live_sessions.iter().find(|s| s["id"] == expected_session_token).expect("waiter token in live");
    assert_eq!(live_waiter["blocked_by"], expected_blocker_token, "live blocked_by must link to blocker token");
    assert!(live_sessions.iter().any(|s| s["id"] == expected_blocker_token), "blocker token in live");
    let chain = &blocking_reply["chains"][0];
    assert_eq!(chain["head"], expected_blocker_token, "blocking head must match live blocker token");
    assert_eq!(chain["tree"]["session"], expected_blocker_token);
    assert_eq!(chain["tree"]["children"][0]["session"], expected_session_token);
    // `waits_for` is the lock phrase. This live fixture has no lock, so the waiter publishes none.
    // The masked session link is the parent node, checked above.
    assert!(
        chain["tree"]["children"][0]["waits_for"].is_null(),
        "a waiter with no lock phrase publishes no waits_for: {chain}"
    );

    let registered: std::collections::BTreeSet<String> =
        CulpritMcp::registered_tool_names().into_iter().map(str::to_owned).collect();
    let advertised: std::collections::BTreeSet<String> = s_stats.advertised_tool_names().into_iter().collect();
    assert_eq!(granted_seen, registered, "granted pre-check must cover every registered MCP tool");
    assert_eq!(seen, registered, "Stats canary sweep must cover the exact set of registered MCP tools");
    assert_eq!(seen, advertised, "Stats canary sweep server must advertise every registered MCP tool");
}

#[tokio::test]
async fn dashboard_on_stats_fails_closed_when_saved_report_is_corrupt() {
    struct CorruptDuringLive {
        inner: Replay,
        report_path: PathBuf,
    }
    #[async_trait]
    impl ProviderReads for CorruptDuringLive {
        fn engine(&self) -> culprit_model::Engine {
            self.inner.engine()
        }
        fn source_shutdown(&self) -> culprit_protocol::SourceShutdown {
            culprit_protocol::SourceShutdown::Quiescent
        }
        async fn probe(&self) -> Result<ServerInfo> {
            self.inner.probe().await
        }
        async fn acquire(&self, name: &str, options: &SnapshotOptions) -> Result<culprit_core::SnapshotAcquisition> {
            self.inner.acquire(name, options).await
        }
        async fn stored_plan(&self, query_id: &str, plan_id: &str) -> Result<Option<Plan>> {
            self.inner.stored_plan(query_id, plan_id).await
        }
    }

    #[async_trait]
    impl Provider for CorruptDuringLive {
        async fn run(&self, sql: &str, limit: usize) -> Result<ResultSet> {
            self.inner.run(sql, limit).await
        }
        async fn explain(&self, sql: &str, mode: ExplainMode) -> Result<Plan> {
            self.inner.explain(sql, mode).await
        }
        async fn live(&self) -> Result<LiveState> {
            // Corrupt only after the dashboard has admitted its source for this request.
            std::fs::write(&self.report_path, b"{corrupt json").unwrap();
            self.inner.live().await
        }
    }

    let path_slot: Arc<Mutex<Option<PathBuf>>> = Arc::new(Mutex::new(None));
    let slot = path_slot.clone();
    let replay = Arc::new(report());
    let factory: culprit_workspace::ProviderFactory = Arc::new(move |_, _| {
        let report_path = slot.lock().unwrap().clone().expect("report path set");
        Ok(Box::new(CorruptDuringLive { inner: Replay { report: replay.clone() }, report_path }))
    });
    let f = fixture_with_factory("dashboard-corrupt-report", Some(factory));
    f.ws.set_agent_access(CONNECTION, AgentAccess::Stats).unwrap();
    let dir = f.ws.reports().directory(CONNECTION).unwrap();
    let report_id = f.ws.reports().history(CONNECTION).unwrap()[0].id.clone();
    let path = dir.join(format!("{report_id}.json"));
    *path_slot.lock().unwrap() = Some(path.clone());

    let s = server(&f, Options::default());
    let args = |live: bool| json!({"connection": CONNECTION, "live": live});
    let saved = success(&s, "dashboard", args(false)).await;
    let observed = success(&s, "dashboard", args(true)).await;
    assert_eq!(std::fs::read(path).unwrap(), b"{corrupt json", "the live read must exercise the mutation");
    assert_eq!(observed["report_id"], saved["report_id"]);
    assert_eq!(observed["database"], saved["database"]);
    let findings = |value: &Value| {
        value["tiles"].as_array().unwrap().iter().find(|tile| tile["key"] == "findings").unwrap().clone()
    };
    let selected = findings(&saved);
    assert!(selected["items"].as_array().unwrap().iter().any(|item| item["finding_id"].is_string()));
    assert_eq!(findings(&observed), selected, "refresh must publish the original finding links");

    // A later request must read the damaged saved input and fail before using live data.
    for live in [false, true] {
        let (failed, body) = call(&s, "dashboard", args(live)).await;
        assert!(failed, "dashboard on Stats must not swallow saved-report read errors: {body}");
        assert_eq!(body["error"]["code"], "invalid_input", "{body}");
        assert!(body.get("tiles").is_none());
    }
}

#[tokio::test]
async fn what_changed_refuses_workload_population_on_stats_before_any_read() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingChangesProvider {
        inner: Replay,
        period_calls: Arc<AtomicUsize>,
    }
    #[async_trait]
    impl ProviderReads for CountingChangesProvider {
        fn engine(&self) -> culprit_model::Engine {
            self.inner.engine()
        }
        fn source_shutdown(&self) -> culprit_protocol::SourceShutdown {
            culprit_protocol::SourceShutdown::Quiescent
        }
        async fn probe(&self) -> Result<ServerInfo> {
            self.inner.probe().await
        }
        async fn acquire(&self, name: &str, options: &SnapshotOptions) -> Result<culprit_core::SnapshotAcquisition> {
            self.inner.acquire(name, options).await
        }
        async fn stored_plan(&self, query_id: &str, plan_id: &str) -> Result<Option<Plan>> {
            self.inner.stored_plan(query_id, plan_id).await
        }
        async fn period_stats(
            &self,
            _baseline: &culprit_model::changes::Period,
            _recent: &culprit_model::changes::Period,
            _population: Option<&culprit_model::identity::NativeIdentity>,
        ) -> Result<Option<culprit_model::changes::PeriodData>> {
            self.period_calls.fetch_add(1, Ordering::SeqCst);
            Ok(None)
        }
    }

    #[async_trait]
    impl Provider for CountingChangesProvider {
        async fn run(&self, sql: &str, limit: usize) -> Result<ResultSet> {
            self.inner.run(sql, limit).await
        }
        async fn explain(&self, sql: &str, mode: ExplainMode) -> Result<Plan> {
            self.inner.explain(sql, mode).await
        }
        async fn live(&self) -> Result<LiveState> {
            self.inner.live().await
        }
    }

    let calls = Arc::new(AtomicUsize::new(0));
    let calls_ref = calls.clone();
    let replay = Arc::new(report());
    let factory: culprit_workspace::ProviderFactory = Arc::new(move |_, _| {
        Ok(Box::new(CountingChangesProvider {
            inner: Replay { report: replay.clone() },
            period_calls: calls_ref.clone(),
        }))
    });
    let f = fixture_with_factory("what-changed-pop-oracle", Some(factory));
    f.ws.set_agent_access(CONNECTION, AgentAccess::Stats).unwrap();
    let s = server(&f, Options::default());

    let (failed, body) = call(
        &s,
        "what_changed",
        json!({ "connection": CONNECTION, "workload_population": "secret_population_canary" }),
    )
    .await;
    assert!(failed, "what_changed with workload_population must be refused on Stats: {body}");
    assert_eq!(body["error"]["code"], "permission_denied", "{body}");
    assert_eq!(calls.load(Ordering::SeqCst), 0, "provider must not be invoked when workload_population is denied");
}

#[tokio::test]
async fn query_progress_requires_session_token_on_stats_and_refuses_raw_identically_to_absent() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingProgressProvider {
        inner: Replay,
        live_calls: Arc<AtomicUsize>,
        progress_calls: Arc<AtomicUsize>,
    }
    #[async_trait]
    impl ProviderReads for CountingProgressProvider {
        fn engine(&self) -> culprit_model::Engine {
            self.inner.engine()
        }
        fn source_shutdown(&self) -> culprit_protocol::SourceShutdown {
            culprit_protocol::SourceShutdown::Quiescent
        }
        async fn probe(&self) -> Result<ServerInfo> {
            self.inner.probe().await
        }
        async fn acquire(&self, name: &str, options: &SnapshotOptions) -> Result<culprit_core::SnapshotAcquisition> {
            self.inner.acquire(name, options).await
        }
        async fn stored_plan(&self, query_id: &str, plan_id: &str) -> Result<Option<Plan>> {
            self.inner.stored_plan(query_id, plan_id).await
        }
        async fn query_progress(&self, session: &str, _with_plan: bool) -> Result<culprit_core::QueryProgress> {
            self.progress_calls.fetch_add(1, Ordering::SeqCst);
            Ok(culprit_core::QueryProgress::unobserved(
                session,
                self.inner.engine().id(),
                "2026-10-11T12:00:00Z".into(),
            ))
        }
    }

    #[async_trait]
    impl Provider for CountingProgressProvider {
        async fn run(&self, sql: &str, limit: usize) -> Result<ResultSet> {
            self.inner.run(sql, limit).await
        }
        async fn explain(&self, sql: &str, mode: ExplainMode) -> Result<Plan> {
            self.inner.explain(sql, mode).await
        }
        async fn live(&self) -> Result<LiveState> {
            self.live_calls.fetch_add(1, Ordering::SeqCst);
            let mut live = self.inner.live().await?;
            live.sessions = vec![
                serde_json::from_value(json!({
                    "id": "42",
                    "state": "active",
                    "user": "alice",
                    "host": "app.internal",
                    "application": "orders-api",
                    "sql": "SELECT 1",
                }))
                .unwrap(),
            ];
            Ok(live)
        }
    }

    let live_calls = Arc::new(AtomicUsize::new(0));
    let progress_calls = Arc::new(AtomicUsize::new(0));
    let lc = live_calls.clone();
    let pc = progress_calls.clone();
    let replay = Arc::new(report());
    let factory: culprit_workspace::ProviderFactory = Arc::new(move |_, _| {
        Ok(Box::new(CountingProgressProvider {
            inner: Replay { report: replay.clone() },
            live_calls: lc.clone(),
            progress_calls: pc.clone(),
        }))
    });
    let f = fixture_with_factory("progress-token-oracle", Some(factory));
    f.ws.set_agent_access(CONNECTION, AgentAccess::Stats).unwrap();
    let masker = f.ws.agent_read(CONNECTION).unwrap().identity_masker().unwrap();
    let valid_token = masker.mask(culprit_model::SensitiveKind::SessionId, "42");
    let absent_token = masker.mask(culprit_model::SensitiveKind::SessionId, "9999");
    let s = server(&f, Options::default());

    let (raw_failed, raw_body) = call(&s, "query_progress", json!({ "connection": CONNECTION, "session": "42" })).await;
    let (bad_failed, bad_body) =
        call(&s, "query_progress", json!({ "connection": CONNECTION, "session": "invalid session" })).await;
    assert!(raw_failed && bad_failed, "raw and malformed sessions must fail on Stats: {raw_body} / {bad_body}");
    assert_eq!(raw_body["error"]["code"], "not_found", "{raw_body}");
    assert_eq!(raw_body, bad_body, "raw session and malformed session must return identical NotFound on Stats");
    assert_eq!(live_calls.load(Ordering::SeqCst), 0, "non-token session must not call provider.live()");
    assert_eq!(progress_calls.load(Ordering::SeqCst), 0, "non-token session must not call provider.query_progress()");

    let (absent_failed, absent_body) =
        call(&s, "query_progress", json!({ "connection": CONNECTION, "session": absent_token })).await;
    assert!(absent_failed, "absent session token must fail on Stats: {absent_body}");
    assert_eq!(absent_body, raw_body, "absent token and raw session must return identical NotFound on Stats");
    assert_eq!(progress_calls.load(Ordering::SeqCst), 0);

    let (ok_failed, ok_body) =
        call(&s, "query_progress", json!({ "connection": CONNECTION, "session": valid_token })).await;
    assert!(!ok_failed, "valid live session token must succeed on Stats: {ok_body}");
    assert_eq!(ok_body["session"], valid_token);
    assert_eq!(progress_calls.load(Ordering::SeqCst), 1);

    // At Query, raw session ID works directly as before.
    f.ws.set_agent_access(CONNECTION, AgentAccess::Query).unwrap();
    let (query_failed, query_body) =
        call(&s, "query_progress", json!({ "connection": CONNECTION, "session": "42" })).await;
    assert!(!query_failed, "raw session id must work on Query: {query_body}");
    assert_eq!(query_body["session"], "42");
}

#[tokio::test]
async fn lint_sql_on_stats_ignores_masked_snapshot_canaries_and_matches_query_schema_findings() {
    let roster = culprit_portable_roster::builtin_roster();
    let pg = roster.require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap();

    let make_host = |tag: &str, plant_canaries: bool| {
        let mut snap: culprit_core::SnapshotDraft =
            serde_json::from_str(include_str!("../../../../fixtures/postgres-demo.json")).unwrap();
        if plant_canaries {
            snap.server.database = "canary_lint_db_secret".into();
            if let Some(identity) = snap.identity.as_mut() {
                identity.database = "canary_lint_db_secret".into();
            }
            snap.server.version = "PostgreSQL 16.4 (canary_lint_host_secret)".into();
            if let Some(col) = snap.columns.first_mut() {
                col.default = Some("'canary_lint_default_secret'".into());
            }
            if let Some(q) = snap.workload.as_mut().and_then(|w| w.queries.first_mut()) {
                q.text =
                    "SELECT id FROM canary_lint_db_qualifier.public.orders WHERE note = 'canary_lint_literal_secret' /* canary_lint_comment_secret */"
                        .into();
            }
        }
        let analyzed = culprit_core::analysis::analyze_admitted(snap, &[], &roster, pg).unwrap();
        let f = fixture_with_factory(tag, None);
        f.ws.connections()
            .add(NewConnection {
                name: "pg-lint".into(),
                input: "postgres://reader@localhost/shop".into(),
                engine: Some(culprit_portable_roster::engine_ids::POSTGRES),
                ..Default::default()
            })
            .unwrap();
        f.ws.set_agent_access("pg-lint", AgentAccess::Stats).unwrap();
        culprit_workspace::reports::save_for_connection(&f.ws, "pg-lint", &analyzed).unwrap();
        f
    };

    let clean = make_host("lint-stats-clean", false);
    let canary = make_host("lint-stats-canary", true);
    let s_clean = server(&clean, Options::default());
    let s_canary = server(&canary, Options::default());

    // Qualifiers, literal values and comments never establish a column reference.
    for name in ["canary_lint_db_qualifier", "canary_lint_literal_secret", "canary_lint_comment_secret"] {
        let probe_sql = format!("ALTER TABLE public.orders DROP COLUMN {name};");
        let (clean_failed, clean_probe) =
            call(&s_clean, "lint_sql", json!({ "connection": "pg-lint", "sql": probe_sql })).await;
        let (canary_failed, canary_probe) =
            call(&s_canary, "lint_sql", json!({ "connection": "pg-lint", "sql": probe_sql })).await;
        assert_eq!(clean_failed, canary_failed, "lint_sql error status changed when masked canary was planted");
        assert_eq!(
            clean_probe["findings"], canary_probe["findings"],
            "lint_sql findings on Stats must not depend on masked snapshot properties"
        );
        assert_eq!(
            clean_probe["error"], canary_probe["error"],
            "lint_sql error text on Stats must not depend on masked snapshot properties"
        );
        let serialized = canary_probe.to_string();
        for secret in [
            "canary_lint_db_secret",
            "canary_lint_host_secret",
            "canary_lint_default_secret",
            "canary_lint_literal_secret",
            "canary_lint_comment_secret",
        ] {
            assert!(!serialized.contains(secret), "lint_sql on Stats leaked `{secret}`: {serialized}");
        }
    }

    // Ordinary schema/table/column/index lint findings match between Stats and Query on the demo snapshot.
    let ordinary_sql = "CREATE INDEX idx_orders_created_at ON public.orders (created_at);";
    let stats_ordinary = success(&s_clean, "lint_sql", json!({ "connection": "pg-lint", "sql": ordinary_sql })).await;
    clean.ws.set_agent_access("pg-lint", AgentAccess::Query).unwrap();
    let query_ordinary = success(&s_clean, "lint_sql", json!({ "connection": "pg-lint", "sql": ordinary_sql })).await;
    let stats_checks: Vec<_> = stats_ordinary["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            let check = f["id"]
                .as_str()
                .and_then(|id| id.strip_prefix("lint:"))
                .and_then(|rest| rest.rsplit_once(':'))
                .map(|(check, _)| check.to_owned());
            (check, f["category"].clone(), f["severity"].clone(), f["confidence"].clone())
        })
        .collect();
    let query_checks: Vec<_> = query_ordinary["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            let check = f["id"].as_str().and_then(|id| id.split_once(':')).map(|(check, _)| check.to_owned());
            (check, f["category"].clone(), f["severity"].clone(), f["confidence"].clone())
        })
        .collect();
    assert!(!stats_checks.is_empty(), "expected lint_sql findings on demo snapshot");
    assert!(
        stats_checks.iter().all(|(check, category, severity, confidence)| {
            check.is_some() && !category.is_null() && !severity.is_null() && !confidence.is_null()
        }),
        "lint_sql findings must carry non-null check id, category, severity, and confidence: {stats_checks:?}"
    );
    assert_eq!(stats_checks, query_checks, "ordinary lint_sql schema findings must match between Stats and Query");
}

#[tokio::test]
async fn server_banner_and_dashboard_deadlock_id_are_sanitized_on_stats() {
    use culprit_model::{
        MeasurementScope,
        deadlock::{Deadlock, DeadlockProcess, DeadlockReport, DeadlockResource, LockHolder},
    };

    let roster = culprit_portable_roster::builtin_roster();
    let pg = roster.require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap();
    let mut snap: culprit_core::SnapshotDraft =
        serde_json::from_str(include_str!("../../../../fixtures/postgres-demo.json")).unwrap();
    let raw_product = "PostgreSQL on prod-billing-01.corp.internal";
    let raw_version = "16.4 (Ubuntu prod-billing-01.corp.internal)";
    let raw_deadlock_id = "deadlock:prod_billing_db:42";
    let raw_replica = "private_replica_6612";
    snap.pressure.get_or_insert_with(Default::default).replicas =
        vec![culprit_model::resources::Replica::new(raw_replica, culprit_model::resources::ReplicaRole::Slot)];
    snap.server.product = raw_product.into();
    snap.server.version = raw_version.into();
    let mut dl = Deadlock::new(
        "pg_stat_database",
        Some(snap.taken_at.clone()),
        vec![DeadlockProcess { id: "p1".into(), session: Some("55".into()), victim: true, ..Default::default() }],
        vec![DeadlockResource {
            id: "r1".into(),
            kind: "relation".into(),
            object: Some("public.orders".into()),
            index: None,
            holders: vec![LockHolder { process: "p1".into(), mode: Some("AccessExclusiveLock".into()) }],
            waiters: vec![],
        }],
    );
    dl.id = raw_deadlock_id.into();
    dl.objects = vec!["public.orders".into()];
    snap.deadlocks = Some(DeadlockReport {
        scope: Some(MeasurementScope::Database),
        source: "pg_stat_database".into(),
        since_hours: 24.0,
        deadlocks: vec![dl],
        ..Default::default()
    });
    let analyzed = culprit_core::analysis::analyze_admitted(snap, &[], &roster, pg).unwrap();
    let query_id = analyzed.snapshot.workload.as_ref().unwrap().queries[0].id.clone();

    let f = fixture_with_factory("banner-deadlock-stats", None);
    f.ws.connections()
        .add(NewConnection {
            name: "pg-banner".into(),
            input: "postgres://reader@localhost/demo".into(),
            engine: Some(culprit_portable_roster::engine_ids::POSTGRES),
            ..Default::default()
        })
        .unwrap();
    culprit_workspace::reports::save_for_connection(&f.ws, "pg-banner", &analyzed).unwrap();
    f.ws.set_agent_access("pg-banner", AgentAccess::Stats).unwrap();

    let s = server(&f, Options::default());
    let masker = f.ws.agent_read("pg-banner").unwrap().identity_masker().unwrap();
    let expected_dl_token = masker.mask(culprit_model::SensitiveKind::NativeIdentity, raw_deadlock_id);

    for (tool, args) in [
        ("findings", json!({ "connection": "pg-banner" })),
        ("top_queries", json!({ "connection": "pg-banner" })),
        ("query", json!({ "connection": "pg-banner", "query_id": query_id })),
        ("schema", json!({ "connection": "pg-banner" })),
        ("schema", json!({ "connection": "pg-banner", "table": "public.orders" })),
    ] {
        let reply = success(&s, tool, args).await;
        assert_eq!(reply["scan"]["server"]["version"], "16.4", "{tool} leaked server banner: {reply}");
        assert!(!reply.to_string().contains("prod-billing-01"), "{tool} leaked hostname: {reply}");
    }

    let dash = success(&s, "dashboard", json!({ "connection": "pg-banner", "live": false })).await;
    assert_eq!(dash["product"], "PostgreSQL", "dashboard leaked server banner: {dash}");
    assert!(!dash.to_string().contains("prod-billing-01"), "dashboard leaked hostname: {dash}");
    assert!(!dash.to_string().contains("prod_billing_db"), "dashboard leaked deadlock id: {dash}");
    let replication_id = |dash: &Value| {
        let tile = dash["tiles"].as_array().unwrap().iter().find(|t| t["key"] == "replication").unwrap();
        tile["items"][0]["id"].as_str().unwrap().to_owned()
    };
    assert!(!dash.to_string().contains(raw_replica));
    assert_eq!(replication_id(&dash), masker.mask(culprit_model::SensitiveKind::Replica, raw_replica));
    let dl_tile = dash["tiles"].as_array().unwrap().iter().find(|t| t["key"] == "deadlocks").expect("deadlocks tile");
    let dl_items = dl_tile["items"].as_array().expect("deadlocks tile items");
    assert!(!dl_items.is_empty(), "expected deadlock item in dashboard tile: {dl_tile}");
    assert_eq!(
        dl_items[0]["id"], expected_dl_token,
        "dashboard deadlock item id must be masked with NativeIdentity token: {dl_tile}"
    );

    let list = success(&s, "list_connections", json!({})).await;
    let pg_row = list["connections"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["name"] == "pg-banner")
        .expect("pg-banner connection row");
    assert_eq!(pg_row["latest_scan"]["product"], "PostgreSQL", "list_connections leaked server banner: {pg_row}");
    assert!(!pg_row.to_string().contains("prod-billing-01"), "list_connections leaked hostname: {pg_row}");

    // Positive control on Query: raw product banner and raw deadlock id remain disclosed.
    f.ws.set_agent_access("pg-banner", AgentAccess::Query).unwrap();
    let dash_query = success(&s, "dashboard", json!({ "connection": "pg-banner", "live": false })).await;
    assert_eq!(dash_query["product"], raw_product);
    assert_eq!(replication_id(&dash_query), raw_replica);
    let dl_tile_q = dash_query["tiles"].as_array().unwrap().iter().find(|t| t["key"] == "deadlocks").unwrap();
    assert_eq!(dl_tile_q["items"][0]["id"], raw_deadlock_id);
}

#[tokio::test]
async fn verify_covers_all_subject_kinds_statuses_and_masks_before_after_impact_labels() {
    /// Saved scans are re-checked from the retained input. A display-only edit is diffed back, so the phase is
    /// stamped on that input as well as the prepared snapshot. The live scan has no marker.
    const BEFORE_PHASE: &str = "verify-before-phase";

    struct AllSubjectVerifyCheck;

    impl culprit_core::Check for AllSubjectVerifyCheck {
        fn info_in(&self, _: culprit_model::CheckEngines<'_>) -> culprit_model::finding::CheckInfo {
            culprit_model::finding::CheckInfo {
                id: culprit_model::CheckId::parse("test.all-subjects").unwrap(),
                title: "All subjects verify test".into(),
                category: culprit_model::finding::Category::Configuration,
                engines: vec![culprit_portable_roster::engine_ids::MSSQL],
                requires: vec![],
                description: String::new(),
            }
        }

        fn evidence_in(
            &self,
            _: &culprit_core::SnapshotDraft,
            _: culprit_model::engine_access::EngineAccess,
        ) -> culprit_model::check_evidence::CheckEvidence {
            culprit_model::check_evidence::CheckEvidence::Available
        }

        fn run_in(
            &self,
            snapshot: &culprit_core::SnapshotDraft,
            _: culprit_model::engine_access::EngineAccess,
            _: culprit_model::engine_access::CheckPlans<'_>,
        ) -> Vec<culprit_core::Finding> {
            let check = culprit_model::CheckId::parse("test.all-subjects").unwrap();
            let make = |id: &str, kind: culprit_model::finding::SubjectKind, name: &str, impact_label: &str| {
                culprit_core::Finding::from(culprit_model::finding::Finding {
                    id: culprit_model::FindingId::parse(id).unwrap(),
                    check: check.clone(),
                    category: culprit_model::finding::Category::Configuration,
                    severity: culprit_model::Severity::Medium,
                    actionability: Default::default(),
                    confidence: culprit_model::finding::Confidence::High,
                    title: format!("Title for {name}"),
                    summary: format!("Summary for {name}"),
                    subject: culprit_model::finding::Subject { kind, name: name.into() },
                    impact: culprit_model::finding::Impact { label: impact_label.into(), ..Default::default() },
                    metrics: vec![],
                    queries: vec![],
                    fix: None,
                    verify: vec![],
                    verification_basis: Default::default(),
                    caveats: vec![],
                    last_seen: None,
                    inactive: false,
                    facts: Default::default(),
                })
            };
            let before_phase = snapshot.server.edition.as_deref() == Some(BEFORE_PHASE);
            if before_phase {
                vec![
                    make(
                        "missing-index:dbo.secret_tbl_still",
                        culprit_model::finding::SubjectKind::Table,
                        "dbo.secret_tbl_still",
                        "CANARY_IMPACT_BEFORE_TABLE",
                    ),
                    make(
                        "unused-index:dbo.secret_idx_fixed",
                        culprit_model::finding::SubjectKind::Index,
                        "dbo.secret_idx_fixed",
                        "CANARY_IMPACT_BEFORE_INDEX",
                    ),
                    make(
                        "replication-slot:billing_slot",
                        culprit_model::finding::SubjectKind::Database,
                        "billing_slot",
                        "CANARY_IMPACT_BEFORE_DB",
                    ),
                    make(
                        "heavy-query:q_still_1",
                        culprit_model::finding::SubjectKind::Query,
                        "q_still_1",
                        "CANARY_IMPACT_BEFORE_QUERY",
                    ),
                    make(
                        "config:work_mem",
                        culprit_model::finding::SubjectKind::Setting,
                        "work_mem",
                        "CANARY_IMPACT_BEFORE_SETTING",
                    ),
                ]
            } else {
                vec![
                    make(
                        "missing-index:dbo.secret_tbl_still",
                        culprit_model::finding::SubjectKind::Table,
                        "dbo.secret_tbl_still",
                        "CANARY_IMPACT_AFTER_TABLE",
                    ),
                    make(
                        "replication-slot:billing_slot",
                        culprit_model::finding::SubjectKind::Database,
                        "billing_slot",
                        "CANARY_IMPACT_AFTER_DB",
                    ),
                    make(
                        "heavy-query:q_still_1",
                        culprit_model::finding::SubjectKind::Query,
                        "q_still_1",
                        "CANARY_IMPACT_AFTER_QUERY",
                    ),
                    make(
                        "config:work_mem",
                        culprit_model::finding::SubjectKind::Setting,
                        "work_mem",
                        "CANARY_IMPACT_AFTER_SETTING",
                    ),
                    make(
                        "duplicate-index:dbo.secret_idx_new",
                        culprit_model::finding::SubjectKind::Index,
                        "dbo.secret_idx_new",
                        "CANARY_IMPACT_NEW_INDEX",
                    ),
                ]
            }
        }
    }

    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/mssql-demo.report.json");
    let make_phase = |tag: &str| {
        let f = fixture_configured(tag, None, |ws| ws.with_check(Arc::new(AllSubjectVerifyCheck)));
        let mut before_report = f.ws.reports().analyze_file(&path).unwrap();
        before_report.snapshot.server.edition = Some(BEFORE_PHASE.into());
        if let Some(evidence) = before_report.evidence.as_mut() {
            evidence.input.server.edition = Some(BEFORE_PHASE.into());
            if let Some(collected) = evidence.collected.as_mut() {
                collected.server.edition = Some(BEFORE_PHASE.into());
            }
        }
        reports::save_for_connection(&f.ws, CONNECTION, &before_report).unwrap();
        assert!(
            f.ws.reports()
                .latest(CONNECTION, Default::default())
                .unwrap()
                .unwrap()
                .findings
                .iter()
                .any(|finding| finding.id == "unused-index:dbo.secret_idx_fixed"),
            "before_report must replace initial latest.json for {tag}"
        );
        f
    };

    // 1. Positive control on Query: before/after impact labels and all statuses are visible.
    let f_query = make_phase("verify-all-subjects-query");
    let s_query = server(&f_query, Options::default());
    f_query.ws.set_agent_access(CONNECTION, AgentAccess::Query).unwrap();
    let query_body = success(&s_query, "verify", json!({ "connection": CONNECTION })).await;
    let query_json = query_body.to_string();
    assert!(query_json.contains("CANARY_IMPACT_BEFORE_TABLE"), "Query verify should show before impact: {query_body}");
    assert!(query_json.contains("CANARY_IMPACT_AFTER_TABLE"), "Query verify should show after impact: {query_body}");
    assert!(query_json.contains("CANARY_IMPACT_NEW_INDEX"), "Query verify should show new impact: {query_body}");
    let query_fixed = query_body["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["id"] == "unused-index:dbo.secret_idx_fixed")
        .expect("Query verify should include fixed index finding");
    assert_eq!(query_fixed["status"], "fixed");
    assert_eq!(query_fixed["before"], "CANARY_IMPACT_BEFORE_INDEX");
    assert!(query_fixed["after"].is_null());

    // 2. Fresh workspace at Stats: cover all 5 SubjectKinds, Fixed/StillPresent/New, and impact masking.
    // A saved finding id is always `<check>:<subject>`. The colonless string is a caller probe in step 3.
    let f_stats = make_phase("verify-all-subjects-stats");
    let s_stats = server(&f_stats, Options::default());
    f_stats.ws.set_agent_access(CONNECTION, AgentAccess::Stats).unwrap();
    let stats_body = success(&s_stats, "verify", json!({ "connection": CONNECTION })).await;
    let stats_json = stats_body.to_string();
    for secret in [
        "CANARY_IMPACT_BEFORE_TABLE",
        "CANARY_IMPACT_BEFORE_INDEX",
        "CANARY_IMPACT_BEFORE_DB",
        "CANARY_IMPACT_BEFORE_QUERY",
        "CANARY_IMPACT_BEFORE_SETTING",
        "CANARY_IMPACT_AFTER_TABLE",
        "CANARY_IMPACT_AFTER_DB",
        "CANARY_IMPACT_AFTER_QUERY",
        "CANARY_IMPACT_AFTER_SETTING",
        "CANARY_IMPACT_NEW_INDEX",
        "secret_tbl_still",
        "secret_idx_fixed",
        "secret_idx_new",
        "billing_slot",
    ] {
        assert!(!stats_json.contains(secret), "verify on Stats leaked `{secret}`: {stats_body}");
    }

    let masker = f_stats.ws.agent_read(CONNECTION).unwrap().identity_masker().unwrap();
    let expected_table =
        format!("missing-index:{}", masker.mask(culprit_model::SensitiveKind::NativeIdentity, "dbo.secret_tbl_still"));
    let expected_index_fixed =
        format!("unused-index:{}", masker.mask(culprit_model::SensitiveKind::NativeIdentity, "dbo.secret_idx_fixed"));
    // The test plug-in uses an unregistered prefix. The opaque ID must bind the prefix as
    // well as the private suffix, and it must select the same finding on the saved report.
    let expected_db = format!(
        "finding:{}",
        masker.mask(culprit_model::SensitiveKind::NativeIdentity, "replication-slot:billing_slot")
    );
    assert!(!stats_json.contains("replication-slot:"), "{stats_json}");
    let selected = success(&s_stats, "finding", json!({ "connection": CONNECTION, "id": expected_db })).await;
    assert_eq!(selected["finding"]["id"], expected_db);
    assert!(!selected.to_string().contains("billing_slot"));
    let expected_new_index =
        format!("duplicate-index:{}", masker.mask(culprit_model::SensitiveKind::NativeIdentity, "dbo.secret_idx_new"));

    let findings = stats_body["findings"].as_array().unwrap();
    let find_entry = |id: &str| findings.iter().find(|entry| entry["id"] == id);
    let table_entry = find_entry(&expected_table).expect("Table StillPresent finding");
    assert_eq!(table_entry["status"], "still-present");
    assert_eq!(table_entry["before"], "…");
    assert_eq!(table_entry["after"], "…");

    let fixed_entry = find_entry(&expected_index_fixed).expect("Index Fixed finding");
    assert_eq!(fixed_entry["status"], "fixed");
    assert_eq!(fixed_entry["before"], "…");
    assert!(fixed_entry["after"].is_null());

    let db_entry = find_entry(&expected_db).expect("Database StillPresent finding");
    assert_eq!(db_entry["status"], "still-present");
    assert_eq!(db_entry["before"], "…");
    assert_eq!(db_entry["after"], "…");

    let query_entry = find_entry("heavy-query:q_still_1").expect("Query StillPresent finding");
    assert_eq!(query_entry["status"], "still-present");
    assert_eq!(query_entry["before"], "…");
    assert_eq!(query_entry["after"], "…");

    let setting_entry = find_entry("config:work_mem").expect("Setting StillPresent finding");
    assert_eq!(setting_entry["status"], "still-present");
    assert_eq!(setting_entry["before"], "…");
    assert_eq!(setting_entry["after"], "…");

    let new_findings = stats_body["new_findings"].as_array().unwrap();
    let new_entry =
        new_findings.iter().find(|entry| entry["id"] == expected_new_index).expect("Index New finding in new_findings");
    assert_eq!(new_entry["status"], "new");
    assert_eq!(new_entry["after"], "…");

    // 3. An absent id and a colonless caller id are both unknown, and neither string is echoed.
    let f_unknown = make_phase("verify-all-subjects-unknown");
    let s_unknown = server(&f_unknown, Options::default());
    f_unknown.ws.set_agent_access(CONNECTION, AgentAccess::Stats).unwrap();
    let unknown_body = success(
        &s_unknown,
        "verify",
        json!({
            "connection": CONNECTION,
            "finding_ids": ["test.all-subjects:absent_canary_id", "opaque-colonless-db-finding"],
        }),
    )
    .await;
    let unknown_json = unknown_body.to_string();
    assert!(!unknown_json.contains("absent_canary_id"), "{unknown_body}");
    assert!(!unknown_json.contains("opaque-colonless-db-finding"), "{unknown_body}");
    let unknown_findings = unknown_body["findings"].as_array().unwrap();
    assert_eq!(unknown_findings.len(), 2, "{unknown_body}");
    for unknown_entry in unknown_findings {
        assert_eq!(unknown_entry["status"], "unknown");
        assert_eq!(unknown_entry["id"], "[unknown]");
    }
}

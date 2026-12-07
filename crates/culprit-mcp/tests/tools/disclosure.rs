use super::*;
use std::sync::{Mutex, mpsc};

const CONNECTION: &str = "replay-demo";
const QUERY_ID: &str = "263";
const SQL: &str = "SELECT total FROM shop.orders WHERE label = N'private-order' AND id = 84621";
const MASKED: &str = "SELECT total FROM shop.orders WHERE label = N'?' AND id = ?";
const PARAMETERS: &str = "@p int = 84621";
const COMPILED: &str = "@p = N'private-compiled'";
const FIX_CONNECTION: &str = "local-orders";
const UNBOUND_FIX_SQL: &str = "SELECT $label$fixture_literal$label$";

#[derive(Clone, Copy, PartialEq)]
enum LivePause {
    Provider,
    Shutdown,
}

struct ReadGate {
    live_pause: LivePause,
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
impl Provider for LiveReplay {
    fn engine(&self) -> culprit_core::ResolvedEngine {
        self.inner.engine()
    }
    async fn probe(&self) -> Result<ServerInfo> {
        self.inner.probe().await
    }
    async fn acquire(&self, name: &str, options: &SnapshotOptions) -> Result<culprit_core::SnapshotAcquisition> {
        self.inner.acquire(name, options).await
    }
    async fn run(&self, sql: &str, limit: usize) -> Result<ResultSet> {
        self.inner.run(sql, limit).await
    }
    async fn explain(&self, _: &str, _: ExplainMode) -> Result<Plan> {
        Ok(self.inner.report.snapshot.workload.as_ref().unwrap().query(QUERY_ID).unwrap().plan.clone().unwrap())
    }
    async fn stored_plan(&self, _: &str, _: &str) -> Result<Option<Plan>> {
        Ok(None)
    }
    fn source_shutdown(&self) -> culprit_core::telemetry::SourceShutdown {
        // Live has already validated the native route. Finalization still precedes MCP publication.
        if let Some(gate) = self.gate.as_ref().filter(|gate| gate.live_pause == LivePause::Shutdown) {
            gate.pause();
        }
        self.inner.source_shutdown()
    }
    async fn live(&self) -> Result<LiveState> {
        if let Some(gate) = self.gate.as_ref().filter(|gate| gate.live_pause == LivePause::Provider) {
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
    let factory: culprit_workspace::ProviderFactory =
        Arc::new(move |_, _| Ok(Box::new(LiveReplay { inner: Replay { report: replay.clone() }, gate: gate.clone() })));
    let f = fixture_with_factory(tag, Some(factory));
    reports::save_for_connection(&f.ws, CONNECTION, &saved).unwrap();
    f
}

async fn success(server: &CulpritMcp, tool: &str, args: Value) -> Value {
    let (error, value) = call(server, tool, args).await;
    assert!(!error, "{tool}: {value}");
    value
}

// SHA-256 of the entire canonical JSON response for this replay at base commit 06000207.
fn assert_base_response(response: &Value, expected: &str) {
    assert_eq!(culprit_core::telemetry::digest(response.to_string().as_bytes()), expected, "{response}");
}

fn assert_no_literals(response: &Value) {
    for value in ["private-order", "84621", "private-tree", "private-compiled"] {
        assert!(!response.to_string().contains(value), "Stats disclosed {value}");
    }
}

struct UnboundFix;

impl UnboundFix {
    fn check_id() -> culprit_core::CheckId {
        culprit_core::CheckId::parse("test.unbound-fix").unwrap()
    }
}

impl culprit_core::Check for UnboundFix {
    fn info_in(&self, _: culprit_core::CheckEngines<'_>) -> culprit_core::CheckInfo {
        culprit_core::CheckInfo {
            id: Self::check_id(),
            title: "Test fix".into(),
            category: culprit_core::Category::Configuration,
            engines: vec![culprit_core::engine_ids::SQLITE],
            requires: vec![],
            description: String::new(),
        }
    }

    fn run_in(
        &self,
        _: &culprit_core::SnapshotDraft,
        _: culprit_core::EngineAccess,
        _: culprit_core::CheckPlans<'_>,
    ) -> Vec<culprit_core::Finding> {
        let check = Self::check_id();
        let finding = culprit_model::finding::Finding {
            id: culprit_core::FindingId::new(&check, "orders").unwrap(),
            check,
            category: culprit_core::Category::Configuration,
            severity: culprit_core::Severity::Low,
            actionability: Default::default(),
            confidence: culprit_core::Confidence::Medium,
            title: "Test fix".into(),
            summary: "Review the statement".into(),
            subject: culprit_core::Subject { kind: culprit_core::SubjectKind::Database, name: "orders".into() },
            impact: Default::default(),
            metrics: vec![],
            queries: vec![],
            fix: Some(culprit_core::Fix {
                summary: "Review the statement".into(),
                sql: Some(UNBOUND_FIX_SQL.into()),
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

fn unbound_fix_fixture(tag: &str) -> (Fixture, culprit_core::Finding) {
    let f = fixture_configured(tag, None, |ws| ws.with_check(Arc::new(UnboundFix)));
    f.ws.add_connection(NewConnection {
        name: FIX_CONNECTION.into(),
        input: "orders.db".into(),
        engine: Some(culprit_core::engine_ids::SQLITE),
        auth: Some(AuthKind::NONE),
        ..Default::default()
    })
    .unwrap();
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/sqlite-demo.json");
    let report = f.ws.analyze_file(&fixture).unwrap();
    reports::save_for_connection(&f.ws, FIX_CONNECTION, &report).unwrap();
    let finding = report.findings.into_iter().find(|f| f.check == "test.unbound-fix").unwrap();
    assert_eq!(finding.fix.as_ref().unwrap().sql.as_deref(), Some(UNBOUND_FIX_SQL));
    (f, finding)
}

#[tokio::test]
async fn finding_list_detail_and_export_disclose_fix_sql_by_current_grant() {
    let (f, finding) = unbound_fix_fixture("unbound-fix");
    let server = server(&f, Options::default());
    let id = finding.id.as_str();
    let list_args = json!({"connection": FIX_CONNECTION, "limit": 100});
    let detail_args = json!({"connection": FIX_CONNECTION, "id": id});
    let export_args = json!({"connection": FIX_CONNECTION, "finding_id": id, "redact": false});

    f.ws.set_agent_access(FIX_CONNECTION, AgentAccess::Query).unwrap();
    let mut original_list = success(&server, "findings", list_args.clone()).await;
    let entries = original_list["findings"].as_array_mut().unwrap();
    assert!(entries.iter().any(|entry| entry["id"] == id));
    for entry in entries {
        assert!(entry.get("fix").is_none() && entry.get("fix_sql").is_none());
        for field in ["title", "impact"] {
            if entry[field] != "" {
                entry[field] = json!("…");
            }
        }
    }
    let mut original_detail = success(&server, "finding", detail_args.clone()).await;
    assert_eq!(original_detail["id"], id);
    assert_eq!(original_detail["severity"], json!(finding.severity));
    assert_eq!(original_detail["fix_sql"], UNBOUND_FIX_SQL);
    assert!(original_detail["brief"].as_str().unwrap().contains(UNBOUND_FIX_SQL));
    let original = success(&server, "export_finding", export_args.clone()).await;
    assert_eq!(original["redacted"], false);
    let original_markdown = original["markdown"].as_str().unwrap();
    assert!(original_markdown.contains(UNBOUND_FIX_SQL));

    f.ws.set_agent_access(FIX_CONNECTION, AgentAccess::Stats).unwrap();
    if original_list["scan"]["headline"] != "" {
        original_list["scan"]["headline"] = json!("…");
    }
    let stats_list = success(&server, "findings", list_args).await;
    assert!(!stats_list.to_string().contains("orders"), "redacted findings list leaked table name: {stats_list}");
    let stats_entry = stats_list["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["id"].as_str().is_some_and(|s| s.starts_with("test.unbound-fix:redacted-")))
        .expect("redacted findings list must carry tokenized finding id");
    let tokenized_id = stats_entry["id"].as_str().unwrap().to_owned();
    assert_ne!(tokenized_id, id);
    let orig_entry = original_list["findings"].as_array().unwrap().iter().find(|entry| entry["id"] == id).unwrap();
    for field in ["severity", "confidence", "category", "title", "impact", "db_time_pct", "inactive"] {
        assert_eq!(stats_entry[field], orig_entry[field], "field {field} must match across levels");
    }

    let stats_detail = success(&server, "finding", json!({"connection": FIX_CONNECTION, "id": &tokenized_id})).await;
    assert!(!stats_detail.to_string().contains("orders"), "redacted finding detail leaked table name: {stats_detail}");
    original_detail["id"] = json!(&tokenized_id);
    original_detail["title"] = json!("…");
    original_detail["brief"] = json!("…");
    original_detail["fix_sql"] = Value::Null;
    assert_eq!(stats_detail, original_detail);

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
    let saved = reports::latest(&f.ws.connection_reports_dir(FIX_CONNECTION), None).unwrap().unwrap();
    assert_eq!(saved.findings.iter().find(|entry| entry.id == finding.id), Some(&finding));
}

#[tokio::test]
async fn dashboard_statistics_withholds_the_same_finding_fix_on_stats() {
    let (f, finding) = unbound_fix_fixture("unbound-dashboard-fix");
    let server = server(&f, Options::default());
    let args = json!({"connection": FIX_CONNECTION, "live": false});

    f.ws.set_agent_access(FIX_CONNECTION, AgentAccess::Query).unwrap();
    let full = success(&server, "dashboard", args.clone()).await;
    f.ws.set_agent_access(FIX_CONNECTION, AgentAccess::Stats).unwrap();
    let stats = success(&server, "dashboard", args).await;
    let tile = |reply: &Value| {
        reply["tiles"].as_array().unwrap().iter().find(|tile| tile["key"] == "statistics").unwrap().clone()
    };
    let full = tile(&full);
    let stats = tile(&stats);
    assert_eq!(full["items"][0]["finding_id"], finding.id.as_str());
    assert_eq!(full["fix_sql"], UNBOUND_FIX_SQL);
    let tokenized_id = stats["items"][0]["finding_id"].as_str().unwrap();
    assert!(
        tokenized_id.starts_with("test.unbound-fix:redacted-"),
        "expected tokenized finding_id, got {tokenized_id}"
    );
    assert_ne!(tokenized_id, finding.id.as_str());
    assert_eq!(stats["items"][0]["status"], full["items"][0]["status"]);
    assert_eq!(stats.get("fix_sql"), Some(&Value::Null));
    assert!(!stats.to_string().contains("fixture_literal"));
    assert!(!stats.to_string().contains("orders"), "redacted dashboard tile leaked table name: {stats}");
    let resolved = success(&server, "finding", json!({"connection": FIX_CONNECTION, "id": tokenized_id})).await;
    assert_eq!(resolved["id"], tokenized_id);
}

#[tokio::test]
async fn lint_withholds_both_fix_sql_fields_on_stats() {
    let f = fixture("lint-fix-disclosure");
    let name = "lint-orders";
    f.ws.add_connection(NewConnection {
        name: name.into(),
        input: "postgresql://localhost/demo".into(),
        engine: Some(culprit_core::engine_ids::POSTGRES),
        auth: Some(AuthKind::NONE),
        ..Default::default()
    })
    .unwrap();
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/postgres-demo.json");
    let report = f.ws.analyze_file(&fixture).unwrap();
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
    assert_eq!(finding["fix_sql"], expected);
    assert_eq!(finding["fix"]["sql"], expected);
    for field in ["title", "summary", "impact"] {
        if finding[field] != "" {
            finding[field] = json!("…");
        }
    }
    finding["fix"]["summary"] = json!("…");
    finding["fix"]["cost"] = json!("…");
    finding["fix"]["sql"] = Value::Null;
    finding["fix_sql"] = Value::Null;
    for step in finding["verify"].as_array_mut().unwrap() {
        if *step != "" {
            *step = json!("…");
        }
    }

    f.ws.set_agent_access(name, AgentAccess::Stats).unwrap();
    let stats = success(&s, "lint_sql", args).await;
    assert!(!stats["findings"].to_string().contains("public.orders"), "redacted lint_sql leaked object name: {stats}");
    let masker = f.ws.identity_masker();
    let orders_token = masker.mask(culprit_model::SensitiveKind::NativeIdentity, "public.orders");
    assert!(!stats.to_string().contains(&orders_token), "lint_sql must never sign caller SQL with workspace key: {stats}");
    assert!(!stats["findings"].to_string().contains("redacted-"), "lint_sql findings must not carry keyed tokens: {stats}");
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
    saved.summary.no_workload = Some(CANARY.into());
    reports::save_for_connection(&f.ws, "replay-demo", &saved).unwrap();
    let s = server(&f, Options::default());

    f.ws.set_agent_access("replay-demo", AgentAccess::Stats).unwrap();
    let top_stats = success(&s, "top_queries", json!({"connection": "replay-demo"})).await;
    assert_eq!(top_stats["note"], "…");
    assert!(!top_stats.to_string().contains(CANARY));
    let conns_stats = success(&s, "list_connections", json!({})).await;
    let demo_stats =
        conns_stats["connections"].as_array().unwrap().iter().find(|c| c["name"] == "replay-demo").unwrap();
    assert_eq!(demo_stats["latest_scan"]["no_query_history"], "…");
    assert!(!conns_stats.to_string().contains(CANARY));

    f.ws.set_agent_access("replay-demo", AgentAccess::Query).unwrap();
    let top_query = success(&s, "top_queries", json!({"connection": "replay-demo"})).await;
    assert_eq!(top_query["note"], CANARY);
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
    assert_base_response(&original, "e7c9687de1db0ae7fe438854c80fd6f2588af6f71506d800c8a7cc94ae22e2b6");
    let mut exact = args.clone();
    exact["report_id"] = json!(f.ws.report_history(CONNECTION).unwrap()[0].id);
    assert_eq!(success(&s, "query", exact).await, original);
    let row = &mut original["query"];
    assert_eq!(row["text"], SQL);
    assert_eq!(row["parameters"], PARAMETERS);
    assert_eq!(row["plan_variants"][0]["compiled_for"], COMPILED);
    assert_eq!(row["captured_plan"]["hottest"], "Nested Loops");
    row["captured_plan"]["hottest"] = json!("Join");
    row["text"] = json!(MASKED);
    row["parameters"] = json!("?");
    for variant in row["plan_variants"].as_array_mut().unwrap() {
        variant["compiled_for"] = Value::Null;
    }
    for finding in row["findings"].as_array_mut().unwrap() {
        finding["title"] = json!("…");
    }
    assert_eq!(original["scan"]["database"], "culprit_demo");
    let masked_db = f.ws.identity_masker().mask(culprit_model::SensitiveKind::DatabaseName, "culprit_demo");
    original["scan"]["database"] = json!(masked_db);
    if original["scan"]["headline"] != "" {
        original["scan"]["headline"] = json!("…");
    }
    f.ws.set_agent_access(CONNECTION, AgentAccess::Stats).unwrap();
    let stats = success(&s, "query", args).await;
    assert_no_literals(&stats);
    assert_ne!(stats["scan"]["database"], "culprit_demo");
    assert_eq!(stats, original, "measurements, findings and plan identity must match after disclosure");
}

#[tokio::test]
async fn the_plans_for_a_saved_query_keep_the_original_insights_nodes_and_recommendations() {
    let f = disclosure_fixture("plan-parity", None);
    let s = server(&f, Options::default());
    let args = json!({"connection":CONNECTION,"query_id":QUERY_ID});
    for (tool, digest) in [
        ("query_plan", "8f0d8268147746d99d029d38527cc3569046b78deec503e24cfdd591ac9d2b1d"),
        ("plan_insights", "4c1d36d4451b9ec69a6f0e6e68310877dbaa9870eb22ad89c72e08b2b49d3a2e"),
    ] {
        f.ws.set_agent_access(CONNECTION, AgentAccess::Query).unwrap();
        let mut original = success(&s, tool, args.clone()).await;
        assert_base_response(&original, digest);
        let insights = original["insights"].as_array().unwrap();
        let rules_and_nodes: Vec<_> =
            insights.iter().map(|insight| (&insight["rule"], &insight["operators"])).collect();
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
            use culprit_core::{PlanIndexHint, PlanRelationName, SqlIdent};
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
        plan.facts_mut().recorded_execution = Some(culprit_core::changes::Period {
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
        let root = &mut chain["tree"];
        assert_eq!(root["session"], "41");
        root["session"] = json!(&t41);
        assert_eq!(root["sql"], SQL);
        root["sql"] = json!(MASKED);
        let child = &mut root["blocks"][0];
        assert_eq!(child["session"], "42");
        assert_eq!(child["waits_for"], "41");
        child["session"] = json!(&t42);
        child["waits_for"] = json!(&t41);
        assert_eq!(child["sql"], "SELECT N'private-tree'");
        child["sql"] = json!("SELECT N'?'");
        let leaf = &mut child["blocks"][0];
        assert_eq!(leaf["session"], "43");
        assert_eq!(leaf["waits_for"], "42");
        leaf["session"] = json!(&t43);
        leaf["waits_for"] = json!(&t42);
        assert_eq!(leaf["sql"], SQL);
        leaf["sql"] = json!(MASKED);
    }
    original
}

#[tokio::test]
async fn live_and_blocking_disclose_only_the_permitted_session_and_tree_sql() {
    let f = disclosure_fixture("live-disclosure", None);
    let s = server(&f, Options::default());
    let args = json!({"connection":CONNECTION});
    let masker = f.ws.identity_masker();
    let mut stats_live = Value::Null;
    let mut stats_blocking = Value::Null;
    for (tool, digest) in [
        ("live", "1bf882dfd18c06390262d53902d46a8030ea09bc632ff2e4a8981a16182ce82f"),
        ("blocking", "a3b702429aefac9228bf2e42802ddf2f0df64652ef6955da606b0cffed4ecc06"),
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
    assert_eq!(chain["tree"]["blocks"][0]["session"], live_middle_id);
    assert_eq!(chain["tree"]["blocks"][0]["waits_for"], live_blocker_id);
    assert_eq!(chain["tree"]["blocks"][0]["blocks"][0]["session"], live_leaf_id);
    assert_eq!(chain["tree"]["blocks"][0]["blocks"][0]["waits_for"], live_middle_id);
}

// A saved query has no provider await. Pause inside its normal report recheck instead.
impl culprit_core::Check for ReadGate {
    fn info_in(&self, _engines: culprit_core::CheckEngines<'_>) -> culprit_core::CheckInfo {
        culprit_core::CheckInfo {
            id: culprit_core::CheckId::parse("paused-report-read").expect("declared check ID"),
            title: "Paused report read".into(),
            category: culprit_core::Category::Configuration,
            engines: vec![culprit_core::engine_ids::MSSQL],
            requires: vec![],
            description: String::new(),
        }
    }

    fn run_in(
        &self,
        _: &culprit_core::SnapshotDraft,
        _engine: culprit_core::EngineAccess,
        _plans: culprit_core::CheckPlans<'_>,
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
        LivePause::Shutdown,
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
    live_pause: LivePause,
    setup: impl FnOnce(&Workspace),
    edit: impl FnOnce(&Workspace) + Send + 'static,
) -> ((bool, Value), bool) {
    let (started, reached) = mpsc::channel();
    let (resume, receiver) = mpsc::channel();
    let gate = Arc::new(ReadGate { live_pause, started, resume: Mutex::new(receiver) });
    let f = disclosure_fixture(&format!("{tag}-{tool}"), Some(gate.clone()));
    let (s, args) = if tool == "query" {
        let workspace = Workspace::open_in(&f.dir, std::sync::Arc::new(culprit_portable_roster::builtin_roster()))
            .with_check(gate.clone());
        (CulpritMcp::new(Arc::new(workspace), options), json!({"connection":CONNECTION,"query_id":QUERY_ID}))
    } else {
        (server(&f, options), json!({"connection":CONNECTION}))
    };
    setup(&f.ws);
    let writer = Workspace::open_in(&f.dir, std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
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
        let original_id = ws.connection_id(CONNECTION).unwrap();
        ws.rename_connection(CONNECTION, "original-source").unwrap();
        ws.rename_connection("replay-hidden", CONNECTION).unwrap();
        ws.set_agent_access(CONNECTION, AgentAccess::Query).unwrap();
        assert_ne!(ws.connection_id(CONNECTION).unwrap(), original_id);
        assert_eq!(ws.connection_id("original-source").unwrap(), original_id);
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
            ws.remove_connection(CONNECTION).unwrap().report_retirement.unwrap();
            ws.rename_connection("replay-hidden", CONNECTION).unwrap();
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
            ws.rename_connection(CONNECTION, "outside").unwrap();
            ws.rename_connection("replay-hidden", CONNECTION).unwrap();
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
            LivePause::Shutdown,
            |ws| {
                ws.set_agent_access("replay-hidden", AgentAccess::Query).unwrap();
                let path = ws.paths().connections_file();
                let text = std::fs::read_to_string(&path).unwrap();
                let other = format!("id = {:?}", ws.connection_id("replay-hidden").unwrap());
                let duplicate = format!("id = {:?}", ws.connection_id(CONNECTION).unwrap());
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
            json!(culprit_core::Error::internal(culprit_core::t!("mcp.error.store_unavailable")))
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
                LivePause::Provider,
                |_| {},
                move |ws| {
                    ws.rename_connection(CONNECTION, "original-source").unwrap();
                    if occupied {
                        ws.rename_connection("replay-hidden", CONNECTION).unwrap();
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
    "CREATE INDEX by_total\n  ON shop.orders (total) WHERE label = N'?'",
    "CREATE INDEX  by_status ON shop.orders (status) WHERE code = ?",
];

#[tokio::test]
async fn audit_keeps_hypothetical_statements_and_primary_sql_for_approved_and_denied_calls() {
    let denied: culprit_workspace::ProviderFactory =
        Arc::new(|_, _| Err(culprit_core::Error::new(culprit_core::ErrorCode::PermissionDenied, "replay denied")));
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

    let masker = f.ws.identity_masker();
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
        assert_eq!(entry["title"], "…", "{entry}");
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

    let (failed, body) =
        call(&s, "export_finding", json!({ "connection": CONNECTION, "finding_id": &raw_table_id })).await;
    assert!(failed, "export_finding must refuse raw identity-bearing ID on Stats: {body}");
    assert_eq!(body["error"]["code"], "not_found");
    assert!(!body.to_string().contains(&tokenized_table_id));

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
    assert_eq!(detail["id"], tokenized_table_id);
    let query_detail = success(&s, "finding", json!({ "connection": CONNECTION, "id": &query_id })).await;
    assert_eq!(query_detail["id"], query_id);

    f.ws.set_agent_access(CONNECTION, AgentAccess::Query).unwrap();
    let granted_detail = success(&s, "finding", json!({ "connection": CONNECTION, "id": &raw_table_id })).await;
    assert_eq!(granted_detail["id"], raw_table_id);
}

#[tokio::test]
async fn every_mcp_tool_on_stats_never_computes_workspace_token_from_caller_input() {
    const CANARY: &str = "canary_caller_secret_table_9182";
    const PG_CONN: &str = "sweep-pg";

    let f = fixture("mcp-tool-no-caller-token-sweep");
    f.ws.add_connection(NewConnection {
        name: PG_CONN.into(),
        input: "postgresql://localhost/demo".into(),
        engine: Some(culprit_core::engine_ids::POSTGRES),
        auth: Some(AuthKind::NONE),
        ..Default::default()
    })
    .unwrap();
    let pg_fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/postgres-demo.json");
    let pg_report = f.ws.analyze_file(&pg_fixture).unwrap();
    reports::save_for_connection(&f.ws, PG_CONN, &pg_report).unwrap();
    f.ws.set_agent_access(CONNECTION, AgentAccess::Stats).unwrap();
    f.ws.set_agent_access(PG_CONN, AgentAccess::Stats).unwrap();

    let s = server(&f, Options::default());
    let masker = f.ws.identity_masker();
    let masker_ref = &masker;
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
    let forbidden_tokens: Vec<String> = culprit_model::SensitiveKind::ALL
        .iter()
        .flat_map(|&kind| candidates.iter().map(move |value| masker_ref.mask(kind, value)))
        .collect();

    let probes: Vec<(&str, Value)> = vec![
        ("list_connections", json!({})),
        ("scan", json!({ "connection": CONNECTION, "window": CANARY })),
        ("dashboard", json!({ "connection": CONNECTION, "window": CANARY, "live": false })),
        ("findings", json!({ "connection": CONNECTION, "report_id": CANARY })),
        ("finding", json!({ "connection": CONNECTION, "id": format!("missing-index:public.{CANARY}") })),
        ("top_queries", json!({ "connection": CONNECTION, "report_id": CANARY })),
        ("query", json!({ "connection": CONNECTION, "query_id": CANARY })),
        ("query_plan", json!({ "connection": CONNECTION, "query_id": CANARY })),
        ("plan_insights", json!({ "connection": CONNECTION, "query_id": CANARY })),
        ("last_actual_plan", json!({ "connection": CONNECTION, "query_id": CANARY })),
        ("what_changed", json!({ "connection": CONNECTION, "workload_population": CANARY })),
        ("events", json!({ "connection": CONNECTION, "since": CANARY })),
        ("cloud_metrics", json!({ "connection": CONNECTION, "since": CANARY })),
        ("mark", json!({ "connection": CONNECTION, "text": format!("deploy {CANARY}") })),
        ("explain", json!({ "connection": CONNECTION, "sql": format!("SELECT * FROM public.{CANARY} WHERE id = 1") })),
        ("live", json!({ "connection": CANARY })),
        ("blocking", json!({ "connection": CANARY })),
        ("deadlocks", json!({ "connection": CANARY })),
        ("waits", json!({ "connection": CONNECTION, "report_id": CANARY })),
        ("query_progress", json!({ "connection": CONNECTION, "session": CANARY })),
        ("schema", json!({ "connection": CONNECTION, "table": format!("public.{CANARY}") })),
        ("index_advice", json!({ "connection": CANARY })),
        ("verify", json!({ "connection": CONNECTION, "finding_ids": [format!("missing-index:public.{CANARY}"), format!("x:{CANARY}")] })),
        ("export_finding", json!({ "connection": CONNECTION, "finding_id": format!("missing-index:public.{CANARY}") })),
        ("lint_sql", json!({ "connection": PG_CONN, "sql": format!("CREATE INDEX idx_{CANARY} ON public.{CANARY} (id);") })),
        ("drift", json!({ "a": CONNECTION, "b": CANARY })),
        ("run_query", json!({ "connection": CONNECTION, "sql": format!("SELECT * FROM public.{CANARY}") })),
        ("window", json!({ "resource": CANARY })),
        ("artifacts", json!({ "resource": CANARY })),
        ("incident", json!({ "resource": CANARY })),
        ("resources", json!({ "as_of": CANARY })),
        ("fleet_attention", json!({ "as_of": CANARY })),
        ("warehouse_plan_insights", json!({ "resource": CANARY })),
        ("warehouse_plan_compare", json!({ "resource": CANARY })),
        ("analyze_capture", json!({ "connection": CONNECTION, "observation_id": CANARY, "analysis": "source_overhead" })),
        ("analyze_event_xml", json!({ "xml": format!("<event name=\"xml_deadlock_report\"><data>{CANARY}</data></event>") })),
        ("analyze_event_xel", json!({ "xel_base64": CANARY })),
    ];

    let mut seen = std::collections::BTreeSet::new();
    for (tool, args) in &probes {
        assert!(seen.insert(*tool), "duplicate tool in sweep: {tool}");
        let (failed, body) = call(&s, tool, args.clone()).await;
        if *tool == "lint_sql" {
            assert!(!failed, "lint_sql probe must exercise real lint finding generation: {body}");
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
    assert_eq!(seen.len(), 37, "sweep must cover every registered MCP tool");
}

struct TypedSubjectVerifyCheck;

impl culprit_core::Check for TypedSubjectVerifyCheck {
    fn info_in(&self, _: culprit_core::CheckEngines<'_>) -> culprit_core::CheckInfo {
        culprit_core::CheckInfo {
            id: culprit_core::CheckId::parse("test.typed-subject").unwrap(),
            title: "Typed subject test".into(),
            category: culprit_core::Category::Configuration,
            engines: vec![culprit_core::engine_ids::MSSQL],
            requires: vec![],
            description: String::new(),
        }
    }

    fn run_in(
        &self,
        _: &culprit_core::SnapshotDraft,
        _: culprit_core::EngineAccess,
        _: culprit_core::CheckPlans<'_>,
    ) -> Vec<culprit_core::Finding> {
        let check = culprit_core::CheckId::parse("test.typed-subject").unwrap();
        let make = |id: &str, kind: culprit_core::SubjectKind, name: &str| {
            culprit_core::Finding::from(culprit_model::finding::Finding {
                id: culprit_core::FindingId::parse(id).unwrap(),
                check: check.clone(),
                category: culprit_core::Category::Configuration,
                severity: culprit_core::Severity::Low,
                actionability: Default::default(),
                confidence: culprit_core::Confidence::Medium,
                title: "Typed subject finding".into(),
                summary: "Review subject masking".into(),
                subject: culprit_core::Subject { kind, name: name.into() },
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
            make("config:dbo.secret_table_heuristic_trap", culprit_core::SubjectKind::Table, "dbo.secret_table_heuristic_trap"),
            make("test.typed-subject:bucket-alpha", culprit_core::SubjectKind::Query, "bucket-alpha"),
        ]
    }
}

#[tokio::test]
async fn verify_masks_finding_ids_by_typed_subject_not_check_name_heuristic() {
    let f = fixture_configured("verify-typed-subject", None, |ws| ws.with_check(Arc::new(TypedSubjectVerifyCheck)));
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/mssql-demo.report.json");
    let analyzed = f.ws.analyze_file(&path).unwrap();
    reports::save_for_connection(&f.ws, CONNECTION, &analyzed).unwrap();
    f.ws.set_agent_access(CONNECTION, AgentAccess::Stats).unwrap();

    let s = server(&f, Options::default());
    let body = success(&s, "verify", json!({ "connection": CONNECTION })).await;
    let masker = f.ws.identity_masker();
    let expected_table_id =
        format!("config:{}", masker.mask(culprit_model::SensitiveKind::NativeIdentity, "dbo.secret_table_heuristic_trap"));
    let verified_ids: Vec<&str> = body["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|entry| entry["id"].as_str())
        .collect();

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

#[async_trait]
impl Provider for CanarySweepProvider {
    fn engine(&self) -> culprit_core::ResolvedEngine {
        self.inner.engine()
    }
    async fn probe(&self) -> Result<ServerInfo> {
        self.inner.probe().await
    }
    async fn acquire(&self, name: &str, options: &SnapshotOptions) -> Result<culprit_core::SnapshotAcquisition> {
        self.inner.acquire(name, options).await
    }
    async fn run(&self, sql: &str, limit: usize) -> Result<ResultSet> {
        self.inner.run(sql, limit).await
    }
    async fn explain(&self, sql: &str, mode: ExplainMode) -> Result<Plan> {
        self.inner.explain(sql, mode).await
    }
    async fn stored_plan(&self, query_id: &str, plan_id: &str) -> Result<Option<Plan>> {
        self.inner.stored_plan(query_id, plan_id).await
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
    async fn deadlocks_in(
        &self,
        since_hours: f64,
        _engine: culprit_core::EngineAccess,
    ) -> Result<culprit_core::DeadlockReport> {
        use culprit_core::{Deadlock, DeadlockFix, DeadlockPattern, DeadlockProcess, DeadlockReport, DeadlockResource, LockHolder, MeasurementScope};
        Ok(DeadlockReport {
            scope: Some(MeasurementScope::Database),
            source: "system_health".into(),
            since_hours,
            counted: Some(1.0),
            counted_since: Some("2026-10-11T00:00:00Z".into()),
            note: Some("CANARY_ENGINE_ERR_DEADLOCK_NOTE_3319".into()),
            deadlocks: vec![Deadlock {
                id: "deadlock-9876543-canary_secret_host_6352.internal".into(),
                at: Some("2026-10-11T12:00:00Z".into()),
                source: "system_health".into(),
                pattern: DeadlockPattern::Cycle,
                objects: vec!["canary_secret_database_8471.shop.orders".into()],
                headline: "Deadlock involving canary_secret_login_9214 on canary_secret_database_8471".into(),
                explanation: "Session 9876543 from canary_secret_app_5109".into(),
                processes: vec![DeadlockProcess {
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
                resources: vec![DeadlockResource {
                    id: "res1".into(),
                    kind: "keylock".into(),
                    object: Some("canary_secret_database_8471.shop.orders".into()),
                    index: Some("canary_secret_database_8471.shop.orders.ix_orders_cust".into()),
                    holders: vec![LockHolder { process: "9876542".into(), mode: Some("X".into()) }],
                    waiters: vec![LockHolder { process: "9876543".into(), mode: Some("S".into()) }],
                }],
                fixes: vec![DeadlockFix {
                    title: "Fix for canary_secret_table_7731".into(),
                    detail: "Detail for canary_secret_login_9214".into(),
                    sql: Some(SQL.into()),
                    finding: Some("missing-index:shop.canary_secret_table_7731(id)".into()),
                    kind: None,
                }],
            }],
            ..Default::default()
        })
    }
    async fn query_progress(&self, session: &str, _with_plan: bool) -> Result<culprit_core::QueryProgress> {
        use culprit_core::{DatabaseIdentity, DatabaseLocation};
        use culprit_core::telemetry::{CollectionTarget, NativeReadContext, SourcePartition};
        let mut progress = culprit_core::QueryProgress::unobserved(
            session,
            culprit_core::engine_ids::MSSQL,
            "2026-10-11T12:00:00Z".into(),
        );
        progress.running = Some(true);
        progress.elapsed_ms = Some(125.0);
        progress.statement = Some(SQL.into());
        progress.request_key = Some("canary_req_key_4027".into());
        progress.note = Some("CANARY_ENGINE_ERR_PROGRESS_NOTE_3319".into());
        progress.session_context = Some(Box::new(culprit_core::SessionProgressContext {
            source: "sys.dm_exec_requests".into(),
            context: NativeReadContext {
                target: CollectionTarget::Database(DatabaseIdentity {
                    engine: culprit_core::engine_ids::MSSQL,
                    database: "canary_secret_database_8471".into(),
                    location: DatabaseLocation::Server {
                        host: "canary_secret_host_6352.internal".into(),
                        port: 1433,
                        instance: None,
                    },
                    incarnation: None,
                }),
                partition: SourcePartition::Target,
                observed_from: "2026-10-11T11:59:00Z".into(),
                observed_until: "2026-10-11T12:01:00Z".into(),
                database_writable: Some(true),
            },
            observed_at: "2026-10-11T12:00:00Z".into(),
            session: session.into(),
            database: "canary_secret_database_8471".into(),
        }));
        Ok(progress)
    }
    async fn period_stats(
        &self,
        baseline: &culprit_core::changes::Period,
        recent: &culprit_core::changes::Period,
        _population: Option<&culprit_core::telemetry::NativeIdentity>,
    ) -> Result<Option<culprit_core::changes::PeriodData>> {
        use culprit_core::changes::{PeriodData, PeriodStats, QueryPeriods};
        Ok(Some(PeriodData {
            source: culprit_core::TimelineSource::IntervalHistory,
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
        _engine: culprit_core::EngineAccess,
    ) -> Result<Vec<culprit_core::events::ChangeEvent>> {
        let mut ev = culprit_core::events::ChangeEvent::new(
            culprit_core::EventKind::Mark,
            culprit_core::EventSource::Mark,
            "canary_secret_app_5109",
            "2026-10-11T11:30:00Z",
            "Deploy by canary_secret_login_9214",
        )
        .table("canary_secret_database_8471.shop.orders")
        .object("canary_secret_app_5109")
        .detail("CANARY_ENGINE_ERR_EVENT_DETAIL_3319");
        ev.by = Some("canary_secret_login_9214".into());
        Ok(vec![ev])
    }
}

struct CanaryFindingCheck;

impl culprit_core::Check for CanaryFindingCheck {
    fn info_in(&self, _: culprit_core::CheckEngines<'_>) -> culprit_core::CheckInfo {
        culprit_core::CheckInfo {
            id: culprit_core::CheckId::parse("test.canary-table").unwrap(),
            title: "Canary table finding".into(),
            category: culprit_core::Category::Indexes,
            engines: vec![culprit_core::engine_ids::MSSQL],
            requires: vec![],
            description: String::new(),
        }
    }
    fn run_in(
        &self,
        _: &culprit_core::SnapshotDraft,
        _: culprit_core::EngineAccess,
        _: culprit_core::CheckPlans<'_>,
    ) -> Vec<culprit_core::Finding> {
        let check = culprit_core::CheckId::parse("test.canary-table").unwrap();
        vec![culprit_core::Finding::from(culprit_model::finding::Finding {
            id: culprit_core::FindingId::new(&check, "shop.canary_secret_table_7731").unwrap(),
            check,
            category: culprit_core::Category::Indexes,
            severity: culprit_core::Severity::High,
            actionability: Default::default(),
            confidence: culprit_core::Confidence::High,
            title: "Missing index on shop.canary_secret_table_7731".into(),
            summary: "Reads scan shop.canary_secret_table_7731".into(),
            subject: culprit_core::Subject {
                kind: culprit_core::SubjectKind::Table,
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
            facts: Default::default(),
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
    const CANARY_CONN: &str = "canary-primary";
    const CANARY_STAGING: &str = "canary-staging";

    let mut base = report();
    base.snapshot.id = "custom_scan_canary_secret_database_8471".into();
    base.snapshot.server.database = DATABASE_CANARY.into();
    base.snapshot.server.version = format!("16.0.4295.3 ({HOST_CANARY})");
    if let Some(identity) = base.snapshot.identity.as_mut() {
        identity.database = DATABASE_CANARY.into();
    }
    if let Some(source) = base
        .snapshot
        .sources
        .iter_mut()
        .find(|source| source.source == culprit_core::source_id::TABLES)
    {
        source.state = culprit_core::SourceState::Partial;
        source.reason = Some(culprit_core::LocalizedText::raw("CANARY_ENGINE_ERR_TABLES_SOURCE_3319"));
    }
    base.snapshot.tables[0].mssql_mut().full_text = Some(culprit_core::telemetry::MssqlTableFullText {
        availability: culprit_core::telemetry::MssqlCatalogAvailability::Available,
        index: Some(culprit_core::telemetry::MssqlFullTextIndex {
            unique_index_id: Some(1),
            catalog_id: Some(2),
            enabled: Some(true),
            change_tracking: Some(culprit_core::telemetry::MssqlFullTextChangeTracking::Automatic),
            last_crawl_completed: Some(true),
        }),
    });
    let table_name = base.snapshot.tables[0].qualified();
    let replay_report = Arc::new(base.clone());
    let factory: culprit_workspace::ProviderFactory = Arc::new(move |_, _| {
        Ok(Box::new(CanarySweepProvider { inner: Replay { report: replay_report.clone() } }))
    });
    let f = fixture_configured("stats-all-tools-canary-sweep", Some(factory), |ws| {
        ws.with_check(Arc::new(CanaryFindingCheck))
    });
    for (alias, db) in [(CANARY_CONN, DATABASE_CANARY), (CANARY_STAGING, DATABASE_CANARY)] {
        f.ws.add_connection(NewConnection {
            name: alias.into(),
            input: format!("Server={HOST_CANARY},1433;Database={db}").into(),
            engine: Some(culprit_core::engine_ids::MSSQL),
            auth: Some(AuthKind::PASSWORD),
            ..Default::default()
        })
        .unwrap();
        f.ws.set_agent_access(alias, AgentAccess::Stats).unwrap();
    }
    let analyzed = culprit_core::analysis::analyze_admitted(
        base.snapshot.clone(),
        &[Arc::new(CanaryFindingCheck) as Arc<dyn culprit_core::Check>],
        f.ws.roster(),
        f.ws.roster().require(&culprit_core::engine_ids::MSSQL).unwrap(),
    )
    .unwrap();
    let mut staging_snap = base.snapshot.clone();
    staging_snap.server.version = "16.0.4175.1".into();
    let staging_report = culprit_core::analysis::analyze_admitted(
        staging_snap,
        &[],
        f.ws.roster(),
        f.ws.roster().require(&culprit_core::engine_ids::MSSQL).unwrap(),
    )
    .unwrap();
    reports::save_for_connection(&f.ws, CANARY_CONN, &analyzed).unwrap();
    reports::save_for_connection(&f.ws, CANARY_STAGING, &staging_report).unwrap();
    f.ws.set_agent_access(CONNECTION, AgentAccess::Stats).unwrap();

    let s = server(&f, Options::default());
    let masker = f.ws.identity_masker();
    let expected_db_token = masker.mask(culprit_model::SensitiveKind::DatabaseName, DATABASE_CANARY);
    let expected_session_token = masker.mask(culprit_model::SensitiveKind::SessionId, SESSION_CANARY);
    let expected_blocker_token = masker.mask(culprit_model::SensitiveKind::SessionId, BLOCKER_SESSION);
    let expected_finding_token = format!(
        "test.canary-table:{}",
        masker.mask(culprit_model::SensitiveKind::NativeIdentity, "shop.canary_secret_table_7731")
    );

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
    ];

    let invocations: Vec<(&str, Value, bool)> = vec![
        ("list_connections", json!({}), true),
        ("scan", json!({ "connection": CANARY_CONN }), true),
        ("dashboard", json!({ "connection": CANARY_CONN, "live": true }), true),
        ("findings", json!({ "connection": CANARY_CONN, "limit": 100 }), true),
        ("finding", json!({ "connection": CANARY_CONN, "id": &expected_finding_token }), true),
        ("top_queries", json!({ "connection": CANARY_CONN }), true),
        ("query", json!({ "connection": CANARY_CONN, "query_id": QUERY_ID }), true),
        ("query_plan", json!({ "connection": CANARY_CONN, "query_id": QUERY_ID }), true),
        ("plan_insights", json!({ "connection": CANARY_CONN, "query_id": QUERY_ID }), true),
        ("last_actual_plan", json!({ "connection": CANARY_CONN, "query_id": QUERY_ID }), false),
        ("what_changed", json!({ "connection": CANARY_CONN }), true),
        ("events", json!({ "connection": CANARY_CONN }), true),
        ("cloud_metrics", json!({ "connection": CANARY_CONN }), false),
        ("mark", json!({ "connection": CANARY_CONN, "text": "deploy v2" }), true),
        ("explain", json!({ "connection": CANARY_CONN, "sql": "SELECT id FROM shop.orders WHERE id = 1" }), true),
        ("live", json!({ "connection": CANARY_CONN }), true),
        ("blocking", json!({ "connection": CANARY_CONN }), true),
        ("deadlocks", json!({ "connection": CANARY_CONN }), true),
        ("waits", json!({ "connection": CANARY_CONN }), true),
        ("query_progress", json!({ "connection": CANARY_CONN, "session": expected_session_token }), true),
        ("schema", json!({ "connection": CANARY_CONN, "table": &table_name }), true),
        ("index_advice", json!({ "connection": CANARY_CONN }), true),
        ("verify", json!({ "connection": CANARY_CONN }), true),
        ("export_finding", json!({ "connection": CANARY_CONN, "finding_id": &expected_finding_token }), true),
        ("lint_sql", json!({ "connection": CANARY_CONN, "sql": "CREATE INDEX ix_test ON shop.orders (id);" }), true),
        ("drift", json!({ "a": CANARY_CONN, "b": CANARY_STAGING }), true),
        ("run_query", json!({ "connection": CANARY_CONN, "sql": "SELECT 1" }), false),
        ("window", json!({ "resource": "missing" }), false),
        ("artifacts", json!({ "resource": "missing" }), false),
        ("incident", json!({ "resource": "missing" }), false),
        ("resources", json!({}), false),
        ("fleet_attention", json!({}), false),
        ("warehouse_plan_insights", json!({ "resource": "missing" }), false),
        ("warehouse_plan_compare", json!({ "resource": "missing" }), false),
        ("analyze_capture", json!({ "connection": CANARY_CONN, "observation_id": "missing", "analysis": "source_overhead" }), false),
        ("analyze_event_xml", json!({ "xml": "<event/>" }), false),
        ("analyze_event_xel", json!({ "xel_base64": "AAAA" }), false),
    ];

    let mut seen = std::collections::BTreeSet::new();
    let mut live_reply = Value::Null;
    let mut blocking_reply = Value::Null;
    let mut progress_reply = Value::Null;
    for (tool, args, must_succeed) in &invocations {
        assert!(seen.insert(*tool), "duplicate tool in canary sweep: {tool}");
        let (failed, body) = call(&s, tool, args.clone()).await;
        if *must_succeed {
            assert!(!failed, "expected `{tool}` to succeed in canary sweep: {body}");
        }
        let serialized = body.to_string();
        for canary in all_canaries {
            assert!(
                !serialized.contains(canary),
                "tool `{tool}` on Stats leaked canary `{canary}`: {body}"
            );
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
                assert_ne!(body["report_id"], base.snapshot.id, "dashboard must mask non-timestamp report_id");
            }
            "findings" | "top_queries" | "query" | "schema" => {
                assert_eq!(body["scan"]["database"], expected_db_token, "{tool} scan_header must mask database");
                if *tool == "schema" {
                    assert!(body["full_text"]["source_reason"].is_null(), "schema leaked full_text.source_reason");
                }
            }
            "live" => live_reply = body,
            "blocking" => blocking_reply = body,
            "query_progress" => progress_reply = body,
            "deadlocks" => {
                assert!(body["deadlocks"][0]["objects"].as_array().unwrap().contains(&json!("shop.orders")));
                assert_eq!(body["deadlocks"][0]["processes"][0]["session"], expected_session_token);
            }
            "drift" => {
                assert_eq!(body["a"]["database"], expected_db_token);
                assert_eq!(body["b"]["database"], expected_db_token);
            }
            _ => {}
        }
    }
    // Also exercise schema list mode (no `table` argument).
    let schema_list = success(&s, "schema", json!({ "connection": CANARY_CONN })).await;
    assert_eq!(schema_list["scan"]["database"], expected_db_token);
    assert!(!schema_list.to_string().contains(DATABASE_CANARY));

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
    assert_eq!(chain["tree"]["blocks"][0]["session"], expected_session_token);
    assert_eq!(chain["tree"]["blocks"][0]["waits_for"], expected_blocker_token);

    assert_eq!(seen.len(), 37, "canary sweep must cover every registered MCP tool");
}

#[tokio::test]
async fn dashboard_on_stats_fails_closed_when_saved_report_is_corrupt() {
    struct CorruptDuringLive {
        inner: Replay,
        report_path: PathBuf,
    }
    #[async_trait]
    impl Provider for CorruptDuringLive {
        fn engine(&self) -> culprit_core::ResolvedEngine {
            self.inner.engine()
        }
        async fn probe(&self) -> Result<ServerInfo> {
            self.inner.probe().await
        }
        async fn acquire(&self, name: &str, options: &SnapshotOptions) -> Result<culprit_core::SnapshotAcquisition> {
            self.inner.acquire(name, options).await
        }
        async fn run(&self, sql: &str, limit: usize) -> Result<ResultSet> {
            self.inner.run(sql, limit).await
        }
        async fn explain(&self, sql: &str, mode: ExplainMode) -> Result<Plan> {
            self.inner.explain(sql, mode).await
        }
        async fn stored_plan(&self, query_id: &str, plan_id: &str) -> Result<Option<Plan>> {
            self.inner.stored_plan(query_id, plan_id).await
        }
        async fn live(&self) -> Result<LiveState> {
            // Corrupt the saved report after `dashboard_on` read it, so the follow-up `source.report` fails.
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
    let dir = f.ws.connection_reports_dir(CONNECTION);
    let report_id = f.ws.report_history(CONNECTION).unwrap()[0].id.clone();
    *path_slot.lock().unwrap() = Some(dir.join(format!("{report_id}.json")));

    let s = server(&f, Options::default());
    let (failed, body) = call(&s, "dashboard", json!({ "connection": CONNECTION, "live": true })).await;
    assert!(failed, "dashboard on Stats must not swallow saved-report read errors: {body}");
}

#[tokio::test]
async fn what_changed_refuses_workload_population_on_stats_before_any_read() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingChangesProvider {
        inner: Replay,
        period_calls: Arc<AtomicUsize>,
    }
    #[async_trait]
    impl Provider for CountingChangesProvider {
        fn engine(&self) -> culprit_core::ResolvedEngine {
            self.inner.engine()
        }
        async fn probe(&self) -> Result<ServerInfo> {
            self.inner.probe().await
        }
        async fn acquire(&self, name: &str, options: &SnapshotOptions) -> Result<culprit_core::SnapshotAcquisition> {
            self.inner.acquire(name, options).await
        }
        async fn run(&self, sql: &str, limit: usize) -> Result<ResultSet> {
            self.inner.run(sql, limit).await
        }
        async fn explain(&self, sql: &str, mode: ExplainMode) -> Result<Plan> {
            self.inner.explain(sql, mode).await
        }
        async fn stored_plan(&self, query_id: &str, plan_id: &str) -> Result<Option<Plan>> {
            self.inner.stored_plan(query_id, plan_id).await
        }
        async fn live(&self) -> Result<LiveState> {
            self.inner.live().await
        }
        async fn period_stats(
            &self,
            _baseline: &culprit_core::Period,
            _recent: &culprit_core::Period,
            _population: Option<&culprit_core::telemetry::NativeIdentity>,
        ) -> Result<Option<culprit_core::changes::PeriodData>> {
            self.period_calls.fetch_add(1, Ordering::SeqCst);
            Ok(None)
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
    impl Provider for CountingProgressProvider {
        fn engine(&self) -> culprit_core::ResolvedEngine {
            self.inner.engine()
        }
        async fn probe(&self) -> Result<ServerInfo> {
            self.inner.probe().await
        }
        async fn acquire(&self, name: &str, options: &SnapshotOptions) -> Result<culprit_core::SnapshotAcquisition> {
            self.inner.acquire(name, options).await
        }
        async fn run(&self, sql: &str, limit: usize) -> Result<ResultSet> {
            self.inner.run(sql, limit).await
        }
        async fn explain(&self, sql: &str, mode: ExplainMode) -> Result<Plan> {
            self.inner.explain(sql, mode).await
        }
        async fn stored_plan(&self, query_id: &str, plan_id: &str) -> Result<Option<Plan>> {
            self.inner.stored_plan(query_id, plan_id).await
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
        async fn query_progress(&self, session: &str, _with_plan: bool) -> Result<culprit_core::QueryProgress> {
            self.progress_calls.fetch_add(1, Ordering::SeqCst);
            Ok(culprit_core::QueryProgress::unobserved(
                session,
                self.inner.engine().id(),
                "2026-10-11T12:00:00Z".into(),
            ))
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
    let masker = f.ws.identity_masker();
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
    let pg = roster.require(&culprit_core::engine_ids::POSTGRES).unwrap();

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
                q.text = "SELECT id FROM canary_lint_db_qualifier.public.orders WHERE note = 'canary_lint_literal_secret'"
                    .into();
            }
        }
        let analyzed = culprit_core::analysis::analyze_admitted(snap, &[], &roster, pg).unwrap();
        let f = fixture_with_factory(tag, None);
        f.ws.add_connection(NewConnection {
            name: "pg-lint".into(),
            input: "postgres://reader@localhost/shop".into(),
            engine: Some(culprit_core::engine_ids::POSTGRES),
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

    // Probing a column named after the planted 3-part DB qualifier must NOT change lint output on Stats.
    let probe_sql = "ALTER TABLE public.orders DROP COLUMN canary_lint_db_qualifier;";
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
    ] {
        assert!(!serialized.contains(secret), "lint_sql on Stats leaked `{secret}`: {serialized}");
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
    use culprit_core::{Deadlock, DeadlockProcess, DeadlockReport, DeadlockResource, LockHolder, MeasurementScope};

    let roster = culprit_portable_roster::builtin_roster();
    let pg = roster.require(&culprit_core::engine_ids::POSTGRES).unwrap();
    let mut snap: culprit_core::SnapshotDraft =
        serde_json::from_str(include_str!("../../../../fixtures/postgres-demo.json")).unwrap();
    let raw_product = "PostgreSQL on prod-billing-01.corp.internal";
    let raw_version = "16.4 (Ubuntu prod-billing-01.corp.internal)";
    let raw_deadlock_id = "deadlock:prod_billing_db:42";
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
    f.ws.add_connection(NewConnection {
        name: "pg-banner".into(),
        input: "postgres://reader@localhost/demo".into(),
        engine: Some(culprit_core::engine_ids::POSTGRES),
        ..Default::default()
    })
    .unwrap();
    culprit_workspace::reports::save_for_connection(&f.ws, "pg-banner", &analyzed).unwrap();
    f.ws.set_agent_access("pg-banner", AgentAccess::Stats).unwrap();

    let s = server(&f, Options::default());
    let masker = f.ws.identity_masker();
    let expected_dl_token = masker.mask(culprit_model::SensitiveKind::NativeIdentity, raw_deadlock_id);

    for (tool, args) in [
        ("findings", json!({ "connection": "pg-banner" })),
        ("top_queries", json!({ "connection": "pg-banner" })),
        ("query", json!({ "connection": "pg-banner", "query_id": query_id })),
        ("schema", json!({ "connection": "pg-banner" })),
        ("schema", json!({ "connection": "pg-banner", "table": "public.orders" })),
    ] {
        let reply = success(&s, tool, args).await;
        assert_eq!(reply["scan"]["server"], "PostgreSQL 16.4", "{tool} leaked server banner: {reply}");
        assert!(!reply.to_string().contains("prod-billing-01"), "{tool} leaked hostname: {reply}");
    }

    let dash = success(&s, "dashboard", json!({ "connection": "pg-banner", "live": false })).await;
    assert_eq!(dash["product"], "PostgreSQL", "dashboard leaked server banner: {dash}");
    assert!(!dash.to_string().contains("prod-billing-01"), "dashboard leaked hostname: {dash}");
    assert!(!dash.to_string().contains("prod_billing_db"), "dashboard leaked deadlock id: {dash}");
    let dl_tile = dash["tiles"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["key"] == "deadlocks")
        .expect("deadlocks tile");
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
    assert_eq!(
        pg_row["latest_scan"]["product"], "PostgreSQL",
        "list_connections leaked server banner: {pg_row}"
    );
    assert!(!pg_row.to_string().contains("prod-billing-01"), "list_connections leaked hostname: {pg_row}");

    // Positive control on Query: raw product banner and raw deadlock id remain disclosed.
    f.ws.set_agent_access("pg-banner", AgentAccess::Query).unwrap();
    let dash_query = success(&s, "dashboard", json!({ "connection": "pg-banner", "live": false })).await;
    assert_eq!(dash_query["product"], raw_product);
    let dl_tile_q = dash_query["tiles"].as_array().unwrap().iter().find(|t| t["key"] == "deadlocks").unwrap();
    assert_eq!(dl_tile_q["items"][0]["id"], raw_deadlock_id);
}

#[tokio::test]
async fn verify_covers_all_subject_kinds_statuses_and_masks_before_after_impact_labels() {
    use std::sync::atomic::{AtomicBool, Ordering};

    struct AllSubjectVerifyCheck {
        after_phase: Arc<AtomicBool>,
    }

    impl culprit_core::Check for AllSubjectVerifyCheck {
        fn info_in(&self, _: culprit_core::CheckEngines<'_>) -> culprit_core::CheckInfo {
            culprit_core::CheckInfo {
                id: culprit_core::CheckId::parse("test.all-subjects").unwrap(),
                title: "All subjects verify test".into(),
                category: culprit_core::Category::Configuration,
                engines: vec![culprit_core::engine_ids::MSSQL],
                requires: vec![],
                description: String::new(),
            }
        }

        fn run_in(
            &self,
            _: &culprit_core::SnapshotDraft,
            _: culprit_core::EngineAccess,
            _: culprit_core::CheckPlans<'_>,
        ) -> Vec<culprit_core::Finding> {
            let check = culprit_core::CheckId::parse("test.all-subjects").unwrap();
            let make = |id: &str, kind: culprit_core::SubjectKind, name: &str, impact_label: &str| {
                culprit_core::Finding::from(culprit_model::finding::Finding {
                    id: culprit_core::FindingId::parse(id).unwrap(),
                    check: check.clone(),
                    category: culprit_core::Category::Configuration,
                    severity: culprit_core::Severity::Medium,
                    actionability: Default::default(),
                    confidence: culprit_core::Confidence::High,
                    title: format!("Title for {name}"),
                    summary: format!("Summary for {name}"),
                    subject: culprit_core::Subject { kind, name: name.into() },
                    impact: culprit_model::finding::Impact {
                        label: impact_label.into(),
                        ..Default::default()
                    },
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
            if !self.after_phase.load(Ordering::SeqCst) {
                vec![
                    make("missing-index:dbo.secret_tbl_still", culprit_core::SubjectKind::Table, "dbo.secret_tbl_still", "CANARY_IMPACT_BEFORE_TABLE"),
                    make("unused-index:dbo.secret_idx_fixed", culprit_core::SubjectKind::Index, "dbo.secret_idx_fixed", "CANARY_IMPACT_BEFORE_INDEX"),
                    make("replication-slot:billing_slot", culprit_core::SubjectKind::Database, "billing_slot", "CANARY_IMPACT_BEFORE_DB"),
                    make("heavy-query:q_still_1", culprit_core::SubjectKind::Query, "q_still_1", "CANARY_IMPACT_BEFORE_QUERY"),
                    make("config:work_mem", culprit_core::SubjectKind::Setting, "work_mem", "CANARY_IMPACT_BEFORE_SETTING"),
                    make("opaque-colonless-db-finding", culprit_core::SubjectKind::Database, "opaque_db_target", "CANARY_IMPACT_BEFORE_COLONLESS"),
                ]
            } else {
                vec![
                    make("missing-index:dbo.secret_tbl_still", culprit_core::SubjectKind::Table, "dbo.secret_tbl_still", "CANARY_IMPACT_AFTER_TABLE"),
                    make("replication-slot:billing_slot", culprit_core::SubjectKind::Database, "billing_slot", "CANARY_IMPACT_AFTER_DB"),
                    make("heavy-query:q_still_1", culprit_core::SubjectKind::Query, "q_still_1", "CANARY_IMPACT_AFTER_QUERY"),
                    make("config:work_mem", culprit_core::SubjectKind::Setting, "work_mem", "CANARY_IMPACT_AFTER_SETTING"),
                    make("opaque-colonless-db-finding", culprit_core::SubjectKind::Database, "opaque_db_target", "CANARY_IMPACT_AFTER_COLONLESS"),
                    make("duplicate-index:dbo.secret_idx_new", culprit_core::SubjectKind::Index, "dbo.secret_idx_new", "CANARY_IMPACT_NEW_INDEX"),
                ]
            }
        }
    }

    let after_phase = Arc::new(AtomicBool::new(false));
    let f = fixture_configured("verify-all-subjects-statuses", None, |ws| {
        ws.with_check(Arc::new(AllSubjectVerifyCheck { after_phase: after_phase.clone() }))
    });
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/mssql-demo.report.json");
    let before_report = f.ws.analyze_file(&path).unwrap();
    reports::save_for_connection(&f.ws, CONNECTION, &before_report).unwrap();
    after_phase.store(true, Ordering::SeqCst);

    let s = server(&f, Options::default());

    // 1. Positive control on Query: before/after impact labels and all statuses are visible.
    f.ws.set_agent_access(CONNECTION, AgentAccess::Query).unwrap();
    let query_body = success(&s, "verify", json!({ "connection": CONNECTION })).await;
    let query_json = query_body.to_string();
    assert!(query_json.contains("CANARY_IMPACT_BEFORE_TABLE"), "Query verify should show before impact: {query_body}");
    assert!(query_json.contains("CANARY_IMPACT_AFTER_TABLE"), "Query verify should show after impact: {query_body}");
    assert!(query_json.contains("CANARY_IMPACT_NEW_INDEX"), "Query verify should show new impact: {query_body}");

    // 2. Re-save before_report and verify at Stats: cover all 5 SubjectKinds, colonless ID, Fixed/StillPresent/New, and impact masking.
    reports::save_for_connection(&f.ws, CONNECTION, &before_report).unwrap();
    f.ws.set_agent_access(CONNECTION, AgentAccess::Stats).unwrap();
    let stats_body = success(&s, "verify", json!({ "connection": CONNECTION })).await;
    let stats_json = stats_body.to_string();
    for secret in [
        "CANARY_IMPACT_BEFORE_TABLE",
        "CANARY_IMPACT_BEFORE_INDEX",
        "CANARY_IMPACT_BEFORE_DB",
        "CANARY_IMPACT_BEFORE_QUERY",
        "CANARY_IMPACT_BEFORE_SETTING",
        "CANARY_IMPACT_BEFORE_COLONLESS",
        "CANARY_IMPACT_AFTER_TABLE",
        "CANARY_IMPACT_AFTER_DB",
        "CANARY_IMPACT_AFTER_QUERY",
        "CANARY_IMPACT_AFTER_SETTING",
        "CANARY_IMPACT_AFTER_COLONLESS",
        "CANARY_IMPACT_NEW_INDEX",
        "secret_tbl_still",
        "secret_idx_fixed",
        "secret_idx_new",
        "billing_slot",
        "opaque-colonless-db-finding",
    ] {
        assert!(!stats_json.contains(secret), "verify on Stats leaked `{secret}`: {stats_body}");
    }

    let masker = f.ws.identity_masker();
    let expected_table =
        format!("missing-index:{}", masker.mask(culprit_model::SensitiveKind::NativeIdentity, "dbo.secret_tbl_still"));
    let expected_index_fixed =
        format!("unused-index:{}", masker.mask(culprit_model::SensitiveKind::NativeIdentity, "dbo.secret_idx_fixed"));
    let expected_db =
        format!("replication-slot:{}", masker.mask(culprit_model::SensitiveKind::NativeIdentity, "billing_slot"));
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

    let colonless_entry = find_entry("[unknown]").expect("Colon-less Database finding masked to [unknown]");
    assert_eq!(colonless_entry["status"], "still-present");
    assert_eq!(colonless_entry["before"], "…");
    assert_eq!(colonless_entry["after"], "…");

    let new_findings = stats_body["new_findings"].as_array().unwrap();
    let new_entry = new_findings
        .iter()
        .find(|entry| entry["id"] == expected_new_index)
        .expect("Index New finding in new_findings");
    assert_eq!(new_entry["status"], "new");
    assert_eq!(new_entry["after"], "…");

    // 3. Explicit absent ID produces VerifyStatus::Unknown without leaking caller input.
    reports::save_for_connection(&f.ws, CONNECTION, &before_report).unwrap();
    let unknown_body = success(
        &s,
        "verify",
        json!({ "connection": CONNECTION, "finding_ids": ["test.all-subjects:absent_canary_id"] }),
    )
    .await;
    assert!(!unknown_body.to_string().contains("absent_canary_id"));
    let unknown_entry = &unknown_body["findings"][0];
    assert_eq!(unknown_entry["status"], "unknown");
    assert_eq!(unknown_entry["id"], "[unknown]");
}

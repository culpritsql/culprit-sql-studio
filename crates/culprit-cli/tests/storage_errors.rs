use super::workspace::{Home, cli, home};
use culprit_auth::{BearerTokenProvider, CredentialResolver, DatabaseTokenProvider, PasswordCredential};
use culprit_model::{
    Secret,
    error::{Result, local_operation_error_detail},
};
use culprit_native_collector::collector::outbox::Outbox;
use culprit_notify::{
    AlertBatchInput, AlertEvaluator, DeduplicationState, DeduplicationStore, DurableFileDeduplicationStore,
    NotificationRoute, RecordedTransport,
};
use culprit_protocol::OutboxLimits;
use serde_json::{Value, json};
use std::{fs, path::Path, process::Output, sync::Arc};
use tokio_util::sync::CancellationToken;

const MARKER: &str = "private-storage-directory-canary";

fn outbox(path: &Path, command: &str, format: &str) -> Output {
    cli(&home("outbox-command"))
        .args(["collect", "outbox", command])
        .arg(path)
        .args(["--format", format])
        .env("CULPRIT_LANG", "en")
        .env("NO_COLOR", "1")
        .output()
        .unwrap()
}

fn failed_stderr(output: Output) -> String {
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stdout.is_empty());
    String::from_utf8(output.stderr).unwrap()
}

#[test]
fn an_existing_outbox_path_reports_the_other_os_code_and_keeps_its_sentence_and_path_on_the_terminal() {
    let home = home("storage-os-code");
    let path = home.path().join(MARKER);
    fs::create_dir(&path).unwrap();
    let cause = fs::create_dir(&path).unwrap_err();
    assert_eq!(cause.kind(), std::io::ErrorKind::AlreadyExists);
    let code = cause.raw_os_error().unwrap();
    let sentence = cause.to_string();
    let stderr = failed_stderr(outbox(&path, "init", "text"));
    assert!(stderr.contains("Failure class: io.other"), "{stderr}");
    assert!(stderr.lines().any(|line| line == format!("OS error {code}")), "{stderr}");
    assert!(stderr.contains(&format!("System detail for {}: {sentence}", path.display())), "{stderr}");

    let json = failed_stderr(outbox(&path, "init", "json"));
    let body: Value = serde_json::from_str(&json).unwrap();
    assert_eq!(body["error"]["class"], json!({"io": {"kind": "other", "code": {"os": code}}}));
    assert!(!json.contains(MARKER));
    assert!(!json.contains(&sentence));
}

#[test]
fn an_outbox_sqlite_read_failure_reports_its_extended_code_and_keeps_its_sentence_on_the_terminal() {
    // SQLite's stable result number for a file that cannot be read as a database.
    const SQLITE_NOTADB: i32 = 26;
    let home = home("storage-sqlite-code");
    let path = home.path().join(MARKER);
    let setup = outbox(&path, "init", "json");
    assert!(setup.status.success(), "{setup:?}");
    fs::write(path.join("journal.sqlite3"), [0xff; 4096]).unwrap();

    let stderr = failed_stderr(outbox(&path, "status", "text"));
    assert!(stderr.contains("Failure class: io.corrupt"), "{stderr}");
    assert!(stderr.lines().any(|line| line == format!("SQLite error {SQLITE_NOTADB}")), "{stderr}");
    assert!(stderr.contains("System detail: file is not a database"), "{stderr}");
    assert!(!stderr.contains(MARKER));

    let json = failed_stderr(outbox(&path, "status", "json"));
    let body: Value = serde_json::from_str(&json).unwrap();
    assert_eq!(body["error"]["class"], json!({"io": {"kind": "corrupt", "code": {"sqlite": SQLITE_NOTADB}}}));
    assert!(!json.contains(MARKER));
    assert!(!json.contains("file is not a database"));
}

struct TestSigningCredential;

impl CredentialResolver for TestSigningCredential {
    fn bearer(&self, _: &str) -> Result<Arc<dyn BearerTokenProvider>> {
        unreachable!("webhook uses a signing password")
    }

    fn database(&self, _: &str) -> Result<Arc<dyn DatabaseTokenProvider>> {
        unreachable!("webhook uses a signing password")
    }

    fn validate_password(&self, profile: &str) -> Result<()> {
        assert_eq!(profile, "signing");
        Ok(())
    }

    fn password(&self, profile: &str) -> Result<PasswordCredential> {
        self.validate_password(profile)?;
        Ok(PasswordCredential { username: "test".into(), password: Secret::new("fixture-signing-key".into()) })
    }
}

#[tokio::test]
async fn notification_failure_keeps_the_storage_path_out_of_the_webhook_and_its_retry_record() {
    let home = home("storage-notification");
    let path = home.path().join(MARKER);
    fs::create_dir(&path).unwrap();
    let cause = fs::create_dir(&path).unwrap_err();
    let error =
        Outbox::create(std::sync::Arc::new(culprit_portable_roster::builtin_roster()), &path, OutboxLimits::default())
            .err()
            .unwrap();
    assert!(local_operation_error_detail(&error).unwrap().contains(MARKER));

    let stamp = "2026-11-25T12:00:00Z";
    let input: AlertBatchInput = serde_json::from_value(json!({
        "evaluated_at": stamp,
        "availability": [{
            "resource_id": "shop", "connection_alias": "shop", "state": "collector-failing",
            "observed_at": stamp, "input_read_complete": true
        }]
    }))
    .unwrap();
    let route: NotificationRoute = serde_json::from_value(json!({
        "name": "ops", "sink": "webhook", "categories": ["evidence-availability"],
        "settings": {"origin": "https://hooks.example.invalid", "signing_credential": "signing"}
    }))
    .unwrap();
    let mut state = DeduplicationState::default();
    let evaluator =
        AlertEvaluator::new_in(Default::default(), Arc::new(culprit_portable_roster::builtin_roster())).unwrap();
    let events = evaluator.evaluate(&input, &mut state).unwrap();
    let notifier = culprit_workspace::notify::builtin_notifier();
    notifier.enqueue_events(&events, std::slice::from_ref(&route), stamp, &mut state).unwrap();
    let transport = RecordedTransport::with_replies([Err(error)]);
    let batch = notifier
        .dispatch_pending(&mut state, &[route], &TestSigningCredential, &transport, &CancellationToken::new())
        .await;
    assert_eq!(batch.failures.len(), 1);
    assert!(local_operation_error_detail(&batch.failures[0].1).unwrap().contains(MARKER));
    let calls = transport.calls();
    assert_eq!(calls.len(), 1);
    let payload = calls[0].body.as_ref().unwrap().expose_secret();
    let notification: Value = serde_json::from_slice(payload).unwrap();
    assert_eq!(notification["schema"], "culprit.alert.v1");
    let journal = DurableFileDeduplicationStore::open(home.path(), &evaluator).unwrap();
    journal.save(&state).unwrap();
    let retry: Value = serde_json::from_slice(&fs::read(home.path().join("notify-dedup.json")).unwrap()).unwrap();
    assert_eq!(retry["state"]["pending_deliveries"].as_array().unwrap().len(), 1);
    for shared in [notification.to_string(), retry.to_string()] {
        assert!(!shared.contains(MARKER));
        assert!(!shared.contains(&cause.to_string()));
    }
}

#[derive(Debug, PartialEq, Eq)]
struct StdioReply {
    status: std::process::ExitStatus,
    stdout: String,
    stderr: Vec<u8>,
    tool_replies: Vec<Value>,
}

async fn call_stdio(home: &Home, aliases: &[&str]) -> StdioReply {
    call_configured_stdio(home, None, aliases).await
}

async fn call_configured_stdio(home: &Home, configured: Option<&str>, aliases: &[&str]) -> StdioReply {
    let command = cli(home)
        .arg("mcp")
        .args(configured.into_iter().flat_map(|name| ["--connection", name]))
        .env("CULPRIT_LANG", "en")
        .env("NO_COLOR", "1");
    let ((stdout, tool_replies), exit) = command
        .interact(std::time::Duration::from_secs(10), async |channel| {
            let mut stdout = String::new();
            let mut replies = std::collections::BTreeMap::new();
            let initialize = json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{
                "protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"fixture","version":"1"}
            }});
            channel.send(format!("{initialize}\n").as_bytes()).await?;
            assert_ne!(channel.read_line(&mut stdout).await?, 0);
            assert!(serde_json::from_str::<Value>(&stdout).unwrap()["result"]["protocolVersion"].is_string());
            channel.send(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n").await?;
            for (index, alias) in aliases.iter().enumerate() {
                let id = index + 2;
                let call = json!({"jsonrpc":"2.0","id": id,"method":"tools/call","params":{
                    "name":"findings","arguments":{"connection":alias}
                }});
                channel.send(format!("{call}\n").as_bytes()).await?;
            }
            for _ in aliases {
                let mut line = String::new();
                assert_ne!(channel.read_line(&mut line).await?, 0);
                let reply: Value = serde_json::from_str(&line).unwrap();
                let id = reply["id"].as_u64().unwrap() as usize;
                assert_eq!(reply["result"]["isError"], true);
                assert!(replies.insert(id, (line, reply["result"].clone())).is_none());
            }
            assert_eq!(replies.keys().copied().collect::<Vec<_>>(), (2..2 + aliases.len()).collect::<Vec<_>>());
            let tool_replies = replies
                .into_values()
                .map(|(line, response)| {
                    stdout.push_str(&line);
                    response
                })
                .collect();
            channel.close_input();
            while channel.read_line(&mut stdout).await? != 0 {}
            Ok((stdout, tool_replies))
        })
        .await
        .expect("MCP process returned after stdin closed");
    StdioReply { status: exit.status, stdout, stderr: exit.stderr, tool_replies }
}

#[tokio::test]
async fn stdio_connection_store_admission_does_not_disclose_a_requested_row() {
    let hidden = home("mcp-hidden-row");
    let missing = home("mcp-missing-row");
    let disputed = home("mcp-disputed-store");
    let row = "engine = 'postgres'\nenvironment = 'local'\nhost = 'fixture.invalid'\n";
    let hidden_row = format!("[connections.hidden]\nid = 'fixture-id'\nagent = 'off'\n{row}");
    fs::write(hidden.path().join("connections.toml"), &hidden_row).unwrap();
    fs::write(
        disputed.path().join("connections.toml"),
        format!("{hidden_row}\n[connections.visible]\nid = 'fixture-id'\n{row}"),
    )
    .unwrap();

    let hidden = call_stdio(&hidden, &["hidden"]).await;
    let missing = call_stdio(&missing, &["hidden"]).await;
    assert!(hidden.status.success());
    assert!(hidden.stderr.is_empty());
    assert_eq!(hidden, missing);

    let hidden = call_stdio(&disputed, &["hidden"]).await;
    let missing = call_stdio(&disputed, &["missing"]).await;
    let visible = call_stdio(&disputed, &["visible"]).await;
    assert!(hidden.status.success());
    assert_eq!(hidden, missing);
    assert_eq!(hidden, visible);
    assert_eq!(hidden.stderr, b"Culprit could not read the connection store.\n");
    let repeated = call_stdio(&disputed, &["hidden", "missing", "visible"]).await;
    assert_eq!(repeated.status, hidden.status);
    assert_eq!(repeated.stderr, hidden.stderr);
    assert_eq!(repeated.tool_replies, vec![hidden.tool_replies[0].clone(); 3]);
}

#[tokio::test]
async fn malformed_and_unreadable_stores_have_the_same_concurrent_stdio_refusal() {
    let malformed = home("mcp-malformed-store");
    let unreadable = home("mcp-store-is-directory");
    fs::write(malformed.path().join("connections.toml"), b"[private-fixture").unwrap();
    fs::create_dir(unreadable.path().join("connections.toml")).unwrap();
    let aliases = ["visible", "hidden", "missing", "again"];
    let left = call_stdio(&malformed, &aliases).await;
    let right = call_stdio(&unreadable, &aliases).await;
    assert!(left.status.success());
    assert_eq!(left.stderr, b"Culprit could not read the connection store.\n");
    assert_eq!(left.tool_replies, vec![left.tool_replies[0].clone(); aliases.len()]);
    assert_eq!(left, right);
    for workspace in [&malformed, &unreadable] {
        assert_store_refusals_recorded(workspace, aliases.len());
    }
}

fn assert_store_refusals_recorded(home: &Home, count: usize) {
    let rows = fs::read_to_string(home.path().join("audit.jsonl")).unwrap();
    assert_eq!(rows.lines().count(), count, "one audit row per rejected call");
    for row in rows.lines() {
        let entry: culprit_workspace::AuditEntry = serde_json::from_str(row).unwrap();
        assert_eq!(entry.tool, "findings");
        assert_eq!(entry.outcome, culprit_workspace::AuditOutcome::Error);
        assert!(entry.connection.is_none() && entry.sql.is_none() && entry.sql_fingerprint.is_none());
    }
}

#[tokio::test]
async fn stdio_audit_failure_prints_one_fixed_warning_without_changing_tool_replies() {
    let dir = home("mcp-audit-path-is-directory");
    fs::write(dir.path().join("connections.toml"), b"[private-fixture").unwrap();
    let aliases = ["visible", "hidden", "missing"];
    let recorded = call_stdio(&dir, &aliases).await;
    assert_eq!(recorded.stderr, b"Culprit could not read the connection store.\n");
    assert_store_refusals_recorded(&dir, aliases.len());
    fs::remove_file(dir.path().join("audit.jsonl")).unwrap();
    fs::create_dir(dir.path().join("audit.jsonl")).unwrap();
    let failed = call_stdio(&dir, &aliases).await;
    assert_eq!(failed.status, recorded.status);
    assert_eq!(failed.stdout, recorded.stdout);
    assert_eq!(failed.tool_replies, recorded.tool_replies);
    let diagnostics = String::from_utf8(failed.stderr).unwrap();
    assert_eq!(
        diagnostics.lines().collect::<Vec<_>>(),
        ["Culprit could not read the connection store.", "Culprit could not write the agent audit log."],
    );
}

#[test]
fn configured_mcp_startup_sanitizes_store_failures_and_missing_names() {
    let bad = home("mcp-configured-bad-store");
    let missing = home("mcp-configured-missing-name");
    let file = bad.path().join("connections.toml");
    fs::write(&file, b"[private-fixture").unwrap();
    let run = |home: &Home, name: &str| {
        cli(home).args(["mcp", "--connection", name, "--format", "json"]).env("CULPRIT_LANG", "en").output().unwrap()
    };
    let disputed = run(&bad, "configured");
    assert_eq!(disputed.status.code(), Some(1));
    assert!(disputed.stdout.is_empty());
    let stderr = serde_json::from_slice::<Value>(&disputed.stderr).unwrap();
    assert_eq!(stderr["error"]["message"], "Culprit could not read the connection store.");
    assert!(!String::from_utf8_lossy(&disputed.stderr).contains("private-fixture"));
    assert!(!String::from_utf8_lossy(&disputed.stderr).contains("connections.toml"));
    for (alias, damage) in
        [("another-configured-name", None), ("configured", Some("directory")), ("other", Some("duplicate"))]
    {
        match damage {
            Some("directory") => {
                fs::remove_file(&file).unwrap();
                fs::create_dir(&file).unwrap();
            }
            Some("duplicate") => {
                fs::remove_dir(&file).unwrap();
                let row = "id = 'same-fixture-id'\nengine = 'sqlite'\nenvironment = 'local'\nhost = 'fixture.db'\n";
                fs::write(&file, format!("[connections.configured]\n{row}\n[connections.other]\n{row}")).unwrap();
            }
            _ => (),
        }
        let reply = run(&bad, alias);
        assert_eq!(
            (reply.status, reply.stdout, reply.stderr),
            (disputed.status, disputed.stdout.clone(), disputed.stderr.clone())
        );
    }
    let absent = run(&missing, "configured");
    assert_eq!(absent.status.code(), Some(1));
    assert!(absent.stdout.is_empty());
    let stderr = serde_json::from_slice::<Value>(&absent.stderr).unwrap();
    assert_eq!(stderr["error"]["code"], "not_found");
    assert_eq!(stderr["error"]["message"], culprit_model::t!("mcp.error.no_connection", name = "configured"));
    assert!(stderr["error"]["hint"].is_null());
}

#[tokio::test]
async fn configured_stdio_starts_for_a_hidden_row_and_agent_init_keeps_owner_validation() {
    const CONFIGURED: &str = "configured";
    let dir = home("configured-stdio-and-agent-init");
    let ws = culprit_workspace::Workspace::open_in(
        dir.path(),
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    );
    ws.connections()
        .add(culprit_workspace::NewConnection {
            name: CONFIGURED.into(),
            input: "postgres://reader@fixture.invalid/orders".into(),
            auth: Some(culprit_model::AuthKind::NONE),
            ..Default::default()
        })
        .unwrap();
    ws.set_agent_access(CONFIGURED, culprit_workspace::AgentAccess::Off).unwrap();
    let reply = call_configured_stdio(&dir, Some(CONFIGURED), &[CONFIGURED]).await;
    assert!(reply.status.success());
    assert!(reply.stderr.is_empty());
    assert_eq!(reply.tool_replies.len(), 1);
    let body: Value = serde_json::from_str(reply.tool_replies[0]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(body["error"]["code"], "not_found");

    let root = home("agent-init-existing-and-missing");
    let initial = |alias| {
        cli(&dir)
            .args([
                "agent",
                "init",
                "--dir",
                root.path().to_str().unwrap(),
                "--connection",
                alias,
                "--no-mcp",
                "--format",
                "json",
            ])
            .env("CULPRIT_LANG", "en")
            .output()
            .unwrap()
    };
    let missing = initial("absent");
    assert_eq!(missing.status.code(), Some(1));
    assert!(missing.stdout.is_empty());
    let missing: Value = serde_json::from_slice(&missing.stderr).unwrap();
    assert_eq!(missing["error"]["code"], "not_found");
    assert!(missing["error"]["hint"].is_string());
    assert!(!root.path().join("AGENTS.md").exists());
    let existing = initial(CONFIGURED);
    assert!(existing.status.success(), "{existing:?}");
    assert!(serde_json::from_slice::<Value>(&existing.stdout).unwrap().is_object());
    assert!(root.path().join("AGENTS.md").exists());
}

const JSON_ALIAS: &str = "shop.json";
const FILE_REPORT: &str = include_str!("../../../fixtures/sqlite-demo.report.json");
const SAVED_REPORT: &str = include_str!("../../../fixtures/pg-demo.report.json");

fn report_command(home: &Home, args: &[&str]) -> Output {
    cli(home).args(args).args(["--format", "json"]).current_dir(home.path()).env("CULPRIT_LANG", "en").output().unwrap()
}

fn successful_json(output: &Output) -> Value {
    assert!(output.status.success(), "{output:?}");
    serde_json::from_slice(&output.stdout).unwrap()
}

fn saved_json_alias(home: &Path) -> culprit_workspace::Workspace {
    use culprit_model::AuthKind;
    use culprit_workspace::{NewConnection, Workspace, reports};

    let ws = Workspace::open_in(home, Arc::new(culprit_portable_roster::builtin_roster()));
    ws.connections()
        .add(NewConnection {
            name: JSON_ALIAS.into(),
            input: "postgres://reader@example.invalid/shop".into(),
            auth: Some(AuthKind::NONE),
            ..Default::default()
        })
        .unwrap();
    let report = serde_json::from_str(SAVED_REPORT).unwrap();
    reports::save(&ws.reports().directory(JSON_ALIAS).unwrap(), &report).unwrap();
    ws
}

#[test]
fn owner_findings_and_show_prefer_a_saved_json_alias_for_every_agent_grant() {
    use culprit_workspace::AgentAccess;

    let dir = home("owner-json-alias-collision");
    let ws = saved_json_alias(dir.path());
    let run = |args: &[&str]| report_command(&dir, args);
    let saved_findings = run(&["findings", JSON_ALIAS]);
    fs::write(dir.path().join(JSON_ALIAS), FILE_REPORT).unwrap();
    let explicit_findings = run(&["findings", JSON_ALIAS, "--report", JSON_ALIAS]);
    let saved = successful_json(&saved_findings);
    let file = successful_json(&explicit_findings);
    assert_ne!(saved, file);
    let pick_distinct = |one: &Value, other: &Value| {
        one["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|finding| &finding["id"])
            .find(|id| other["findings"].as_array().unwrap().iter().all(|finding| &finding["id"] != *id))
            .unwrap()
            .as_str()
            .unwrap()
            .to_string()
    };
    let saved_id = pick_distinct(&saved, &file);
    let file_id = pick_distinct(&file, &saved);
    let explicit_show = run(&["show", JSON_ALIAS, &file_id, "--report", JSON_ALIAS]);
    assert_eq!(successful_json(&explicit_show)["finding"]["id"], file_id);
    for grant in [AgentAccess::Off, AgentAccess::Stats, AgentAccess::Query] {
        ws.set_agent_access(JSON_ALIAS, grant).unwrap();
        let reply = run(&["findings", JSON_ALIAS]);
        assert!(reply.status.success());
        assert_eq!(reply.stdout, saved_findings.stdout, "{grant:?}");
        let reply = run(&["show", JSON_ALIAS, &saved_id]);
        assert_eq!(successful_json(&reply)["finding"]["id"], saved_id);
        assert!(failed_stderr(run(&["show", JSON_ALIAS, &file_id])).contains(&file_id));
    }

    let path = ws.paths().connections_file();
    let store = fs::read_to_string(&path).unwrap();
    ws.connections().remove(JSON_ALIAS).unwrap().report_retirement.unwrap();
    let selected_file = run(&["findings", JSON_ALIAS]);
    assert!(selected_file.status.success());
    assert_eq!(selected_file.stdout, explicit_findings.stdout);
    let selected_show = run(&["show", JSON_ALIAS, &file_id]);
    assert!(selected_show.status.success());
    assert_eq!(selected_show.stdout, explicit_show.stdout);

    fs::write(&path, format!("{store}\n{}", store.replace(JSON_ALIAS, "another"))).unwrap();
    for args in [vec!["findings", JSON_ALIAS], vec!["show", JSON_ALIAS, &file_id]] {
        assert!(failed_stderr(run(&args)).contains("connections.toml"));
    }
    assert_eq!(run(&["findings", JSON_ALIAS, "--report", JSON_ALIAS]).stdout, explicit_findings.stdout);
    assert_eq!(run(&["show", JSON_ALIAS, &file_id, "--report", JSON_ALIAS]).stdout, explicit_show.stdout);
}

#[test]
fn finding_followups_keep_the_selected_alias_or_file() {
    let dir = home("followup-source");
    let _ws = saved_json_alias(dir.path());
    fs::write(dir.path().join(JSON_ALIAS), FILE_REPORT).unwrap();
    let text = |args: &[&str]| {
        let output = cli(&dir)
            .args(args)
            .args(["--format", "text"])
            .current_dir(dir.path())
            .env("NO_COLOR", "1")
            .env("CULPRIT_LANG", "en")
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        String::from_utf8(output.stdout).unwrap()
    };
    let saved = text(&["findings", JSON_ALIAS]);
    assert!(saved.contains("culprit doctor shop.json"));
    assert!(saved.contains("Next: culprit show shop.json '"));

    let file = text(&["findings", JSON_ALIAS, "--report", JSON_ALIAS]);
    let show = file.lines().last().unwrap();
    let id = show.strip_prefix("Next: culprit show ./shop.json '").unwrap().strip_suffix('\'').unwrap();
    assert!(text(&["show", "./shop.json", id]).contains(id));
    assert!(!text(&["waits", "--file", JSON_ALIAS]).contains(" --now"));

    let path = "manager's copy";
    fs::write(dir.path().join(path), SAVED_REPORT).unwrap();
    let analyzed = text(&["analyze", path, "--connection", JSON_ALIAS]);
    assert!(!analyzed.contains("culprit doctor"));
    assert!(analyzed.contains(r"Next: culprit show - --report './manager'\''s copy' '"));
}

#[test]
fn drift_indexes_dashboard_and_lint_use_the_same_alias_first_source_selection() {
    let dir = home("other-json-alias-collisions");
    let ws = saved_json_alias(dir.path());
    ws.set_agent_access(JSON_ALIAS, culprit_workspace::AgentAccess::Off).unwrap();
    let lint = "CREATE INDEX ix_orders_status ON orders (status);";
    let args = |name| {
        [
            vec!["drift", name, name],
            vec!["indexes", name],
            vec!["dashboard", name, "--no-live"],
            vec!["lint-sql", name, "--sql", lint],
        ]
    };
    let run_plan = |name| args(name).map(|args| successful_json(&report_command(&dir, &args)));
    let saved = run_plan(JSON_ALIAS);
    fs::write(dir.path().join(JSON_ALIAS), FILE_REPORT).unwrap();
    assert_eq!(run_plan(JSON_ALIAS), saved);

    // File dashboards carry the selected path in their follow-up commands. Compare each
    // spelling with its own control so those commands still have to target the right file.
    let relative = "./shop.json";
    let absolute = dir.path().join(JSON_ALIAS);
    let absolute = absolute.to_str().unwrap();
    let local = run_plan(relative);
    let by_absolute_path = run_plan(absolute);
    assert!(local[2]["tiles"].as_array().unwrap().iter().any(|tile| tile["next"] == "culprit findings ./shop.json"));
    for (saved, local) in saved.iter().zip(&local) {
        assert_ne!(saved, local, "each command must distinguish the saved report from the file");
    }
    let explicit = report_command(&dir, &["lint-sql", JSON_ALIAS, "--sql", lint, "--report", JSON_ALIAS]);
    assert_eq!(successful_json(&explicit), local[3]);

    let path = ws.paths().connections_file();
    let store = fs::read_to_string(&path).unwrap();
    ws.connections().remove(JSON_ALIAS).unwrap().report_retirement.unwrap();
    assert_eq!(run_plan(JSON_ALIAS), local);

    fs::write(&path, format!("{store}\n{}", store.replace(JSON_ALIAS, "another"))).unwrap();
    for args in args(JSON_ALIAS) {
        assert!(failed_stderr(report_command(&dir, &args)).contains("connections.toml"));
    }
    assert_eq!(run_plan(relative), local, "an explicit relative path bypasses the broken store");
    assert_eq!(run_plan(absolute), by_absolute_path, "an absolute path bypasses the broken store");
    let explicit = report_command(&dir, &["lint-sql", JSON_ALIAS, "--sql", lint, "--report", JSON_ALIAS]);
    assert_eq!(successful_json(&explicit), local[3]);
}

#[test]
fn corrupt_connection_metadata_cannot_redirect_a_saved_json_alias_to_a_file() {
    let home = home("json-alias-store-failure");
    let alias = "shop.json";
    fs::write(home.path().join(alias), include_str!("../../../fixtures/sqlite-demo.report.json")).unwrap();
    let run = || {
        cli(&home)
            .args(["findings", alias, "--format", "json"])
            .current_dir(home.path())
            .env("CULPRIT_LANG", "en")
            .output()
            .unwrap()
    };
    let genuine_miss = run();
    assert!(genuine_miss.status.success(), "{genuine_miss:?}");
    let row = "id = 'fixture-id'\nengine = 'sqlite'\nenvironment = 'local'\nhost = 'fixture.db'\n";
    let store = format!("[connections.\"shop.json\"]\n{row}\n[connections.other]\n{row}");
    fs::write(home.path().join("connections.toml"), store).unwrap();
    let failed = run();
    assert_eq!(failed.status.code(), Some(1), "{failed:?}");
    assert!(failed.stdout.is_empty());
    let error = String::from_utf8(failed.stderr).unwrap();
    assert!(error.contains("connections.toml"), "{error}");
}

#[tokio::test]
async fn local_json_alias_prefers_the_saved_report_even_when_agent_access_is_off() {
    let home = home("local-json-alias");
    let ws = culprit_workspace::Workspace::open_in(
        home.path(),
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    );
    let name = "fixture.json";
    ws.connections()
        .add(culprit_workspace::NewConnection {
            name: name.into(),
            input: "postgres://reader@fixture.invalid/orders".into(),
            ..Default::default()
        })
        .unwrap();
    ws.set_agent_access(name, culprit_workspace::AgentAccess::Off).unwrap();
    let saved: culprit_core::Report =
        serde_json::from_str(include_str!("../../../fixtures/pg-demo.report.json")).unwrap();
    culprit_workspace::reports::save(&ws.reports().directory(name).unwrap(), &saved).unwrap();
    // An invalid file in the request directory would fail if either command fell back.
    fs::write(home.path().join(name), b"{").unwrap();

    let findings = cli(&home).current_dir(home.path()).args(["findings", name, "--json"]).output().unwrap();
    assert!(findings.status.success(), "{}", String::from_utf8_lossy(&findings.stderr));
    let finding = &saved.findings[0].id;
    let show = cli(&home).current_dir(home.path()).args(["show", name, finding, "--json"]).output().unwrap();
    assert!(show.status.success(), "{}", String::from_utf8_lossy(&show.stderr));
    let agent = call_stdio(&home, &[name]).await;
    assert_eq!(agent.tool_replies[0]["isError"], true);
}

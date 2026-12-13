//! What the CLI prints for a person, word for word: its text and Markdown output for commands that read saved files,
//! saved connections and queries, and the errors it reports, run as a person runs them (the built binary, a throwaway
//! workspace, no colour). Its words come from the language catalog (locales/en.json); the pins in `tests/said/` hold
//! the English to what it printed when its words were in code. To write a pin from the code as it is, run its test
//! with `CULPRIT_PIN_RECORD=1`. Nothing here connects to a database.

use super::workspace::{Home, cli, home};
use culprit_workspace::reports::fixtures::ReportFixture;
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};

#[path = "../../../tests/support/paths.rs"]
mod paths;

fn repo() -> PathBuf {
    std::fs::canonicalize(Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")).unwrap()
}

fn fixture(name: &str) -> String {
    repo().join("fixtures").join(name).display().to_string()
}

fn plan(name: &str) -> String {
    repo().join("crates/culprit-workspace/tests/plans").join(name).display().to_string()
}

/// "scanned 27 days ago" depends on today: what's left is the words around it.
fn without_ages(text: &str) -> String {
    text.lines()
        .map(|line| {
            let Some(at) = line.find("scanned ") else { return line.to_string() };
            let rest = &line[at + "scanned ".len()..];
            let end = rest.find(" ago").map(|e| e + " ago".len()).or_else(|| rest.find("just now").map(|e| e + 8));
            match end {
                Some(end) => format!("{}scanned <age>{}", &line[..at], &rest[end..]),
                None => line.to_string(),
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Runs `culprit <args>` in `home` and says what it printed: the command, its standard output, its standard error and
/// its exit code when not 0.
fn run(home: &Home, args: &[&str], stdin: Option<&str>) -> String {
    let output = execute(home, args, stdin);
    let mut said = format!("$ culprit {}\n{}", args.join(" "), String::from_utf8_lossy(&output.stdout));
    let stderr = String::from_utf8_lossy(&output.stderr);
    if !stderr.is_empty() {
        said.push_str(&format!("[stderr]\n{stderr}"));
    }
    if !output.status.success() {
        said.push_str(&format!("[exit {}]\n", output.status.code().unwrap_or(-1)));
    }
    let said = paths::normalize(&said, &[(&repo(), "<repo>"), (&home.0, "<home>")]);
    without_ages(&said)
}

fn execute(home: &Home, args: &[&str], stdin: Option<&str>) -> Output {
    let mut command = cli(home);
    command
        .args(args)
        .env("NO_COLOR", "1")
        .env_remove("CULPRIT_LANG")
        .stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().expect("the culprit binary");
    if let Some(text) = stdin {
        use std::io::Write;
        child.stdin.take().unwrap().write_all(text.as_bytes()).unwrap();
    }
    child.wait_with_output().unwrap()
}

/// `text` is what `tests/said/<name>.txt` holds, word for word; with `CULPRIT_PIN_RECORD` set, it is written there.
#[track_caller]
fn pin(name: &str, text: &str) {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/said").join(format!("{name}.txt"));
    if std::env::var_os("CULPRIT_PIN_RECORD").is_some() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, text).unwrap();
        return;
    }
    let pinned = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    if text == pinned {
        return;
    }
    let (said, was): (Vec<&str>, Vec<&str>) = (text.lines().collect(), pinned.lines().collect());
    let at = said.iter().zip(&was).position(|(a, b)| a != b).unwrap_or(said.len().min(was.len()));
    let command_start = said[..at.min(said.len())].iter().rposition(|line| line.starts_with("$ culprit ")).unwrap_or(0);
    let command_end = said[at.min(said.len())..]
        .iter()
        .position(|line| line.starts_with("$ culprit "))
        .map_or(said.len(), |offset| at + offset);
    panic!(
        "{name}: line {} differs\n  said:   {:?}\n  pinned: {:?}\nActual command output:\n{}",
        at + 1,
        said.get(at).unwrap_or(&"<nothing>"),
        was.get(at).unwrap_or(&"<nothing>"),
        said[command_start..command_end].join("\n")
    );
}

fn session(home: &Home, commands: &[&[&str]]) -> String {
    commands.iter().map(|args| run(home, args, None)).collect::<Vec<_>>().join("\n")
}

mod plan_parity;

#[test]
fn connections_and_saved_queries_say_what_they_said() {
    let h = home("connections");
    let said = session(
        &h,
        &[
            &["--format", "text", "conn", "list"],
            &[
                "--format",
                "text",
                "conn",
                "add",
                "shop",
                "--url",
                "postgres://reader:example-password@db.invalid/shop",
                "--env",
                "staging",
                "--no-test",
            ],
            &[
                "--format",
                "text",
                "conn",
                "add",
                "files",
                "--url",
                "Server=tcp:db.invalid;Database=files;User Id=reader",
                "--no-test",
            ],
            &["--format", "text", "conn", "list"],
            &["--format", "text", "conn", "set", "shop", "--env", "production"],
            &["--format", "text", "conn", "set", "shop", "--no-ssh"],
            &["--format", "text", "conn", "set", "shop", "--no-query-log"],
            &["--format", "text", "conn", "set", "shop", "--agent", "off"],
            &["--format", "text", "conn", "set", "shop", "--agent", "stats"],
            &["--format", "text", "conn", "set", "shop", "--agent", "query"],
            &["--format", "text", "conn", "rename", "shop", "shop2"],
            &["--format", "text", "conn", "rm", "shop2"],
            &["--format", "text", "conn", "rm", "shop2"],
            &["--format", "text", "saved", "list"],
            &[
                "--format",
                "text",
                "saved",
                "add",
                "open orders",
                "--sql",
                "SELECT * FROM orders WHERE status = 'open'",
                "--description",
                "The open ones",
            ],
            &["--format", "text", "saved", "list"],
            &["--format", "text", "saved", "show", "open orders"],
            &["--format", "text", "saved", "add", "nothing"],
            &["--format", "text", "saved", "rm", "open orders"],
            &["--format", "text", "saved", "show", "open orders"],
            &["--format", "text", "mark", "files", "--list"],
            &["--format", "text", "mark", "files"],
            &["--format", "text", "audit"],
        ],
    );
    pin("connections", &said);
}

#[test]
fn json_connection_warnings_stay_in_the_right_document() {
    let h = home("connection-warnings");
    let url = "postgres://reader:example-password@db.invalid/shop";
    let add = ["--format", "json", "conn", "add", "shop", "--no-test", "--url", url];
    let success = execute(&h, &add, None);
    assert!(success.status.success());
    assert!(success.stderr.is_empty());
    let body: serde_json::Value = serde_json::from_slice(&success.stdout).unwrap();
    assert_eq!(body["warnings"], serde_json::json!([culprit_model::t!("cli.password_in_url_warning")]));
    assert_eq!(body["connection"]["host"], "db.invalid");
    assert!(body["provider_acquisition"].is_null());
    assert!(!String::from_utf8_lossy(&success.stdout).contains("example-password"));

    let failure = execute(&h, &add, None);
    assert_eq!(failure.status.code(), Some(1));
    assert!(failure.stdout.is_empty());
    let body: serde_json::Value = serde_json::from_slice(&failure.stderr).unwrap();
    assert_eq!(body.as_object().unwrap().len(), 1);
    assert_eq!(body["error"]["code"], "invalid_input");
    assert!(!String::from_utf8_lossy(&failure.stderr).contains("example-password"));

    let markdown = execute(&h, &["--format", "md", "conn", "add", "shop", "--no-test", "--url", url], None);
    assert_eq!(markdown.status.code(), Some(1));
    assert!(markdown.stdout.is_empty());
    let markdown_stderr = String::from_utf8_lossy(&markdown.stderr);
    assert!(markdown_stderr.contains(&culprit_model::t!("cli.no_markdown")));
    assert!(!markdown_stderr.contains(&culprit_model::t!("cli.password_in_url_warning")));
    assert!(!markdown_stderr.contains("example-password"));

    let removed = execute(&h, &["--format", "json", "conn", "rm", "shop"], None);
    assert!(removed.status.success());
    assert!(removed.stderr.is_empty());
    let body: serde_json::Value = serde_json::from_slice(&removed.stdout).unwrap();
    assert_eq!(body, serde_json::json!({"ok": true, "message": culprit_model::t!("cli.removed", name = "shop")}));
}

#[test]
fn unsupported_formats_refuse_conn_add_before_password_warning() {
    let h = home("unsupported-format-conn-add");
    let url = "postgres://reader:example-password@db.invalid/shop";
    for (fmt, expected_msg) in
        [("md", culprit_model::t!("cli.no_markdown")), ("sarif", culprit_model::t!("cli.no_sarif"))]
    {
        let output = execute(&h, &["--format", fmt, "conn", "add", "shop", "--no-test", "--url", url], None);
        assert_eq!(output.status.code(), Some(1), "{fmt}");
        assert!(output.stdout.is_empty(), "{fmt}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(&expected_msg), "{fmt}: stderr missing expected refusal: {stderr}");
        assert!(
            !stderr.contains(&culprit_model::t!("cli.password_in_url_warning")),
            "{fmt}: unsupported format must not emit password warning before target establishment: {stderr}"
        );
        assert!(!stderr.contains("example-password"), "{fmt}: stderr leaked password: {stderr}");
    }
}

#[test]
fn sqlite_add_rejects_credentials_without_echoing_or_saving_the_input() {
    let h = home("sqlite-input");
    let saved = execute(&h, &["--format", "json", "conn", "add", "keep", "--no-test", "--url", "sqlite:keep.db"], None);
    assert!(saved.status.success());
    let file = h.0.join("connections.toml");
    let before = std::fs::read(&file).unwrap();
    let result = execute(
        &h,
        &[
            "--format",
            "json",
            "conn",
            "add",
            "shop",
            "--engine",
            "sqlite",
            "--no-test",
            "--url",
            "reader:example-password@db.invalid",
        ],
        None,
    );
    assert_eq!(result.status.code(), Some(1));
    assert!(result.stdout.is_empty());
    let body: serde_json::Value = serde_json::from_slice(&result.stderr).unwrap();
    assert_eq!(body["error"]["message"], culprit_model::t!("engine.connstr.sqlite_path"));
    assert!(!String::from_utf8_lossy(&result.stderr).contains("example-password"));
    assert_eq!(std::fs::read(&file).unwrap(), before);
}

#[test]
fn audit_displays_hypothetical_statements_in_request_order() {
    let h = home("audit-indexes");
    std::fs::write(
        h.0.join("connections.toml"),
        "[connections.shop]\nengine = 'postgres'\nhost = 'fixture.invalid'\nenvironment = 'local'\n",
    )
    .unwrap();
    let row = serde_json::json!({
        "connection": "shop",
        "ts": "2026-10-11T12:00:00Z", "client": "client", "tool": "explain", "outcome": "ok",
        "duration_ms": 1.0, "sql": "SELECT total FROM shop.orders",
        "with_indexes": ["CREATE INDEX by_total ON shop.orders (total)", "CREATE INDEX by_status ON shop.orders (status)"],
    });
    let entry = serde_json::from_value(row).unwrap();
    culprit_workspace::Workspace::open_in(&h.0, std::sync::Arc::new(culprit_portable_roster::builtin_roster()))
        .audit(&entry)
        .unwrap();
    let output = run(&h, &["--format", "text", "audit"], None);
    assert!(output.contains("SELECT total FROM shop.orders\n    CREATE INDEX by_total ON shop.orders (total)\n    CREATE INDEX by_status ON shop.orders (status)"));
}

#[test]
fn reports_read_from_files_say_what_they_said() {
    let h = home("reports");
    let mut commands: Vec<Vec<String>> = Vec::new();
    let text =
        |args: &[&str]| -> Vec<String> { ["--format", "text"].iter().chain(args).map(|s| s.to_string()).collect() };
    for report in [
        "mssql-demo.report.json",
        "pg-demo.report.json",
        "mysql-demo.report.json",
        "sqlite-demo.report.json",
        "yugabyte-demo.report.json",
    ] {
        let file = fixture(report);
        commands.push(text(&["findings", "x", "--report", &file]));
        commands.push(text(&["top", "x", "--report", &file]));
        commands.push(text(&["indexes", &file]));
        commands.push(text(&["dashboard", &file]));
        commands.push(text(&["waits", "--file", &file]));
    }
    let (mssql, pg) = (fixture("mssql-demo.report.json"), fixture("pg-demo.report.json"));
    commands.push(text(&["top", "x", "--report", &mssql, "--by", "cpu"]));
    commands.push(vec![
        "--format".into(),
        "md".into(),
        "findings".into(),
        "x".into(),
        "--report".into(),
        mssql.clone(),
    ]);
    commands.push(vec!["--format".into(), "md".into(), "analyze".into(), pg.clone()]);
    commands.push(vec!["--format".into(), "md".into(), "dashboard".into(), pg.clone()]);
    commands.push(text(&["drift", &mssql, &fixture("mssql-demo-staging.report.json")]));
    commands.push(text(&["drift", &pg, &fixture("mysql-demo.report.json")]));
    let lint = "CREATE INDEX ix_orders_status ON orders (status); ALTER TABLE orders ADD COLUMN note text NOT NULL DEFAULT '';";
    commands.push(text(&["lint-sql", "x", "--report", &pg, "--sql", lint]));
    commands.push(text(&["lint-sql", "x", "--report", &pg, "--sql", "SELECT 1"]));
    commands.push(vec![
        "--format".into(),
        "md".into(),
        "lint-sql".into(),
        "x".into(),
        "--report".into(),
        pg.clone(),
        "--sql".into(),
        lint.into(),
    ]);
    commands.push(text(&["show", "x", "nope", "--report", &pg]));
    let said: Vec<String> =
        commands.iter().map(|c| run(&h, &c.iter().map(String::as_str).collect::<Vec<_>>(), None)).collect();
    pin("reports", &said.join("\n"));
}

#[test]
fn plans_say_what_they_said() {
    let h = home("plans");
    let mut said = Vec::new();
    for name in [
        "mssql-actual.sqlplan",
        "mssql-scan.sqlplan",
        "pg-analyze.txt",
        "pg-seqscan.json",
        "mysql-analyze.txt",
        "mysql-scan.json",
        "sqlite-scan.txt",
        "yugabyte-scan.json",
    ] {
        said.push(run(&h, &["--format", "text", "plan", "show", &plan(name)], None));
    }
    said.push(run(&h, &["--format", "text", "plan", "diff", &plan("pg-index.json"), &plan("pg-seqscan.json")], None));
    said.push(run(
        &h,
        &["--format", "text", "plan", "diff", &plan("mssql-seek.sqlplan"), &plan("mssql-scan.sqlplan")],
        None,
    ));
    said.push(run(&h, &["--format", "text", "plan", "show", "nowhere.sqlplan"], None));
    said.push(run(&h, &["--format", "text", "plan", "diff", "-", "-"], None));
    said.push(run(
        &h,
        &["--format", "text", "plan", "export", &plan("pg-index.json"), &plan("pg-seqscan.json"), "--native"],
        None,
    ));
    pin("plans", &said.join("\n"));
}

pub(super) const DEADLOCK: &str = "2026-10-11 13:48:28.887 UTC [539] ERROR:  deadlock detected
2026-10-11 13:48:28.887 UTC [539] DETAIL:  Process 539 waits for ShareLock on transaction 838; blocked by process 545.
\tProcess 545 waits for ShareLock on transaction 837; blocked by process 539.
\tProcess 539: UPDATE customers SET id = id WHERE id = 1
\tProcess 545: UPDATE orders SET id = id WHERE id = 1
2026-10-11 13:48:28.887 UTC [539] HINT:  See server log for query details.
2026-10-11 13:48:28.887 UTC [539] CONTEXT:  while updating tuple (0,1) in relation \"customers\"
2026-10-11 13:48:28.887 UTC [539] STATEMENT:  UPDATE customers SET id = id WHERE id = 1";

#[test]
fn everything_else_says_what_it_said() {
    let h = home("rest");
    let pg = fixture("pg-demo.report.json");
    let mut said = vec![
        run(&h, &["--format", "text", "checks"], None),
        run(&h, &["--format", "text", "sources"], None),
        run(&h, &["--format", "text", "deadlocks", "--file", "-"], Some(DEADLOCK)),
        run(&h, &["--format", "text", "deadlocks"], None),
        run(&h, &["--format", "text", "deadlocks", "x", "--since", "soon"], None),
        run(&h, &["--format", "text", "deadlocks", "x", "--since", "3w"], None),
        run(&h, &["--format", "text", "deadlocks", "x", "--since", "0h"], None),
        run(&h, &["--format", "text", "waits"], None),
        run(&h, &["--format", "text", "waits", "--now"], None),
        run(&h, &["--format", "text", "findings", "nope"], None),
        run(&h, &["--format", "text", "export", "nope"], None),
        run(&h, &["--format", "text", "verify", "nope"], None),
        run(&h, &["--format", "text", "lint-sql", "x", "--report", &pg], None),
        run(&h, &["--format", "text", "lint-sql", "x", "--report", &pg, "--write"], None),
        run(&h, &["--format", "text", "lint-sql", "x", "--report", &pg, "--file", "nowhere.sql"], None),
        run(&h, &["--format", "text", "explain", "x"], None),
        run(&h, &["--format", "md", "waits", "--file", &pg], None),
        run(&h, &["--format", "sarif", "top", "x", "--report", &pg], None),
        run(&h, &["--format", "text", "--lang", "xx", "plan", "show", "nowhere"], None),
        run(&h, &["--format", "text", "changes", "x", "--recent", "soon"], None),
    ];
    let (mssql, staging) = (fixture("mssql-demo.report.json"), fixture("mssql-demo-staging.report.json"));
    said.push(run(&h, &["--format", "sarif", "drift", &mssql, &staging], None));
    pin("rest", &said.join("\n"));
}

fn snapshot_with_sessions_issue(directory: &Path, also_docdb: bool) -> PathBuf {
    let fixture = if also_docdb {
        include_str!("../../../fixtures/yugabyte-demo.json")
    } else {
        include_str!("../../../fixtures/postgres-demo.json")
    };
    let mut snapshot: culprit_core::SnapshotDraft = serde_json::from_str(fixture).unwrap();
    snapshot.workload = None;
    snapshot.pressure = None;
    snapshot.observations.clear();
    snapshot.sources.clear();
    snapshot.notes.clear();
    snapshot.record_unavailable_evidence(
        culprit_core::source_id::SESSIONS,
        culprit_model::message!("view.connection_outcomes.invalid"),
    );
    if also_docdb {
        snapshot.record_unavailable_evidence(
            culprit_core::source_id::DOCDB_ACTIVITY_HISTORY,
            culprit_model::i18n::Message::Text { text: "Independent native activity source gap.".into() },
        );
    }
    let path = directory.join("snapshot-with-withheld-session-evidence.json");
    std::fs::write(&path, serde_json::to_vec(&snapshot).unwrap()).unwrap();
    path
}

#[test]
fn waits_file_text_keeps_a_withheld_sessions_source_visible_without_a_raw_carrier() {
    let h = home("waits-sessions-source-text");
    let path = snapshot_with_sessions_issue(&h.0, false);
    let output = run(&h, &["--format", "text", "waits", "--file", path.to_str().unwrap()], None);
    assert!(!output.contains("[exit"), "{output}");
    assert!(output.contains(&culprit_model::t!("view.connection_outcomes.invalid")), "{output}");
    assert!(!output.contains("9007199254740993"));
    assert!(!output.contains("Retained outcome rows: 0"));
}

#[test]
fn waits_file_json_keeps_both_sessions_and_existing_native_source_gaps_without_fabricating_counts() {
    let h = home("waits-sessions-source-json");
    let path = snapshot_with_sessions_issue(&h.0, true);
    let output = run(&h, &["--format", "json", "waits", "--file", path.to_str().unwrap()], None);
    assert!(!output.contains("[exit"), "{output}");
    let (_, body) = output.split_once('\n').unwrap();
    let body: serde_json::Value = serde_json::from_str(body).unwrap();
    let notes = body["notes"].as_array().unwrap();
    assert!(notes.contains(&serde_json::json!(culprit_model::t!("view.connection_outcomes.invalid"))));
    assert!(notes.contains(&serde_json::json!(culprit_model::t!("core.redact.collection_omitted"))));
    assert!(!body.to_string().contains("Independent native activity source gap."));
    assert!(body["pressure"].is_null());
    assert!(body.get("connection_outcomes").is_none());
    assert!(!body.to_string().contains("native_rows"));
}

#[test]
fn saved_waits_file_keeps_measured_waits_and_unavailable_jobs() {
    let h = home("waits-unavailable-jobs");
    let report = culprit_workspace::capture_fixtures::jobs::saved_waits_with_unavailable_jobs();
    let path = h.0.join("saved-waits.report.json");
    std::fs::write(&path, serde_json::to_vec(&report).unwrap()).unwrap();

    let output = execute(&h, &["--format", "json", "waits", "--file", path.to_str().unwrap()], None);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let reply: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let wait = &reply["waits"]["categories"][0];
    assert_eq!(wait["top_wait"], "data file reads and writes");
    assert!(wait["wait_ms"].as_f64().unwrap() > 0.0);
    let jobs = &reply["job_section"];
    assert_eq!(jobs["header"]["status"], "unavailable");
    assert_eq!(jobs["header"]["unavailable_reasons"][0]["message"]["text"], culprit_model::t!("view.jobs.invalid"));
    assert!(jobs["header"]["observed_rows"].is_null());
    assert_eq!(jobs["rows"], serde_json::json!([]));
}

#[tokio::test]
async fn cli_and_mcp_publish_the_same_saved_sections_from_the_original() {
    use culprit_core::Report;
    use culprit_core::telemetry::TelemetryRecord;
    use culprit_model::AuthKind;
    use culprit_portable_roster::engine_ids;
    use culprit_workspace::capture_fixtures::mssql_agent_jobs::{MssqlAgentJobsCase, mssql_agent_jobs_evidence};
    use culprit_workspace::{AgentAccess, NewConnection, Workspace, reports};
    use serde_json::{Value, json};
    use std::sync::Arc;

    let h = home("waits-shared-sections");
    let roster = Arc::new(culprit_portable_roster::builtin_roster());
    let ws = Arc::new(Workspace::open_in(&h.0, roster));
    let name = "saved-waits";
    ws.connections()
        .add(NewConnection {
            name: name.into(),
            input: "Server=agent.example,14333;Database=culprit_demo".into(),
            engine: Some(engine_ids::MSSQL),
            auth: Some(AuthKind::PASSWORD),
            ..Default::default()
        })
        .unwrap();
    ws.set_agent_access(name, AgentAccess::Stats).unwrap();
    let mut snapshot: culprit_core::SnapshotDraft =
        serde_json::from_str(include_str!("../../../fixtures/mssql-demo.json")).unwrap();
    // Agent monitors an instance. An unknown scan namespace keeps the captured rows but withholds placement.
    snapshot.identity = None;
    snapshot.record_unavailable_evidence(
        culprit_core::source_id::SUSPECT_PAGES,
        culprit_model::message!("view.suspect_pages.invalid"),
    );
    if let Some(pressure) = &mut snapshot.pressure {
        pressure.native.connection_outcomes = None;
    }
    snapshot.record_unavailable_evidence(
        culprit_core::source_id::SESSIONS,
        culprit_model::message!("view.connection_outcomes.invalid"),
    );
    let (source, records) = mssql_agent_jobs_evidence(MssqlAgentJobsCase::Failed);
    let observations = records
        .into_iter()
        .map(|record| {
            let TelemetryRecord::Operational(row) = record else { panic!("Agent observation") };
            row
        })
        .collect();
    snapshot
        .set_jobs_fact(Some(culprit_core::facts::EngineFact::jobs_from_source(&source, observations, true).unwrap()));
    let owner = ws.roster().require(&snapshot.server.engine).unwrap();
    let mut report: Report = culprit_core::analysis::analyze_admitted(snapshot, &[], ws.roster(), owner).unwrap();
    // Keep an independent reference to the original grant before dropping the saved
    // job projection. Both front doors must recover it from the recorded facts.
    let mut original = json!({});
    culprit_workspace::presentation::sections::ReportSections::prepared(&report.sections)
        .write_json(&mut original, None);
    // A replayed observation owns its clock even when the enclosing scan started earlier.
    original["job_section"]["header"]["provenance"]["taken_at"] =
        json!(source.observation.snapshot().unwrap().observed_until);
    report.set_jobs(None);
    reports::save_for_connection(&ws, name, &report).unwrap();

    let cli = execute(&h, &["--format", "json", "waits", name], None);
    assert!(cli.status.success(), "{}", String::from_utf8_lossy(&cli.stderr));
    let cli: Value = serde_json::from_slice(&cli.stdout).unwrap();
    let server = culprit_mcp::CulpritMcp::new(ws.clone(), Default::default());
    let arguments = json!({ "connection": name, "report_id": report.snapshot.id }).as_object().unwrap().clone();
    let reply = server.handle("contract", "waits", arguments.clone()).await;
    let mcp: Value = serde_json::from_str(&reply.content[0].as_text().unwrap().text).unwrap();
    assert_ne!(reply.is_error, Some(true), "{mcp}");

    assert_eq!(cli["connection_outcomes_unavailable"], culprit_model::t!("view.connection_outcomes.invalid"));
    assert_eq!(mcp["connection_outcomes_unavailable"], cli["connection_outcomes_unavailable"]);
    assert!(cli.get("connection_outcomes").is_none());
    assert!(mcp.get("connection_outcomes").is_none());
    assert_eq!(mcp["sections"], cli["sections"]);
    let history =
        cli["sections"].as_array().unwrap().iter().find(|section| section["header"]["id"] == "suspect_pages").unwrap();
    assert_eq!(history["header"]["status"], "unavailable");
    assert!(history["header"]["observed_rows"].is_null());
    assert_eq!(
        history["header"]["unavailable_reasons"][0]["message"]["text"],
        culprit_model::t!("view.suspect_pages.invalid")
    );
    let jobs = &cli["job_section"];
    assert_eq!(jobs["header"]["provenance"]["taken_at"], source.observation.snapshot().unwrap().observed_until);
    assert!(jobs["header"]["provenance"]["database"].is_null());
    let rows = jobs["rows"].as_array().unwrap();
    let presented = mcp["job_rows"]["presented"].as_u64().unwrap() as usize;
    assert!(!rows.is_empty());
    assert_eq!(mcp["job_rows"]["available"], rows.len());
    assert_eq!(mcp["job_section"]["header"], jobs["header"]);
    assert_eq!(mcp["job_section"]["rows"], json!(rows[..presented]));
    assert!(
        rows.iter()
            .flat_map(|row| row["metrics"].as_array().unwrap())
            .any(|metric| { metric["key"] == "view.mssql_agent_jobs.field.service_status" && metric["text"] == "4" })
    );
    assert!(!jobs.to_string().contains("private-recorded-server"));

    ws.set_agent_access(name, AgentAccess::Query).unwrap();
    let reply = server.handle("contract", "waits", arguments).await;
    assert_ne!(reply.is_error, Some(true));
    let query: Value = serde_json::from_str(&reply.content[0].as_text().unwrap().text).unwrap();
    let original_rows = original["job_section"]["rows"].as_array().unwrap();
    assert_eq!(original_rows.len(), rows.len());
    assert_eq!(query["job_rows"], mcp["job_rows"]);
    assert_eq!(query["job_section"]["rows"], json!(original_rows[..presented]));
    assert_eq!(query["job_section"]["header"], original["job_section"]["header"]);
    assert_eq!(query["sections"], original["sections"]);
    for (private, public) in original_rows.iter().zip(rows) {
        assert_eq!(public["state"], private["state"]);
        assert_eq!(public["occurred_at"], private["occurred_at"]);
        assert_eq!(public["observation_key"], "[redacted]");
        if private["job_id"].is_string() {
            assert_eq!(public["job_id"], "[redacted]");
            assert_ne!(private["job_id"], public["job_id"]);
        }
    }
}

#[tokio::test]
async fn cli_and_mcp_publish_the_same_bounded_cluster_wait_evidence() {
    use culprit_core::{SnapshotDraft, WaitStat, facts::yugabyte};
    use culprit_model::AuthKind;
    use culprit_portable_roster::engine_ids;
    use culprit_workspace::{AgentAccess, NewConnection, Workspace, reports};
    use culprit_yugabyte_portable::reports::{NodeResource, NodeResources, TerminationHistory};
    use serde_json::{Value, json};
    use std::sync::Arc;

    let h = home("waits-cluster-evidence");
    let ws = Arc::new(Workspace::open_in(&h.0, Arc::new(culprit_portable_roster::builtin_roster())));
    let name = "saved-cluster";
    ws.connections()
        .add(NewConnection {
            name: name.into(),
            input: "postgres://reader@cluster.example:5433/yugabyte".into(),
            engine: Some(engine_ids::YUGABYTE),
            auth: Some(AuthKind::NONE),
            ..Default::default()
        })
        .unwrap();
    ws.set_agent_access(name, AgentAccess::Stats).unwrap();
    let mut snapshot: SnapshotDraft =
        serde_json::from_str(include_str!("../../../fixtures/yugabyte-demo.json")).unwrap();
    snapshot.identity = None;
    // Give Query a statement it can disclose independently of the shared node and termination evidence.
    let sql = "SELECT 'wait-query-canary' AS sample";
    let wait = WaitStat {
        category: "CPU".into(),
        wait_type: Some("CPU".into()),
        wait_ms: Some(75.0),
        tasks: None,
        mechanism: None,
    };
    snapshot.waits = vec![wait.clone()];
    let query = &mut snapshot.workload.as_mut().unwrap().queries[0];
    query.text = sql.into();
    query.waits = vec![wait];
    let query_id = query.id.clone();
    yugabyte::set_node_resources(
        &mut snapshot,
        Some(NodeResources {
            source: culprit_model::LocalizedText::raw("Native cluster measurements"),
            observed_from: "2026-10-01T10:00:00.001Z".into(),
            observed_until: "2026-10-01T10:00:01.999Z".into(),
            nodes_expected: Some(13),
            partial: true,
            notes: vec![],
            nodes: (0..13)
                .map(|id| NodeResource {
                    node: format!("{id:032x}"),
                    available: id < 12,
                    cpu_user_fraction: (id < 12).then_some(0.0),
                    cpu_system_fraction: None,
                    host_memory_total_bytes: None,
                    host_memory_available_bytes: None,
                    host_memory_free_bytes: None,
                    process_memory: None,
                })
                .collect(),
        }),
    );
    let owner = ws.roster().require(&snapshot.server.engine).unwrap();
    let server = culprit_mcp::CulpritMcp::new(ws.clone(), Default::default());
    for available in [true, false] {
        yugabyte::set_termination_history(
            &mut snapshot,
            available.then(|| TerminationHistory {
                source: culprit_model::LocalizedText::raw("Native termination buffer"),
                requested_start: "2026-09-30T10:00:00Z".into(),
                requested_end: "2026-10-01T10:00:00Z".into(),
                scope: culprit_model::workload::CounterScope::Node,
                nodes: vec![],
                visibility: culprit_model::LocalizedText::raw("Login scope"),
                partial: false,
                notes: vec![],
                events: vec![],
            }),
        );
        snapshot.sources.retain(|source| source.source != culprit_core::source_id::DOCDB_TERMINATIONS);
        if !available {
            snapshot.record_unavailable_evidence(
                culprit_core::source_id::DOCDB_TERMINATIONS,
                culprit_model::i18n::Message::Text { text: "Native termination history unavailable.".into() },
            );
        }
        let report = culprit_core::analysis::analyze_admitted(snapshot.clone(), &[], ws.roster(), owner).unwrap();
        reports::save_for_connection(&ws, name, &report).unwrap();
        let cli = execute(&h, &["--format", "json", "waits", name], None);
        assert!(cli.status.success(), "{}", String::from_utf8_lossy(&cli.stderr));
        let cli: Value = serde_json::from_slice(&cli.stdout).unwrap();
        let args = json!({ "connection": name, "report_id": report.snapshot.id }).as_object().unwrap().clone();
        let reply = server.handle("contract", "waits", args.clone()).await;
        let mcp: Value = serde_json::from_str(&reply.content[0].as_text().unwrap().text).unwrap();
        assert_ne!(reply.is_error, Some(true), "{mcp}");
        ws.set_agent_access(name, AgentAccess::Query).unwrap();
        let reply = server.handle("contract", "waits", args).await;
        assert_ne!(reply.is_error, Some(true));
        let granted: Value = serde_json::from_str(&reply.content[0].as_text().unwrap().text).unwrap();
        ws.set_agent_access(name, AgentAccess::Stats).unwrap();
        for key in ["node_resources", "terminations", "terminations_unavailable"] {
            assert_eq!(cli.get(key), mcp.get(key), "{key}");
            assert_eq!(granted.get(key), mcp.get(key), "{key}");
        }
        for shared in [&cli["waits"], &mcp] {
            let preview = &shared["categories"][0]["queries"][0];
            assert_eq!(preview["id"], query_id);
            assert_eq!(preview["text"], "SELECT '?' AS sample");
            assert!(!shared.to_string().contains("wait-query-canary"));
        }
        let preview = &granted["categories"][0]["queries"][0];
        assert_eq!(preview["id"], query_id);
        assert_eq!(preview["text"], sql);
        let text = execute(&h, &["--format", "text", "waits", name], None);
        assert!(text.status.success(), "{}", String::from_utf8_lossy(&text.stderr));
        let text = String::from_utf8(text.stdout).unwrap();
        assert!(!text.contains("wait-query-canary"));
        let resources = &cli["node_resources"];
        assert_eq!(resources["observed_until"], "2026-10-01T10:00:01.999Z");
        assert!(text.contains(resources["observed_until"].as_str().unwrap()));
        assert_eq!(resources["nodes_retained"], 13);
        assert_eq!(resources["nodes_presented"], 12);
        assert_eq!(resources["nodes"][0]["available"], false);
        assert!(resources["nodes"][0]["node"].is_string());
        assert_eq!(resources["nodes"][0]["cpu_user_fraction"], Value::Null);
        assert_eq!(resources["nodes"][1]["cpu_user_fraction"], 0.0);
        if available {
            assert_eq!(cli["terminations"]["records_retained"], 0);
            assert_eq!(cli["terminations"]["requested_end"], "2026-10-01T10:00:00Z");
            assert!(text.contains(cli["terminations"]["requested_end"].as_str().unwrap()));
            assert!(cli.get("terminations_unavailable").is_none());
        } else {
            assert_eq!(cli["terminations_unavailable"], culprit_model::t!("core.redact.collection_omitted"));
            assert!(text.contains(cli["terminations_unavailable"].as_str().unwrap()));
            assert!(cli.get("terminations").is_none());
        }
        // The private owner keeps the originals after both projections.
        let saved = ws.reports().at(name, &report.snapshot.id).unwrap();
        let original = yugabyte::node_resources(&saved.snapshot).unwrap();
        let private_node = format!("{:032x}", 12);
        assert_eq!(original.nodes[12].node, private_node);
        assert_eq!(original.source.text(), "Native cluster measurements");
        if available {
            let history = yugabyte::termination_history(&saved.snapshot).unwrap();
            assert_eq!(history.source.text(), "Native termination buffer");
            assert_eq!(history.visibility.text(), "Login scope");
        } else {
            assert_eq!(
                saved.snapshot.source_problem(&[culprit_core::source_id::DOCDB_TERMINATIONS]).as_deref(),
                Some("Native termination history unavailable.")
            );
        }
        for public in [cli.to_string(), mcp.to_string(), granted.to_string(), text] {
            for private in [
                "Native cluster measurements",
                "Native termination buffer",
                "Login scope",
                "Native termination history unavailable.",
                private_node.as_str(),
            ] {
                assert!(!public.contains(private), "shared cluster output exposed {private}");
            }
        }
    }
}

#[tokio::test]
async fn cli_and_mcp_publish_the_same_native_statement_counters_and_denied_source() {
    use culprit_core::SnapshotDraft;
    use culprit_core::telemetry::{StatementCounterSnapshot, TelemetryRecord};
    use culprit_model::{AuthKind, error::ErrorCode};
    use culprit_portable_roster::engine_ids;
    use culprit_workspace::capture_fixtures::statement_work::statement_outcome_evidence_cases;
    use culprit_workspace::{AgentAccess, NewConnection, Workspace, reports};
    use serde_json::{Value, json};
    use std::sync::Arc;

    let home = home("waits-shared-statement-counters");
    let ws = Arc::new(Workspace::open_in(&home.0, Arc::new(culprit_portable_roster::builtin_roster())));
    let name = "saved-statement-counters";
    ws.connections()
        .add(NewConnection {
            name: name.into(),
            input: "mysql://reader@fixture.invalid:3306/app".into(),
            engine: Some(engine_ids::MYSQL),
            auth: Some(AuthKind::NONE),
            ..Default::default()
        })
        .unwrap();
    let mut snapshot: SnapshotDraft = serde_json::from_str(include_str!("../../../fixtures/mysql-demo.json")).unwrap();
    snapshot.identity = None;
    snapshot.server.database = "app".into();
    snapshot.workload = None;
    snapshot.observations.clear();
    let (source, records) = statement_outcome_evidence_cases().into_iter().next().unwrap();
    let rows = records
        .into_iter()
        .map(|record| {
            let TelemetryRecord::Operational(row) = record else { panic!("statement counter") };
            row
        })
        .collect();
    let measured = StatementCounterSnapshot::from_source(&source, rows).unwrap();
    let denied = StatementCounterSnapshot::unavailable(&measured.source, ErrorCode::PermissionDenied, None);
    let owner = ws.roster().require(&snapshot.server.engine).unwrap();
    let server = culprit_mcp::CulpritMcp::new(ws.clone(), Default::default());
    for (available, counters) in [(true, measured), (false, denied)] {
        snapshot.set_statement_work(Some(Box::new(counters)));
        let report = culprit_core::analysis::analyze_admitted(snapshot.clone(), &[], ws.roster(), owner).unwrap();
        reports::save_for_connection(&ws, name, &report).unwrap();

        let cli = execute(&home, &["--format", "json", "waits", name], None);
        assert!(cli.status.success(), "{}", String::from_utf8_lossy(&cli.stderr));
        let cli: Value = serde_json::from_slice(&cli.stdout).unwrap();
        let statement = &cli["statement_work"];
        for grant in [AgentAccess::Stats, AgentAccess::Query] {
            ws.set_agent_access(name, grant).unwrap();
            let args = json!({ "connection": name, "report_id": report.snapshot.id }).as_object().unwrap().clone();
            let reply = server.handle("contract", "waits", args).await;
            let mcp: Value = serde_json::from_str(&reply.content[0].as_text().unwrap().text).unwrap();
            assert_ne!(reply.is_error, Some(true), "{mcp}");
            assert_eq!(mcp["statement_work"], *statement);
        }

        if available {
            assert_eq!(statement["read_bounds"]["observed_until"], "2020-01-01T12:00:01Z");
            assert_eq!(statement["entries"][0]["observed_at"], "2020-01-01T12:00:00.123456Z");
            assert_eq!(statement["entries"][0]["outcomes"]["errors"], "9007199254740993");
            assert_eq!(statement["entries"][0]["outcomes"]["warnings"], "0");
        } else {
            assert_eq!(statement["source_state"], "unavailable");
            assert_eq!(statement["source_error_code"], "permission_denied");
            assert_eq!(statement["entries"], json!([]));
            assert!(statement["read_bounds"].is_null());
        }
        let public = statement.to_string();
        for private in ["fixture.invalid", "0123456789abcdef0123456789abcdef", "manifest_sha256"] {
            assert!(!public.contains(private), "{public}");
        }
    }
}

#[tokio::test]
async fn cli_and_mcp_publish_query_fragments_with_original_windows_and_no_native_receipt() {
    use culprit_core::SnapshotDraft;
    use culprit_core::telemetry::*;
    use culprit_model::AuthKind;
    use culprit_model::{CaptureIdentity, CaptureRevision, plan::digest};
    use culprit_portable_roster::engine_ids;
    use culprit_protocol::{ReferenceCoverage, TelemetryStream};
    use culprit_workspace::capture_fixtures::queries::{query_runtime_fragment_evidence, query_wait_fragment_evidence};
    use culprit_workspace::{AgentAccess, NewConnection, Workspace, reports};
    use serde_json::{Value, json};
    use std::sync::Arc;

    fn read(
        source: CollectionDescription,
        rows: Vec<TelemetryRecord>,
        stream: TelemetryStream,
    ) -> Box<CapturedQueryHistoryRead> {
        let capture = CaptureIdentity {
            observation_id: "query-fragments-original".into(),
            revision: Some(CaptureRevision {
                outbox_id: "fixture-outbox".into(),
                owner_epoch: "1".into(),
                sequence: "1".into(),
            }),
        };
        let rows = rows
            .into_iter()
            .filter(|row| {
                matches!(
                    (stream, row),
                    (TelemetryStream::QueryRuntime, TelemetryRecord::QueryRuntime(_))
                        | (TelemetryStream::QueryWaits, TelemetryRecord::QueryWaits(_))
                )
            })
            .enumerate()
            .map(|(ordinal, row)| (ExportedRecord::new(&source, &capture, row).unwrap(), ordinal as u32))
            .collect::<Vec<_>>();
        let receipt = CapturedReadRef::new(
            &source,
            capture,
            digest(b"private-fragment-manifest"),
            vec![CapturedStreamRows { stream, rows: rows.len() as u32 }],
        )
        .unwrap();
        Box::new(
            CapturedQueryHistoryRead::from_exports(
                source,
                receipt,
                ReferenceCoverage::default(),
                ("2020-01-02T00:00:00Z".into(), "2020-01-02T00:00:01Z".into()),
                rows,
                true,
            )
            .unwrap(),
        )
    }

    let h = home("waits-query-fragments");
    let ws = Arc::new(Workspace::open_in(&h.0, Arc::new(culprit_portable_roster::builtin_roster())));
    let name = "saved-fragments";
    ws.connections()
        .add(NewConnection {
            name: name.into(),
            input: "Server=source.example,14333;Database=culprit_demo".into(),
            engine: Some(engine_ids::MSSQL),
            auth: Some(AuthKind::PASSWORD),
            ..Default::default()
        })
        .unwrap();
    ws.set_agent_access(name, AgentAccess::Stats).unwrap();
    let mut snapshot: SnapshotDraft = serde_json::from_str(include_str!("../../../fixtures/mssql-demo.json")).unwrap();
    snapshot.identity = None;
    let (source, rows) = query_runtime_fragment_evidence(true);
    let runtime_window = source.query_history().unwrap().interval.clone();
    let runtime = read(source, rows, TelemetryStream::QueryRuntime);
    culprit_core::facts::mssql::set_runtime_fragments(
        &mut snapshot,
        Some(Box::new(RecordedQueryHistoryRead::Captured { read: runtime })),
    );
    let (source, rows) = query_wait_fragment_evidence();
    let wait_window = source.query_history().unwrap().interval.clone();
    let waits = read(source, rows, TelemetryStream::QueryWaits);
    culprit_core::facts::mssql::set_query_wait_fragments(
        &mut snapshot,
        Some(Box::new(RecordedQueryHistoryRead::Captured { read: waits })),
    );
    let owner = ws.roster().require(&snapshot.server.engine).unwrap();
    let report = culprit_core::analysis::analyze_admitted(snapshot, &[], ws.roster(), owner).unwrap();
    reports::save_for_connection(&ws, name, &report).unwrap();

    let cli = execute(&h, &["--format", "json", "waits", name], None);
    assert!(cli.status.success(), "{}", String::from_utf8_lossy(&cli.stderr));
    let cli: Value = serde_json::from_slice(&cli.stdout).unwrap();
    let server = culprit_mcp::CulpritMcp::new(ws.clone(), Default::default());
    let args = json!({ "connection": name, "report_id": report.snapshot.id }).as_object().unwrap().clone();
    let reply = server.handle("contract", "waits", args.clone()).await;
    let mcp: Value = serde_json::from_str(&reply.content[0].as_text().unwrap().text).unwrap();
    assert_ne!(reply.is_error, Some(true), "{mcp}");
    ws.set_agent_access(name, AgentAccess::Query).unwrap();
    let query_reply = server.handle("contract", "waits", args).await;
    assert_ne!(query_reply.is_error, Some(true));
    let query: Value = serde_json::from_str(&query_reply.content[0].as_text().unwrap().text).unwrap();
    let human = execute(&h, &["--format", "md", "waits", name], None);
    assert!(human.status.success(), "{}", String::from_utf8_lossy(&human.stderr));
    let markdown = String::from_utf8(human.stdout).unwrap();
    assert!(markdown.contains("2020-01-02T00:00:01Z"));
    assert!(markdown.contains(runtime_window.from.as_str()));
    assert!(markdown.contains(wait_window.until.as_str()));
    assert!(!markdown.contains("fixture-outbox"));
    for (key, window) in [("runtime_fragments", runtime_window), ("query_wait_fragments", wait_window)] {
        let section = &cli[key];
        assert_eq!(&mcp[key], section);
        assert_eq!(&query[key], section);
        assert_eq!(section["history_window"], json!({ "from": window.from, "until": window.until }));
        assert_eq!(section["collected_until"], "2020-01-02T00:00:01Z");
        assert_eq!(section["entries_presented"], 2);
        assert!(section["entries"][0]["reference"].is_string());
        assert!(section.get("description").is_none() && section.get("read").is_none());
        assert!(section["entries"][0].get("native").is_none());
        assert!(!section.to_string().contains("fixture-outbox"));
    }
    assert!(cli["runtime_fragments"].to_string().contains("9007199254740993"));
    let wait = culprit_model::t!(
        "view.query_wait_fragments.quantity",
        value = culprit_model::format::digits("9007199254740993".into()),
        unit = "µs"
    );
    assert_eq!(cli["query_wait_fragments"]["entries"][0]["metrics"][0]["text"], wait);
}

#[test]
fn raw_add_refuses_a_ca_the_native_mode_ignores() {
    let h = home("tls-ca-applicability");
    for url in [
        "postgres://reader@db.example/orders?sslmode=prefer&sslrootcert=/test/ca.pem",
        "postgres://reader@db.example/orders?sslmode=allow&sslrootcert=/test/ca.pem",
        "mysql://reader@db.example/orders?ssl-mode=REQUIRED&ssl-ca=/test/ca.pem",
        "mysql://reader@db.example/orders?ssl-mode=on&ssl-ca=/test/ca.pem",
        "clickhouse://reader@db.example/orders?sslmode=disable&sslrootcert=/test/ca.pem",
    ] {
        let added = execute(&h, &["conn", "add", "ignored-ca", "--no-test", "--url", url], None);
        assert!(!added.status.success(), "CLI saved an unused CA for {url}");
        assert!(
            String::from_utf8_lossy(&added.stderr).contains("These certificate settings are not supported"),
            "{}",
            String::from_utf8_lossy(&added.stderr),
        );
    }
    let valid = execute(
        &h,
        &[
            "conn",
            "add",
            "verified",
            "--no-test",
            "--url",
            "postgres://reader@db.example/orders?sslmode=require&sslrootcert=/test/ca.pem",
        ],
        None,
    );
    assert!(valid.status.success(), "{}", String::from_utf8_lossy(&valid.stderr));
    let legacy = execute(
        &h,
        &["conn", "add", "legacy", "--no-test", "--url", "mysql://reader@db.example/orders?ssl-mode=on"],
        None,
    );
    assert!(legacy.status.success(), "{}", String::from_utf8_lossy(&legacy.stderr));
    let stored = std::fs::read_to_string(h.0.join("connections.toml")).unwrap();
    assert!(stored.contains("ssl-mode = \"on\""));
    assert!(!stored.contains("ignored-ca"));
}

#[test]
fn invalid_connection_is_refused_before_reading_password_stdin() {
    let home = home("tls-password-stdin");
    let mut child = cli(&home)
        .args([
            "conn",
            "add",
            "invalid-ca",
            "--no-test",
            "--password-stdin",
            "--url",
            "postgres://reader@db.example/orders?sslmode=prefer&sslrootcert=/certs/orders.pem",
        ])
        .env("NO_COLOR", "1")
        .env_remove("CULPRIT_LANG")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // Taking the handle also keeps wait_with_output from closing the writer itself.
    let silent_writer = child.stdin.take().unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while child.try_wait().unwrap().is_none() {
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("invalid TLS input waited for the open password pipe");
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let output = child.wait_with_output().unwrap();
    drop(silent_writer);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("These certificate settings are not supported"));
}

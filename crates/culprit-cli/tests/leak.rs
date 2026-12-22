//! Drive the real entry point without a disclosure grant. Each command reads only the test workspace or explicitly
//! supplied local files, so an unavailable database cannot turn this into a suite of accepted refusals.
use super::workspace::{Home, cli, home};
use culprit_workspace::{AgentAccess, AuditEntry, AuditOutcome, NewConnection, Workspace, reports};
use serde_json::Value;
use std::fs;
use std::sync::Arc;

#[path = "../../../tests/support/disclosure_event.rs"]
mod disclosure_event;
#[path = "../../../tests/support/disclosure.rs"]
mod disclosure_probe;
#[path = "../../../tests/support/disclosure_scan.rs"]
mod disclosure_scan;
#[path = "../../../tests/support/disclosure_snapshot.rs"]
mod disclosure_snapshot;

use disclosure_probe::{DATABASE, HOST, LOGIN, VALUE, violation};
use disclosure_snapshot::{engines, marked_snapshot};

fn published(home: &Home, args: &[&str]) -> String {
    let output = cli(home).args(args).env("NO_COLOR", "1").env_remove("CULPRIT_LANG").output().unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert_eq!(violation(&stderr), None, "{args:?} stderr");
    assert_eq!(violation(&stdout), None, "{args:?} stdout");
    assert!(output.status.success(), "{args:?}: {stderr}");
    assert!(!stdout.trim().is_empty(), "{args:?}");
    stdout
}

fn json(home: &Home, args: &[&str]) -> Value {
    let stdout = published(home, &[&["--json"][..], args].concat());
    serde_json::from_str(&stdout).unwrap_or_else(|error| panic!("{args:?}: {error}"))
}

fn denied_json(home: &Home, args: &[&str]) -> (Option<Value>, Value) {
    let output = cli(home).arg("--json").args(args).env_remove("CULPRIT_LANG").output().unwrap();
    assert_eq!(output.status.code(), Some(1), "{args:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert_eq!(violation(&stdout), None, "{args:?} stdout");
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert_eq!(violation(&stderr), None, "{args:?} stderr");
    let refusal: Value = serde_json::from_str(&stderr).unwrap_or_else(|error| panic!("{args:?}: {error}"));
    assert!(refusal["error"]["code"].is_string(), "{args:?}: expected a typed refusal");
    let receipt = (!stdout.is_empty()).then(|| serde_json::from_str(&stdout).expect("a single JSON outcome"));
    (receipt, refusal)
}

#[test]
fn native_log_json_and_event_xml_withhold_context_in_the_cli_publication() {
    let h = home("disclosure-logs");
    let log = h.path().join("postgres.jsonl");
    let entry = serde_json::json!({
        "timestamp":"2020-01-01 01:02:03.123 UTC", "state_code":"53200", "error_severity":"ERROR",
        "dbname":DATABASE, "user":LOGIN, "remote_host":HOST, "pid":539, "session_id":"5e0bf100.21b",
        "session_start":"2020-01-01 01:00:00 UTC", "line_num":1, "query_id":-9007199254740993_i64,
        "message":VALUE, "statement":format!("SELECT '{VALUE}' FROM items WHERE id=42")
    });
    fs::write(&log, entry.to_string()).unwrap();
    let result = json(&h, &["logs", log.to_str().unwrap(), "--input-format", "json"]);
    assert_eq!(result["report"]["entries"].as_array().unwrap().len(), 1);
    let events = h.path().join("events.xml");
    fs::write(&events, disclosure_event::marked_event_xml()).unwrap();
    let result = json(&h, &["logs", events.to_str().unwrap(), "--input-format", "mssql-xe-xml"]);
    assert_eq!(result["native_events"]["timeline"].as_array().unwrap().len(), 1);
}

#[test]
fn a_local_scan_without_a_persistent_key_reports_only_the_failed_attempt() {
    let h = home("disclosure-scan");
    let ws = Workspace::open_in(h.path(), Arc::new(culprit_portable_roster::builtin_roster()));
    let sql = disclosure_scan::install_scan(&ws, h.path());
    // The launcher disables the OS keychain. The paired CLI output test runs a provisioned scan.
    for args in [&["scan", "local"][..], &["scan", "local", "--full"]] {
        let (receipt, refusal) = denied_json(&h, args);
        assert_eq!(refusal["error"]["code"], "permission_denied");
        let receipt = receipt.expect("failed acquisition receipt");
        assert_eq!(receipt["error"], refusal["error"]);
        assert!(receipt["provider_acquisition"].is_object());
        assert!(receipt.get("snapshot").is_none());
    }
    ws.audit(&AuditEntry {
        ts: "2026-01-01T00:00:00Z".into(),
        client: "test".into(),
        tool: "run_query".into(),
        connection: Some("local".into()),
        outcome: AuditOutcome::Error,
        duration_ms: 1.0,
        sql: Some(sql.clone()),
        sql_len: None,
        sql_fingerprint: None,
        with_indexes: Some(vec![format!("CREATE INDEX ix ON items (name) WHERE name = '{VALUE}'")]),
        message: None,
    })
    .unwrap();
    assert_eq!(violation(&fs::read_to_string(ws.paths().data.join("audit.jsonl")).unwrap()), None, "agent audit log");
    assert!(published(&h, &["audit"]).contains("run_query"));
    let project = h.path().join("project");
    fs::create_dir(&project).unwrap();
    for args in [
        &["explain", "local", "--sql", sql.as_str()][..],
        &["doctor", "local"],
        &["collect", "collections", "local"],
        &["mark", "local", "--list"],
        &["conn", "list"],
        &["saved", "list"],
        &["agent", "init", "--dir", project.to_str().unwrap(), "--no-mcp"],
        &["audit"],
        &["checks"],
        &["sources"],
    ] {
        assert!(!json(&h, args).is_null(), "{args:?}");
    }
}

#[test]
fn missing_sources_and_malformed_evidence_refuse_without_reprinting_arguments() {
    let h = home("disclosure-refusals");
    let config = h.path().join("evidence.json");
    fs::write(&config, serde_json::json!({"private": VALUE, "database": DATABASE}).to_string()).unwrap();
    let file = config.to_str().unwrap();
    let start = "2026-01-01T00:00:00Z";
    let end = "2026-01-01T01:00:00Z";
    let sql = format!("SELECT '{VALUE}'");
    for args in [
        &["live", "absent"][..],
        &["live", "absent", "--progress", "41"],
        &["blocking", "absent"],
        &["changes", "absent", "--no-cloud"],
        &["events", "absent", "--no-cloud"],
        &["cloud", "absent"],
        &["catalog", "absent"],
        &["run", "absent", "--sql", &sql],
        &["explain", "absent", "--sql", &sql],
        &["mark", "absent", VALUE],
        &["verify", "absent"],
        &["resources", "--config", file],
        &["agent", "triage-warehouse", "--warehouse-evidence", file],
        &["incident", "fixture", "--config", file, "--around", start],
        &["window", "fixture", "--config", file, "--from", start, "--until", end],
    ] {
        let (receipt, _) = denied_json(&h, args);
        assert!(receipt.is_none(), "{args:?}: unexpected receipt before provider admission");
    }
    let (receipt, refusal) = denied_json(&h, &["conn", "test", "absent"]);
    let receipt = receipt.expect("observed probe result");
    assert_eq!(receipt["outcome"]["kind"], "failed");
    assert_eq!(receipt["outcome"]["error"], refusal["error"]);
    assert_eq!(refusal["error"]["code"], "not_found");
    assert!(receipt["acquisition"].is_object());
}

#[test]
fn digest_publishes_advice_as_sql_and_never_replays_baseline_text() {
    let h = home("digest-publication");
    let snapshot = h.path().join("scan.json");
    let previous = h.path().join("previous.json");
    fs::write(&snapshot, include_bytes!("../../../fixtures/postgres-demo.json")).unwrap();
    let file = snapshot.to_str().unwrap();
    let since = previous.to_str().unwrap();
    let current = json(&h, &["digest", "--report", file, "--top", "100"]);
    let statements = |rows: &Value, path: &str| {
        let mut count = 0;
        for row in rows.as_array().unwrap() {
            if let Some(sql) = row.pointer(path).filter(|v| !v.is_null()) {
                assert!(sql.as_str().is_some_and(|s| !s.trim().is_empty()), "expected published SQL at {path}");
                count += 1;
            }
        }
        count
    };
    assert!(statements(&current["top"], "/detail/fix/sql") > 0);
    let advice = &current["index_advice"];
    assert!(statements(&advice["create"], "/sql") + statements(&advice["drop"], "/sql") > 0);
    let compare = |prior: &Value| {
        fs::write(&previous, serde_json::to_vec(prior).unwrap()).unwrap();
        json(&h, &["digest", "--report", file, "--since", since, "--top", "100"])
    };
    let replay = compare(&current);
    // The test launcher explicitly disables the keychain. Identical placeholders cannot prove
    // equal databases. The provisioned comparison is covered by reporting::tests.
    assert!(replay["since"].is_null());
    assert_eq!(replay["top"], current["top"]);
    assert_eq!(replay["index_advice"], current["index_advice"]);
    let index = current["findings"].as_array().unwrap().iter().find(|row| row["check"] == "duplicate-index").unwrap();
    assert!(index["id"].as_str().unwrap().starts_with("duplicate-index:[redacted]"));

    // Previously emitted wire advice and public SQL are display payloads. Neither supplies evidence.
    let mut prior = current.clone();
    prior["top"][0]["detail"]["fix"] = serde_json::json!({
        "summary": VALUE, "sql": {"kind":"advice","parts":[{"kind":"product","text": VALUE}]}
    });
    prior["index_advice"] = serde_json::json!({"create":[{"sql": VALUE}]});
    prior["connection"] = VALUE.into();
    prior["server"] = VALUE.into();
    for row in prior["findings"].as_array_mut().unwrap() {
        row["id"] = format!("{}:{VALUE}:{}", row["check"].as_str().unwrap(), row["id"].as_str().unwrap()).into();
        row["title"] = VALUE.into();
        row["impact"] = VALUE.into();
        row["also"] = serde_json::json!([VALUE]);
        row["detail"] = serde_json::json!({"summary": VALUE, "fix":{"sql": VALUE}});
    }
    let compared = compare(&prior);
    assert!(compared["since"].is_null());
    assert_eq!(compared["top"], current["top"]);
    assert!(!compared.to_string().contains(VALUE));
}

#[test]
fn an_offline_file_digest_cannot_take_a_saved_connections_identity() {
    let h = home("offline-digest");
    let ws = Workspace::open_in(h.path(), Arc::new(culprit_portable_roster::builtin_roster()));
    ws.connections()
        .add(NewConnection {
            name: "saved".into(),
            input: "postgres://reader@example.invalid:5432/shop".into(),
            auth: Some(culprit_model::AuthKind::NONE),
            ..Default::default()
        })
        .unwrap();
    let output = cli(&h).args(["--json", "digest", "saved"]).output().unwrap();
    assert!(!output.status.success());
    let refused: Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(refused["error"]["code"], "permission_denied");
}

#[test]
fn dashboard_text_and_markdown_show_the_same_public_measurements_as_json() {
    let h = home("dashboard-publication");
    let path = h.path().join("scan.json");
    let mut snapshot = marked_snapshot(&culprit_portable_roster::engine_ids::POSTGRES);
    let pressure = snapshot.pressure.get_or_insert_with(Default::default);
    pressure.replicas =
        vec![culprit_model::resources::Replica::new(VALUE, culprit_model::resources::ReplicaRole::Slot)];
    fs::write(&path, serde_json::to_vec(&snapshot).unwrap()).unwrap();
    let file = path.to_str().unwrap();
    let dashboard = json(&h, &["dashboard", file]);
    let tile = |key| dashboard["tiles"].as_array().unwrap().iter().find(|tile| tile["key"] == key).unwrap();
    assert_eq!(tile("replication")["items"].as_array().unwrap().len(), 1);
    let findings = tile("findings");
    let high = findings["metrics"].as_array().unwrap().iter().find(|metric| metric["key"] == "high").unwrap();
    assert_eq!(high["label"], culprit_model::t!("view.dashboard.findings.metric.high"));
    assert_eq!(high["text"], high["value"].as_f64().unwrap().to_string());
    let total = tile("db-time")["metrics"].as_array().unwrap().iter().find(|m| m["key"] == "total").unwrap();
    assert_eq!(total["text"], culprit_model::format::duration(snapshot.workload.unwrap().total_time_ms));
    let headline = dashboard["headline"].as_str().unwrap();
    assert!(!headline.is_empty() && headline != "…");
    for format in ["text", "md"] {
        let rendered = published(&h, &["--format", format, "dashboard", file]);
        assert!(rendered.contains(headline));
        for metric in [high, total] {
            let pair = format!("{} {}", metric["label"].as_str().unwrap(), metric["text"].as_str().unwrap());
            assert!(rendered.contains(&pair), "{format} omitted {pair}");
        }
    }
}

#[test]
fn lint_publication_keeps_original_locations_and_only_writes_the_full_edit_to_the_file() {
    let h = home("lint-publication");
    let report = h.path().join("scan.json");
    fs::write(&report, include_bytes!("../../../fixtures/postgres-demo.json")).unwrap();
    let file = report.to_str().unwrap();
    let header = "-- 💡 migration\nSELECT 1;\n";
    let statement = format!("CREATE INDEX /* {VALUE} */ ix_new ON orders (created_at);");
    let migration =
        format!("{header}{statement}\nALTER TABLE orders ADD COLUMN token varchar(80) NOT NULL DEFAULT '{VALUE}';");
    let args = ["lint-sql", "x", "--report", file, "--sql", &migration];
    let published_json = json(&h, &args);
    let issue = &published_json["findings"][0];
    assert_eq!(issue["id"], "lint:sql-lint:blocking-index:1");
    assert!(issue["facts"]["statement"].is_null());
    assert_eq!(issue["location"]["line"], 3);
    assert_eq!(issue["location"]["start"], header.encode_utf16().count());
    assert_eq!(issue["location"]["end"], header.encode_utf16().count() + statement.encode_utf16().count());
    assert!(issue["fix"]["sql"].as_str().unwrap().contains("CONCURRENTLY"));
    for format in ["text", "md", "sarif"] {
        let shown = published(&h, &[&["--format", format][..], &args].concat());
        assert!(shown.contains("CONCURRENTLY"), "{format}");
        if format == "sarif" {
            let sarif: Value = serde_json::from_str(&shown).unwrap();
            let result = &sarif["runs"][0]["results"][0];
            assert_eq!(result["ruleId"], "sql-lint:blocking-index");
            assert_eq!(result["fingerprints"]["culpritFindingId"], issue["id"]);
            assert_eq!(result["locations"][0]["physicalLocation"]["region"]["startLine"], 3);
        }
    }

    let path = h.path().join(format!("{VALUE}.sql"));
    let script = format!("{header}{statement}\n");
    fs::write(&path, &script).unwrap();
    let lint = ["lint-sql", "x", "--report", file, "--file", path.to_str().unwrap()];
    let sarif = published(&h, &[&["--format", "sarif"][..], &lint].concat());
    assert!(sarif.contains("migration.sql"));
    assert_eq!(fs::read_to_string(&path).unwrap(), script);
    let result = json(&h, &[&lint[..], &["--write"]].concat());
    assert_eq!(result["findings"], serde_json::json!([]));
    assert_eq!(fs::read_to_string(&path).unwrap(), script.replacen("CREATE INDEX", "CREATE INDEX CONCURRENTLY", 1));
}

#[test]
fn saved_report_commands_publish_redacted_json_for_every_engine() {
    let h = home("disclosure-reports");
    let path = h.path().join("snapshot.json");
    let file = path.to_str().unwrap();
    let migration = format!("ALTER TABLE orders ADD COLUMN token varchar(80) NOT NULL DEFAULT '{VALUE}'");
    let mut shows = 0;
    for engine in engines() {
        let snapshot = marked_snapshot(&engine);
        let source = serde_json::to_string(&snapshot).unwrap();
        assert!(source.contains(DATABASE) && source.contains(VALUE));
        fs::write(&path, source).unwrap();
        let findings = json(&h, &["findings", "x", "--report", file]);
        if let Some(id) = findings["findings"][0]["id"].as_str() {
            let shown = json(&h, &["show", "x", id, "--report", file]);
            assert_eq!(shown["finding"]["id"], id);
            shows += 1;
        }
        for args in [
            &["top", "x", "--report", file][..],
            &["indexes", file],
            &["dashboard", file],
            &["waits", "--file", file],
            &["drift", file, file],
            &["digest", "--report", file],
            &["analyze", file],
            &["lint-sql", "x", "--report", file, "--sql", &migration],
        ] {
            let result = json(&h, args);
            assert!(!result.is_null(), "{} {args:?}", engine.as_str());
        }
        published(&h, &["--format", "md", "findings", "x", "--report", file]);
        for format in ["text", "md"] {
            published(&h, &["--format", format, "waits", "--file", file]);
        }
    }
    assert!(shows * 2 >= engines().len(), "too few fixtures reached the single-finding publisher");
}

#[test]
fn plan_and_deadlock_imports_and_exports_do_not_publish_source_values() {
    let h = home("disclosure-imports");
    let deadlock = super::said::DEADLOCK.replace("WHERE id = 1", &format!("WHERE token = '{VALUE}'"));
    assert!(deadlock.contains(VALUE));
    let path = h.path().join("deadlock.log");
    fs::write(&path, deadlock).unwrap();
    let result = json(&h, &["deadlocks", "--file", path.to_str().unwrap()]);
    assert!(!result["deadlocks"].as_array().unwrap().is_empty());
    let path = h.path().join("scan.sqlplan");
    let plan = include_str!("../../culprit-workspace/tests/plans/mssql-scan.sqlplan")
        .replace("customer42@example.com", VALUE)
        .replace("culprit_demo", DATABASE);
    assert!(plan.contains(VALUE));
    fs::write(&path, plan).unwrap();
    let file = path.to_str().unwrap();
    json(&h, &["plan", "show", file]);
    json(&h, &["plan", "diff", file, file]);
    for args in [
        &["plan", "export", file][..],
        &["plan", "export", file, "--native"],
        &["plan", "export", file, "--html"],
        &["plan", "export", file, file],
    ] {
        published(&h, args);
    }
}

#[test]
fn named_report_commands_cannot_publish_without_the_saved_workspace_key() {
    let h = home("disclosure-exports");
    let ws = Workspace::open_in(h.path(), Arc::new(culprit_portable_roster::builtin_roster()));
    let name = "saved-shop";
    let engine = culprit_portable_roster::engine_ids::MSSQL;
    ws.connections()
        .add(NewConnection {
            name: name.into(),
            input: "Server=agent.example,14333;Database=culprit_demo".into(),
            engine: Some(engine.clone()),
            auth: Some(culprit_model::AuthKind::PASSWORD),
            ..Default::default()
        })
        .unwrap();
    ws.set_agent_access(name, AgentAccess::Stats).unwrap();
    let owner = ws.roster().require(&engine).unwrap();
    let report = culprit_core::analysis::analyze_admitted(marked_snapshot(&engine), &[], ws.roster(), owner).unwrap();
    reports::save_for_connection(&ws, name, &report).unwrap();
    for args in [
        &["export", name][..],
        &["export", name, "--html"],
        &["export", name, "--no-redact"],
        &["export", name, "--finding", "unavailable"],
        &["findings", name],
        &["waits", name],
        &["top", name],
    ] {
        let (receipt, refusal) = denied_json(&h, args);
        assert!(receipt.is_none(), "{args:?} published a report without the workspace key");
        assert_eq!(refusal["error"]["code"], "permission_denied", "{args:?}");
    }
}

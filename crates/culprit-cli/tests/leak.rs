//! Drive the real entry point without a disclosure grant. Each command reads only the test workspace or explicitly
//! supplied local files, so an unavailable database cannot turn this into a suite of accepted refusals.
use super::workspace::{Home, cli, home};
use culprit_workspace::{AgentAccess, NewConnection, Workspace, reports};
use serde_json::Value;
use std::fs;
use std::sync::Arc;

#[path = "../../../tests/support/disclosure.rs"]
mod disclosure_probe;
#[path = "../../../tests/support/disclosure_snapshot.rs"]
mod disclosure_snapshot;

use disclosure_probe::{DATABASE, VALUE, violation};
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

#[test]
fn saved_report_commands_publish_redacted_json_for_every_engine() {
    let h = home("disclosure-reports");
    let path = h.0.join("snapshot.json");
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
    }
    assert!(shows * 2 >= engines().len(), "too few fixtures reached the single-finding publisher");
}

#[test]
fn plan_and_deadlock_imports_and_exports_do_not_publish_source_values() {
    let h = home("disclosure-imports");
    let deadlock = super::said::DEADLOCK.replace("WHERE id = 1", &format!("WHERE token = '{VALUE}'"));
    assert!(deadlock.contains(VALUE));
    let path = h.0.join("deadlock.log");
    fs::write(&path, deadlock).unwrap();
    let result = json(&h, &["deadlocks", "--file", path.to_str().unwrap()]);
    assert!(!result["deadlocks"].as_array().unwrap().is_empty());
    let path = h.0.join("scan.sqlplan");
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
fn report_exports_read_a_saved_original_and_withhold_values_by_default() {
    let h = home("disclosure-exports");
    let ws = Workspace::open_in(&h.0, Arc::new(culprit_portable_roster::builtin_roster()));
    let name = "saved-shop";
    let engine = culprit_core::engine_ids::MSSQL;
    ws.add_connection(NewConnection {
        name: name.into(),
        input: "Server=agent.example,14333;Database=culprit_demo".into(),
        engine: Some(engine.clone()),
        auth: Some(culprit_core::AuthKind::PASSWORD),
        ..Default::default()
    })
    .unwrap();
    ws.set_agent_access(name, AgentAccess::Stats).unwrap();
    let owner = ws.roster().require(&engine).unwrap();
    let report = culprit_core::analysis::analyze_admitted(marked_snapshot(&engine), &[], ws.roster(), owner).unwrap();
    reports::save_for_connection(&ws, name, &report).unwrap();
    published(&h, &["export", name]);
    published(&h, &["export", name, "--html"]);
    let findings = json(&h, &["findings", name]);
    let finding = findings["findings"][0]["id"].as_str().expect("demo finding");
    published(&h, &["export", name, "--finding", finding]);
}

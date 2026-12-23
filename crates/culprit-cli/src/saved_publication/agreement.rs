//! One name for each fact. What the command line and MCP print about a saved scan is a field of the scan's published
//! report, with the name and the value it has there. The published report is what `scan --json` prints and what the app
//! reads, so a script, an agent and a person see the same number under the same name.
//!
//! A door may leave a field out. Everything else it prints is looked up in the report, for every engine's demo: a new
//! field or a new record is held to this without a new test. What a door can't yet say in the report's own words is in
//! `OWN_WORDS` with its reason, and a line there that nothing needs any more fails the test.

use super::SavedWorkspace;
use culprit_mcp::{CulpritMcp, Options};
use culprit_model::disclosure::SqlDisclosure;
use culprit_workspace::presentation::records::{self, QueryDetail};
use culprit_workspace::{AgentAccess, NewConnection};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::path::Path;

const DEMOS: [(&str, &str); 6] = [
    ("mssql-demo.report.json", "Server=demo.invalid;Database=shop"),
    ("pg-demo.report.json", "postgres://reader@demo.invalid/shop"),
    ("mysql-demo.report.json", "mysql://reader@demo.invalid/shop"),
    ("sqlite-demo.report.json", "shop.db"),
    ("yugabyte-demo.report.json", "postgres://reader@demo.invalid:5433/shop"),
    ("clickhouse-demo.json", "clickhouse://reader@demo.invalid/shop"),
];

/// What a door prints that the published report doesn't hold under that name. This list only gets shorter.
const OWN_WORDS: &[(&str, &str)] = &[
    ("query.hottest_operator.cost_share", "the plan's owner works it out, the app gets it with the plan's view"),
    ("query.hottest_operator.time_share", "the plan's owner works it out, the app gets it with the plan's view"),
    ("locked.needs", "words for the codes in `missing`, which the app shows as they are"),
];

/// Tools this test doesn't ask, with the reason. This list only gets shorter.
const NOT_ASKED: &[(&str, &str)] = &[
    ("list_connections", "connections, not a scan"),
    ("mark", "writes a mark, prints no scan"),
    ("export_finding", "Markdown for a person"),
    ("dashboard", "one shared record already, except the tool each tile leads to"),
    ("schema", "not yet the report's fields"),
    ("waits", "not yet the report's fields"),
    ("index_advice", "one shared record already"),
    ("lint_sql", "SQL that was never scanned"),
    ("drift", "two scans, one shared record already"),
    ("scan", "needs a database"),
    ("query_plan", "not yet the report's fields"),
    ("plan_insights", "not yet the report's fields"),
    ("last_actual_plan", "needs a measured run"),
    ("what_changed", "two periods, not one scan"),
    ("events", "changes over time, not one scan"),
    ("cloud_metrics", "needs a cloud account"),
    ("explain", "needs a database"),
    ("live", "needs a database"),
    ("blocking", "needs a database"),
    ("deadlocks", "needs a database"),
    ("query_progress", "needs a database"),
    ("verify", "needs a database"),
    ("run_query", "needs a database"),
    ("window", "needs a warehouse"),
    ("artifacts", "needs a warehouse"),
    ("incident", "needs a warehouse"),
    ("resources", "needs a warehouse"),
    ("fleet_attention", "needs a warehouse"),
    ("warehouse_plan_insights", "needs a warehouse"),
    ("warehouse_plan_compare", "needs a warehouse"),
    ("analyze_capture", "a captured file, not a scan"),
    ("analyze_event_xml", "a file of events, not a scan"),
    ("analyze_event_xel", "a file of events, not a scan"),
];

/// How much of a statement's text MCP keeps in a list and on its own.
const CUTS: [(&str, usize); 2] = [("top_queries", 300), ("query", 8_000)];

/// The published report, and where each printed record is in it.
struct Published {
    report: Value,
    /// The one brief of the finding that is asked for.
    brief: String,
}

impl Published {
    /// The record that a door printed at `path`.
    fn original(&self, path: &str, printed: &Value) -> Option<Value> {
        let position = |list: &Value| list.as_array()?.iter().position(|entry| entry["id"] == printed["id"]);
        match path {
            "query" => {
                let at = position(&self.report["snapshot"]["workload"]["queries"])?;
                let mut query = self.report["snapshot"]["workload"]["queries"][at].clone();
                query["cost"] = self.report["summary"]["workload_assessment"]["statements"][at]["cost"].clone();
                query["hottest_operator"] = step(&query["plan"]["root"], &printed["hottest_operator"]["id"]);
                Some(query)
            }
            "workload" => Some(self.report["snapshot"]["workload"].clone()),
            "no_workload" => Some(self.report["summary"]["no_workload"].clone()),
            "scan" => {
                let mut scan = self.report["snapshot"].clone();
                scan["headline"] = self.report["summary"]["headline"].clone();
                Some(scan)
            }
            "brief" => Some(json!(self.brief)),
            "total" => Some(json!(self.report["findings"].as_array()?.len())),
            "locked" => {
                let locked = self.report["locked"].as_array()?;
                locked.iter().find(|locked| locked["check"]["id"] == printed["check"]["id"]).cloned()
            }
            "finding" => Some(self.report["findings"][position(&self.report["findings"])?].clone()),
            _ => None,
        }
    }
}

/// The step of a plan with this id.
fn step(node: &Value, id: &Value) -> Value {
    if node["id"] == *id {
        return node.clone();
    }
    let children = node["children"].as_array().into_iter().flatten();
    children.map(|child| step(child, id)).find(|found| !found.is_null()).unwrap_or(Value::Null)
}

/// Adds a line for each field of `printed` that isn't in `original`, or has another value there.
fn compare(path: &str, printed: &Value, original: &Value, own: &mut BTreeSet<String>, wrong: &mut Vec<String>) {
    if OWN_WORDS.iter().any(|(word, _)| *word == path) {
        if printed != original {
            own.insert(path.into());
        }
        return;
    }
    match (printed, original) {
        (Value::Object(fields), Value::Object(known)) => {
            for (name, value) in fields {
                let path = format!("{path}.{name}");
                compare(&path, value, known.get(name).unwrap_or(&json!("no such field")), own, wrong);
            }
        }
        (Value::Array(items), Value::Array(known)) if items.len() == known.len() => {
            items.iter().zip(known).for_each(|(item, known)| compare(path, item, known, own, wrong));
        }
        _ if printed == original => {}
        _ => wrong.push(format!("{path} is {printed}, and in the report {original}")),
    }
}

/// Every record of an answer, each under the name of its kind: a list `queries` holds a `query` each.
fn records_of(answer: &Value) -> Vec<(String, &Value)> {
    let Value::Object(fields) = answer else { return vec![("answer".into(), answer)] };
    let kind = |name: &str| match name {
        "queries" => "query".to_string(),
        "findings" => "finding".to_string(),
        name => name.to_string(),
    };
    fields
        .iter()
        .flat_map(|(name, value)| match value {
            Value::Array(items) => items.iter().map(|item| (kind(name), item)).collect(),
            value => vec![(name.clone(), value)],
        })
        .collect()
}

fn check(
    door: &str,
    answer: &Value,
    report: &Published,
    cut: Option<(SqlDisclosure, usize)>,
    own: &mut BTreeSet<String>,
) -> Vec<String> {
    let mut wrong = Vec::new();
    for (kind, printed) in records_of(answer) {
        let original = report.original(&kind, printed);
        if OWN_WORDS.iter().any(|(word, _)| *word == kind) {
            if original.as_ref() != Some(printed) {
                own.insert(kind);
            }
            continue;
        }
        let Some(mut original) = original else {
            wrong.push(format!("`{kind}` is no record of the report"));
            continue;
        };
        if let Some((policy, text_chars)) = cut {
            records::shorten(&mut original, policy, text_chars);
        }
        compare(&kind, printed, &original, own, &mut wrong);
    }
    wrong.into_iter().map(|line| format!("{door}: {line}")).collect()
}

/// The names in the first column of the table in docs/agents.md that lists a statement's fields.
fn documented_query_fields() -> BTreeSet<String> {
    let docs = include_str!("../../../../docs/agents.md");
    let section = docs.split("## A statement in JSON").nth(1).unwrap().split("\n## ").next().unwrap();
    let rows = section.lines().filter_map(|line| line.strip_prefix("| ")?.split(" | ").next());
    rows.flat_map(|names| names.split('`').skip(1).step_by(2)).map(str::to_string).collect()
}

#[tokio::test]
async fn every_door_says_a_saved_scan_in_the_words_of_its_published_report() {
    let mut own = BTreeSet::new();
    let mut wrong = Vec::new();
    for (name, input) in DEMOS {
        let workspace = SavedWorkspace::new();
        let ws = workspace.workspace.clone();
        let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures").join(name);
        let saved = ws.reports().analyze_file(&file).unwrap();
        let engine = saved.snapshot.server.engine.clone();
        ws.connections()
            .add(NewConnection {
                name: "demo".into(),
                input: input.into(),
                engine: Some(engine.clone()),
                ..Default::default()
            })
            .unwrap();
        ws.set_agent_access("demo", AgentAccess::Stats).unwrap();
        culprit_workspace::reports::save_for_connection(&ws, "demo", &saved).unwrap();

        let report = workspace.json(&["--format", "json", "findings", "demo"]).await;
        let finding = report["findings"].as_array().unwrap().iter().find(|finding| finding["queries"][0].is_object());
        let finding = finding.expect("a finding about a query")["id"].as_str().unwrap().to_string();
        let policy = SqlDisclosure::redacted(ws.roster().require(&engine).unwrap());
        let brief = {
            let loaded = ws.require_local_saved_report("demo").unwrap().report().unwrap().unwrap();
            let admitted = culprit_workspace::resolve_report(&loaded, ws.roster()).unwrap();
            let published = records::published(&admitted, policy).unwrap();
            let asked = published.findings.iter().find(|entry| entry.id.as_str() == finding).unwrap();
            records::brief(&published, asked).unwrap()
        };
        let report = Published { report, brief };
        for command in [&["top", "demo"][..], &["show", "demo", &finding]] {
            let answer = workspace.json(&[&["--format", "json"], command].concat()).await;
            wrong.extend(check(&format!("{name}: culprit {}", command[0]), &answer, &report, None, &mut own));
        }

        let query = saved.snapshot.queries()[0].id.clone();
        let server = CulpritMcp::new(ws, Options::default());
        let tools = CulpritMcp::registered_tool_names();
        assert!(NOT_ASKED.iter().all(|(name, _)| tools.contains(name)), "a tool in NOT_ASKED is gone");
        for tool in tools {
            if NOT_ASKED.iter().any(|(name, _)| *name == tool) {
                continue;
            }
            let mut args = serde_json::Map::from_iter([("connection".to_string(), json!("demo"))]);
            match tool {
                "query" => args.insert("query_id".into(), json!(query)),
                "finding" => args.insert("id".into(), json!(finding)),
                "findings" => args.insert("limit".into(), json!(100)),
                _ => None,
            };
            let reply = server.handle("agreement", tool, args).await;
            let body = &reply.content[0].as_text().unwrap().text;
            assert_ne!(reply.is_error, Some(true), "{tool}: {body}");
            let cut = CUTS.iter().find(|(name, _)| *name == tool).map(|(_, chars)| (policy, *chars));
            let answer = serde_json::from_str(body).unwrap();
            wrong.extend(check(&format!("{name}: MCP {tool}"), &answer, &report, cut, &mut own));
        }
    }
    let fields: BTreeSet<_> = QueryDetail::Whole.names().map(str::to_string).collect();
    assert_eq!(documented_query_fields(), fields, "docs/agents.md names the fields of a statement");
    assert!(wrong.is_empty(), "{} fields disagree:\n{}", wrong.len(), wrong[..wrong.len().min(40)].join("\n"));
    let unused: Vec<_> = OWN_WORDS.iter().filter(|(word, _)| !own.contains(*word)).collect();
    assert!(
        unused.is_empty(),
        "every door says these in the report's words now, so take them off the list: {unused:?}"
    );
}

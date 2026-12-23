//! One answer, whoever asks. The app receives the saved scan itself. The command line prints that record masked, and an
//! agent gets it masked or, with Query access, as it is. What a door prints of a scan is a field of its record, with the
//! name and the value it has there, so a person, a script and an agent see the same number under the same name.
//!
//! A door may leave a field out. Everything else it prints is looked up in the record, for every engine's demo: a new
//! field or a new record is held to this without a new test. What a door can't yet say in the record's own words is in
//! `OWN_WORDS` with its reason, and a line there that nothing needs any more fails the test.

use super::SavedWorkspace;
use culprit_mcp::{CulpritMcp, Options};
use culprit_model::disclosure::{QueryAccess, SqlDisclosure};
use culprit_model::{AdviceDisclosure, EngineId, format, present_json_for_engine};
use culprit_workspace::presentation::records::{self, QueryDetail};
use culprit_workspace::{AgentAccess, NewConnection, ReportTarget, Workspace};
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

/// What a door prints that the record doesn't hold under that name. This list only gets shorter.
const OWN_WORDS: &[(&str, &str)] = &[
    ("query.hottest_operator.cost_share", "the plan's owner works it out, the app gets it with the plan's view"),
    ("query.hottest_operator.time_share", "the plan's owner works it out, the app gets it with the plan's view"),
    ("locked.needs", "words for the codes in `missing`, which the app shows as they are"),
];

/// Impacts that an export hides as "…", with the reason. This list only gets shorter.
const HIDDEN_IMPACTS: [(&str, &str); 4] = [
    ("800K rows unindexed", HIDDEN_COUNT),
    ("247K rows per run", HIDDEN_COUNT),
    ("126K dead rows", HIDDEN_COUNT),
    ("200K rows unindexed", HIDDEN_COUNT),
];
const HIDDEN_COUNT: &str = "only a count, but hidden like a customer's value";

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

/// What the masked record has that the app's record doesn't, and why. Take a line out once it's no longer true.
const MASKING_WRITES: [(&str, &str); 3] = [
    ("report.schema_version", "a printed document says its version"),
    ("report.snapshot.identity.location.port", "masking writes port 1, because this field can't be empty"),
    (
        "report.snapshot.workload.queries.plan.facts.statement_hints",
        "read from the statement before its text is hidden",
    ),
];

/// How much of a statement's text MCP keeps in a list and on its own.
const CUTS: [(&str, usize); 2] = [("top_queries", 300), ("query", 8_000)];

/// The record a door prints from, and where each printed record is in it.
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

struct EveryStatement;

impl QueryAccess for EveryStatement {
    fn allows_original_sql(&self, _: &EngineId) -> bool {
        true
    }
}

/// What the app's window receives of the latest scan, by the calls its `latest_report` command makes.
fn app_record(ws: &Workspace) -> Value {
    let scope = ws.connections().get("demo").unwrap().preference_scope;
    let report = ws.report_for_target("demo", &scope, ReportTarget::Latest(Default::default())).unwrap().unwrap();
    let owner = ws.roster().require(&report.snapshot.server.engine).unwrap();
    present_json_for_engine(&report, owner, ws.roster(), AdviceDisclosure::Granted).unwrap()
}

/// The brief the app copies for a coding agent, by the calls its `brief` command makes.
fn app_brief(ws: &Workspace, report_id: &str, finding: &str) -> String {
    let (report, at) =
        ws.reports().select_at("demo", report_id, |report| Ok(report.finding_index(finding).unwrap())).unwrap();
    let admitted = culprit_workspace::resolve_report(&report, ws.roster()).unwrap();
    culprit_core::analysis::agent_brief_in(&admitted, &report.findings[at]).unwrap()
}

/// Masking hides words and may leave something out. It never states another number and never adds a fact.
fn masked_only(path: &str, masked: &Value, original: &Value, own: &mut BTreeSet<String>, wrong: &mut Vec<String>) {
    match (masked, original) {
        _ if masked == original => {}
        _ if MASKING_WRITES.iter().any(|(written, _)| *written == path) => {
            own.insert(path.into());
        }
        (Value::Object(fields), Value::Object(known)) => {
            for (name, value) in fields {
                let path = format!("{path}.{name}");
                match known.get(name) {
                    // An empty list says what a missing one says.
                    None if *value == json!([]) || *value == json!({}) => {}
                    // Which of Culprit's sentences stands in for the hidden words.
                    None if value["key"].as_str().is_some_and(|key| key.starts_with("core.redact.")) => {}
                    known => masked_only(&path, value, known.unwrap_or(&json!("no such field")), own, wrong),
                }
            }
        }
        (Value::Array(items), Value::Array(known)) if items.len() == known.len() => {
            items.iter().zip(known).for_each(|(item, known)| masked_only(path, item, known, own, wrong));
        }
        (Value::Array(items), Value::Array(known)) if items.len() < known.len() => {}
        (Value::Null, _) | (Value::String(_), Value::String(_)) => {}
        _ => wrong.push(format!("{path} is {masked} once masked, and {original} in the app")),
    }
}

/// Whether `line` says `masked`, whose hidden words may be readable in it: an export keeps the names of tables.
fn says(line: &str, masked: &str) -> bool {
    let mut rest = Some(line);
    for piece in masked.split("[redacted]").flat_map(|words| words.split('…')) {
        rest = rest.and_then(|rest| rest.split_once(piece)).map(|(_, rest)| rest);
    }
    rest.is_some()
}

/// The last cell of a Markdown table's row, as a reader sees it.
fn last_cell(row: &str) -> String {
    let cell = row.strip_suffix(" |").and_then(|row| row.rsplit_once(" | ")).map_or(row, |(_, cell)| cell);
    let mut text = String::new();
    let mut letters = cell.chars();
    while let Some(letter) = letters.next() {
        text.extend(if letter == '\\' { letters.next() } else { Some(letter) });
    }
    text.replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&")
}

/// The texts a person reads hold the record's facts too: each finding, and each statement's share and time.
/// An export says each impact in the app's words.
async fn texts(workspace: &SavedWorkspace, record: &Value, app: &Value, own: &mut BTreeSet<String>) -> Vec<String> {
    let mut wrong = Vec::new();
    let findings = record["findings"].as_array().unwrap();
    let text = workspace.publish(&["--format", "text", "findings", "demo"]).await;
    let export = workspace.publish(&["export", "demo"]).await;
    let table: Vec<_> = export.lines().filter(|line| line.starts_with("| ")).skip(1).collect();
    if table.len() != findings.len() {
        wrong.push(format!("the export has {} rows for {} findings", table.len(), findings.len()));
    }
    for ((row, finding), known) in table.iter().zip(findings).zip(app["findings"].as_array().unwrap()) {
        let [id, title, impact] =
            [&finding["id"], &finding["title"], &known["impact"]["label"]].map(|said| said.as_str().unwrap());
        if !text.contains(id) || !text.contains(title) {
            wrong.push(format!("the text of the findings lacks {title:?}"));
        }
        let shown = last_cell(row);
        let hidden = shown == "…" && HIDDEN_IMPACTS.iter().any(|(label, _)| *label == impact);
        if hidden {
            own.insert(impact.to_string());
        }
        if !says(row, title) || (shown != impact && !hidden) {
            wrong.push(format!("the export's row {row:?} doesn't say {title:?} and {impact:?}"));
        }
    }
    let text = workspace.publish(&["--format", "text", "top", "demo"]).await;
    let rows = workspace.json(&["--format", "json", "top", "demo"]).await;
    for (line, row) in text.lines().skip(1).zip(rows["queries"].as_array().unwrap()) {
        let cost = &row["cost"];
        let share = cost["share"].as_f64().map(format::percent);
        let time = cost["mean_ms"].as_f64().map(format::duration);
        for said in [share, time, row["id"].as_str().map(str::to_string)].into_iter().flatten() {
            if !line.contains(&said) {
                wrong.push(format!("the text of the statements has {line:?}, without {said:?}"));
            }
        }
    }
    wrong
}

/// The names in the first column of the table in docs/agents.md that lists a statement's fields.
fn documented_query_fields() -> BTreeSet<String> {
    let docs = include_str!("../../../../docs/agents.md");
    let section = docs.split("## A statement in JSON").nth(1).unwrap().split("\n## ").next().unwrap();
    let rows = section.lines().filter_map(|line| line.strip_prefix("| ")?.split(" | ").next());
    rows.flat_map(|names| names.split('`').skip(1).step_by(2)).map(str::to_string).collect()
}

#[tokio::test]
async fn every_door_says_a_saved_scan_in_the_words_of_its_record() {
    let tools = CulpritMcp::registered_tool_names();
    assert!(NOT_ASKED.iter().all(|(name, _)| tools.contains(name)), "a tool in NOT_ASKED is gone");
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
        culprit_workspace::reports::save_for_connection(&ws, "demo", &saved).unwrap();
        let query = saved.snapshot.queries()[0].id.clone();
        let engine = ws.roster().require(&engine).unwrap();
        let server = CulpritMcp::new(ws.clone(), Options::default());

        let app = app_record(&ws);
        let masked = workspace.json(&["--format", "json", "findings", "demo"]).await;
        let mut changed = Vec::new();
        masked_only("report", &masked, &app, &mut own, &mut changed);
        changed.extend(texts(&workspace, &masked, &app, &mut own).await);
        wrong.extend(changed.into_iter().map(|line| format!("{name}: {line}")));

        for access in [AgentAccess::Stats, AgentAccess::Query] {
            ws.set_agent_access("demo", access).unwrap();
            let original = access == AgentAccess::Query;
            let report = if original { app.clone() } else { masked.clone() };
            let about_a_query = |finding: &&Value| finding["queries"][0].is_object();
            let finding = report["findings"].as_array().unwrap().iter().find(about_a_query).unwrap()["id"].clone();
            let finding = finding.as_str().unwrap();
            let (policy, brief) = if original {
                (SqlDisclosure::at_publication(engine, &EveryStatement), app_brief(&ws, &saved.snapshot.id, finding))
            } else {
                let text = workspace.publish(&["--format", "text", "show", "demo", finding]).await;
                (SqlDisclosure::redacted(engine), text)
            };
            let report = Published { report, brief };
            for command in [&["top", "demo"][..], &["show", "demo", finding]].into_iter().filter(|_| !original) {
                let answer = workspace.json(&[&["--format", "json"], command].concat()).await;
                wrong.extend(check(&format!("{name}: culprit {}", command[0]), &answer, &report, None, &mut own));
            }
            for tool in tools.iter().filter(|tool| NOT_ASKED.iter().all(|(name, _)| name != *tool)) {
                let mut args = serde_json::Map::from_iter([("connection".to_string(), json!("demo"))]);
                match *tool {
                    "query" => args.insert("query_id".into(), json!(query)),
                    "finding" => args.insert("id".into(), json!(finding)),
                    "findings" => args.insert("limit".into(), json!(100)),
                    _ => None,
                };
                let reply = server.handle("agreement", tool, args).await;
                let body = &reply.content[0].as_text().unwrap().text;
                assert_ne!(reply.is_error, Some(true), "{tool}: {body}");
                let cut = CUTS.iter().find(|(name, _)| name == tool).map(|(_, chars)| (policy, *chars));
                let answer = serde_json::from_str(body).unwrap();
                wrong.extend(check(&format!("{name}: MCP {tool}, {access:?}"), &answer, &report, cut, &mut own));
            }
        }
    }
    let fields: BTreeSet<_> = QueryDetail::Whole.names().map(str::to_string).collect();
    assert_eq!(documented_query_fields(), fields, "docs/agents.md names the fields of a statement");
    let listed = OWN_WORDS.iter().chain(&MASKING_WRITES).chain(&HIDDEN_IMPACTS);
    let unused = listed.filter(|(word, _)| !own.contains(*word));
    wrong.splice(..0, unused.map(|(word, _)| format!("{word} is in the record's words now, so take it off the list")));
    assert!(wrong.is_empty(), "{} fields disagree:\n{}", wrong.len(), wrong[..wrong.len().min(40)].join("\n"));
}

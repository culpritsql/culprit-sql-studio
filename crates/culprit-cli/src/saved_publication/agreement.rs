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
use culprit_model::{EngineId, format};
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
    ("locked.needs", "words for the codes in `missing`, which the app says itself"),
    ("tables.table", "a table's schema and name in the one word that the tool takes back"),
    ("tables.indexes", "how many indexes the table has"),
    ("table", "a table's schema and name in the one word that the tool takes back"),
    ("note", "how many plans of the scan the index usage is read from"),
    ("change_data_capture", "explained from the catalog when it's asked for"),
    ("indexes.persisted_configuration", "explained from the catalog when it's asked for"),
    ("indexes.columnstore_configuration", "explained from the catalog when it's asked for"),
    ("indexes.used_by_captured_plans", "the summary lists it by plan, here it's by index"),
    ("waits.next", "names the tool that samples the waits now"),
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
    ("index_advice", "one shared record already"),
    ("lint_sql", "SQL that was never scanned"),
    ("drift", "two scans, one shared record already"),
    ("scan", "needs a database"),
    ("query_plan", "a plan drawn as text, not the report's tree"),
    ("plan_insights", "a plan drawn as text, not the report's tree"),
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
    /// The schema and name of the table that is asked for.
    table: [Value; 2],
}

impl Published {
    /// The record that a door printed at `path`.
    fn original(&self, path: &str, printed: &Value) -> Option<Value> {
        let position = |list: &Value| list.as_array()?.iter().position(|entry| entry["id"] == printed["id"]);
        let snapshot = &self.report["snapshot"];
        let [schema, table] = &self.table;
        let of_table = |list: &str| {
            let mut rows = snapshot[list].as_array()?.iter();
            rows.find(|row| [&row["schema"], &row["table"], &row["name"]] == [schema, table, &printed["name"]]).cloned()
        };
        let find_table = |schema: &Value, name: &Value| {
            snapshot["tables"].as_array()?.iter().find(|row| [&row["schema"], &row["name"]] == [schema, name]).cloned()
        };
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
            "queries_total" => Some(json!(snapshot["workload"]["queries"].as_array()?.len())),
            "locked" => {
                let locked = self.report["locked"].as_array()?;
                locked.iter().find(|locked| locked["check"]["id"] == printed["check"]["id"]).cloned()
            }
            "finding" => Some(self.report["findings"][position(&self.report["findings"])?].clone()),
            "tables" => find_table(&printed["schema"], &printed["name"]),
            "columns" | "indexes" | "foreign_keys" => of_table(path),
            "referenced_by" => snapshot["foreign_keys"].as_array()?.iter().find(|key| *key == printed).cloned(),
            field => find_table(schema, table)?.get(field).cloned(),
        }
    }

    /// How many rows a list of `schema` has: all tables, or what belongs to the table that is asked for.
    fn rows(&self, list: &str) -> usize {
        let rows = self.report["snapshot"][list].as_array().into_iter().flatten();
        rows.filter(|row| list == "tables" || [&row["schema"], &row["table"]] == self.table.each_ref()).count()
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
                let rows = |list: &str| known.get(list).and_then(Value::as_array);
                if let Some(rows) = name.strip_suffix("_total").and_then(rows) {
                    if *value != rows.len() {
                        wrong.push(format!("{path} is {value}, and the report has {}", rows.len()));
                    }
                    continue;
                }
                // Only a list that says how many rows there are may be shorter than the record's.
                match (value.as_array(), rows(name)) {
                    (Some(items), Some(rows)) if fields.contains_key(&format!("{name}_total")) => {
                        items.iter().zip(rows).for_each(|(item, row)| compare(&path, item, row, own, wrong));
                    }
                    _ => compare(&path, value, known.get(name).unwrap_or(&json!("no such field")), own, wrong),
                }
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

/// What the app's window receives of the latest scan.
fn app_record(ws: &Workspace) -> Value {
    let scope = ws.connections().get("demo").unwrap().preference_scope;
    ws.report_for_app("demo", &scope, ReportTarget::Latest(Default::default())).unwrap().unwrap().0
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
                (
                    SqlDisclosure::at_publication(engine, &EveryStatement),
                    ws.reports().finding_brief("demo", &saved.snapshot.id, finding).unwrap(),
                )
            } else {
                let text = workspace.publish(&["--format", "text", "show", "demo", finding]).await;
                (SqlDisclosure::redacted(engine), text)
            };
            let table = match &report["snapshot"]["indexes"][0] {
                Value::Null => ["schema", "name"].map(|field| report["snapshot"]["tables"][0][field].clone()),
                index => ["schema", "table"].map(|field| index[field].clone()),
            };
            // By its name alone, because the shared scan of some engines hides the schema.
            let selector = table[1].clone();
            let report = Published { report, brief, table };
            for command in [&["top", "demo"][..], &["show", "demo", finding]].into_iter().filter(|_| !original) {
                let answer = workspace.json(&[&["--format", "json"], command].concat()).await;
                wrong.extend(check(&format!("{name}: culprit {}", command[0]), &answer, &report, None, &mut own));
            }
            let asked = tools.iter().filter(|tool| NOT_ASKED.iter().all(|(name, _)| name != *tool));
            for (tool, asks) in asked.flat_map(|tool| match *tool {
                "query" => vec![(tool, json!({ "query_id": query }))],
                "finding" => vec![(tool, json!({ "id": finding }))],
                "findings" => vec![(tool, json!({ "limit": 100 }))],
                "schema" => vec![(tool, json!({})), (tool, json!({ "table": selector }))],
                // The app works out its waits from the report, so the masked record of the CLI is the one to compare.
                "waits" if original => vec![],
                _ => vec![(tool, json!({}))],
            }) {
                let mut args = asks.as_object().unwrap().clone();
                args.insert("connection".into(), json!("demo"));
                let reply = server.handle("agreement", tool, args).await;
                let body = &reply.content[0].as_text().unwrap().text;
                assert_ne!(reply.is_error, Some(true), "{tool}: {body}");
                let cut = CUTS.iter().find(|(name, _)| name == tool).map(|(_, chars)| (policy, *chars));
                let answer: Value = serde_json::from_str(body).unwrap();
                let door = format!("{name}: MCP {tool}, {access:?}");
                if *tool == "waits" {
                    let mut record = workspace.json(&["--format", "json", "waits", "demo"]).await;
                    for part in ["waits", "pressure"] {
                        records::shorten(&mut record[part], policy, 300);
                    }
                    let mut lines = Vec::new();
                    compare("waits", &answer, &record, &mut own, &mut lines);
                    wrong.extend(lines.into_iter().map(|line| format!("{door}: {line}")));
                    continue;
                }
                if *tool == "schema" {
                    let of_table = ["columns", "indexes", "foreign_keys"];
                    for list in if asks["table"].is_null() { &["tables"][..] } else { &of_table } {
                        let (printed, known) = (answer[*list].as_array().map_or(0, Vec::len), report.rows(list));
                        if printed != known {
                            wrong.push(format!("{door}: {list} has {printed} rows, and the report has {known}"));
                        }
                    }
                }
                wrong.extend(check(&door, &answer, &report, cut, &mut own));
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

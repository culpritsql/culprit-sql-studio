//! An agent asks each tool twice, with access to the statements and without. Both answers have to say the same, except
//! for the values on the list below. The masked record can't be what an answer is compared with here: it is made by the
//! function that would be wrong.

use super::super::demo::{DEMOS, Demo};
use super::{NOT_ASKED, SavedWorkspace, live};
use crate::test_support::disclosure_both_sides::{Comparison, Differences};
use culprit_mcp::CulpritMcp;
use culprit_native_collector::collector::{
    analytical::test_support::LocalCaptureFixture,
    outbox::{CaptureRoute, CompletedCaptureBudget},
};
use culprit_portable_roster::engine_ids;
use culprit_protocol::SourceShutdown;
use culprit_workspace::{AgentAccess, OutboxCaptureReader};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::sync::Arc;

/// Tools asked here, whose answer the test of a scan's record can't look up in it.
const ONLY_HERE: [&str; 5] = ["dashboard", "index_advice", "query_plan", "plan_insights", "analyze_capture"];

/// Where an answer says when or in which copy it was made. Each question is asked twice.
const ONCE: [(&str, &str); 6] = [
    ("mark", "/id"),
    ("mark", "/created_at"),
    ("analyze_capture", "/collected_from"),
    ("analyze_capture", "/collected_until"),
    ("analyze_capture", "/original"),
    // The saved file holds these moments, and a moment can have fewer digits.
    ("analyze_capture", "/local_verification_bytes"),
];

/// Nobody needs it to find the row: the reference still has the scan, the batch and the number of the row in it.
const ID_OF_A_ROW: &str =
    "its type hides it everywhere, because in an archive it covers the values that a definition had";

/// What an agent without access to the statements doesn't get, each with its reason. A sentence may lose a value, but
/// never everything it says.
static HIDDEN: Differences = Differences {
    withheld: &[
        ("query.query.plans[].compiled", "the values that a plan was made for"),
        ("waits.waits.categories[].queries[].text", "SQL that is cut, so its last word can be the start of a value"),
        ("finding.finding.facts.case.participants.entries[].evidence[].record_id", ID_OF_A_ROW),
        ("finding.finding.facts.case.participants.entries[].statements[].statement.evidence[].record_id", ID_OF_A_ROW),
        ("finding.finding.facts.case.participants.parts[].evidence[].record_id", ID_OF_A_ROW),
    ],
    added: &[],
    masked: &[],
    sentences: &[
        ("query.query.text", "SQL with literals"),
        ("top_queries.queries[].text", "SQL with literals"),
        ("index_advice.candidates[].queries[].text", "SQL with literals"),
        ("what_changed.queries[].text", "SQL with literals"),
        ("live.sessions[].sql", "SQL with literals"),
        ("blocking.chains[].tree*", "the SQL of each session"),
        ("query_progress.statement", "SQL with literals"),
        ("finding.brief", "quotes the statement and a condition of its plan"),
        ("query.query.hottest_operator.predicate", "a condition with literals"),
        ("query_plan.tree", "the conditions of the plan's steps"),
        ("plan_insights.tree", "the conditions of the plan's steps"),
        ("events.events[].detail.text", "the filter of an index"),
    ],
    arguments: &[],
};

/// One question, answered with access to the statements and without.
pub(super) struct Both {
    engine: String,
    report: Arc<Value>,
    tool: &'static str,
    pub original: Value,
    shared: Value,
}

/// Asks one demo, and keeps the answers.
pub(super) struct Asked<'a> {
    pub demo: &'a Demo,
    report: Arc<Value>,
    pub answers: Vec<Both>,
}

impl<'a> Asked<'a> {
    pub fn new(demo: &'a Demo, scan: &culprit_core::Report) -> Self {
        Self { demo, report: Arc::new(json!(scan)), answers: Vec::new() }
    }

    pub async fn ask(&mut self, tool: &'static str, asks: Value) {
        let original = self.demo.ask(AgentAccess::Query, tool, &asks).await;
        let shared = self.demo.ask(AgentAccess::Stats, tool, &asks).await;
        let engine = self.demo.engine.id().as_str().to_owned();
        self.answers.push(Both { engine, report: self.report.clone(), tool, original, shared });
    }
}

async fn about_a_scan(name: &'static str) -> Vec<Both> {
    let (demo, scan) = Demo::open(SavedWorkspace::new(), name);
    demo.save(&scan);
    let mut asked = Asked::new(&demo, &scan);
    asked.ask("findings", json!({ "limit": 100 })).await;
    asked.ask("top_queries", json!({ "limit": 50 })).await;
    asked.ask("dashboard", json!({ "live": false })).await;
    for tool in ["waits", "index_advice", "schema"] {
        asked.ask(tool, json!({})).await;
    }
    for finding in &scan.findings {
        asked.ask("finding", json!({ "id": finding.id })).await;
    }
    for query in scan.snapshot.queries() {
        let asks = json!({ "query_id": query.id });
        asked.ask("query", asks.clone()).await;
        // SQL Server is asked for its plans. The recorded provider has some.
        let has_plan = query.plan.is_some() && demo.engine.id() != engine_ids::MSSQL;
        for tool in ["query_plan", "plan_insights"].into_iter().filter(|_| has_plan) {
            asked.ask(tool, asks.clone()).await;
        }
    }
    let tables = demo.ask(AgentAccess::Query, "schema", &json!({})).await;
    for table in tables["tables"].as_array().unwrap() {
        asked.ask("schema", json!({ "table": table["table"] })).await;
    }
    asked.answers
}

/// What a collector read from a SQLite file: its tables and indexes, and the last row ID of each table.
async fn about_a_captured_file() -> Vec<Both> {
    const OBJECTS: &str =
        include_str!("../../../../culprit-workspace/src/local_captures/outbox/tests/snapshots/catalog_objects.json");
    const MEASUREMENTS: &str = include_str!(
        "../../../../culprit-workspace/src/local_captures/outbox/tests/snapshots/catalog_measurements.json"
    );
    let (mut demo, scan) = Demo::open_as("local-evidence", SavedWorkspace::new(), "sqlite-demo.report.json");
    let report = Arc::new(json!(scan));
    let mut answers = Vec::new();
    for (analysis, collected) in [("catalog_objects", OBJECTS), ("catalog_measurements", MEASUREMENTS)] {
        let mut both = Vec::new();
        // A connection whose access changes no longer reads what was collected before.
        for access in [AgentAccess::Query, AgentAccess::Stats] {
            demo.ws.set_agent_access("local-evidence", access).unwrap();
            let read = demo.ws.agent_read("local-evidence").unwrap();
            let saved = read.local_capture_route();
            let route = CaptureRoute { id: saved.id, generation: saved.generation };
            let (source, records) = serde_json::from_str(collected).unwrap();
            let capture =
                LocalCaptureFixture::with_shutdown_on(source, records, SourceShutdown::Quiescent, route).await;
            let reader = OutboxCaptureReader::delivery(
                capture.outbox.as_ref().unwrap().delivery(),
                CompletedCaptureBudget::default(),
                Arc::new(culprit_portable_roster::builtin_roster()),
            );
            drop(read);
            demo.server = demo.server.clone().with_local_captures(Arc::new(reader.unwrap()));
            let id = &capture.manifest.capture.observation_id;
            let asks = json!({ "observation_id": id, "analysis": analysis });
            both.push(demo.answer("analyze_capture", &asks).await);
        }
        let [original, shared] = both.try_into().unwrap();
        answers.push(Both {
            engine: engine_ids::SQLITE.to_string(),
            report: report.clone(),
            tool: "analyze_capture",
            original,
            shared,
        });
    }
    answers
}

#[tokio::test(flavor = "multi_thread")]
async fn an_agent_without_access_to_the_statements_misses_only_their_values() {
    let mut asking = tokio::task::JoinSet::new();
    for (name, _) in DEMOS {
        asking.spawn(about_a_scan(name));
    }
    for recording in live::RECORDINGS {
        asking.spawn(live::about_right_now(recording));
    }
    asking.spawn(about_a_captured_file());
    let mut answers = Vec::new();
    while let Some(asked) = asking.join_next().await {
        answers.append(&mut asked.unwrap());
    }

    let mut comparison = Comparison::new(&HIDDEN);
    let mut found = Vec::new();
    let mut asked = BTreeSet::new();
    for Both { engine, report, tool, mut original, mut shared } in answers {
        asked.insert(tool);
        for (_, moment) in ONCE.iter().filter(|(of, _)| *of == tool) {
            for answer in [&mut original, &mut shared] {
                *answer.pointer_mut(moment).expect("asked twice") = Value::Null;
            }
        }
        let lines = comparison.differences(&report, &json!({ tool: original }), &json!({ tool: shared }));
        found.extend(lines.into_iter().map(|line| format!("{engine}: {line}")));
    }
    let excused = |tool: &&str| !ONLY_HERE.contains(tool) && NOT_ASKED.iter().any(|(name, _)| name == tool);
    let expected: BTreeSet<_> = CulpritMcp::registered_tool_names().into_iter().filter(|tool| !excused(tool)).collect();
    assert_eq!(asked, expected, "each tool that isn't in NOT_ASKED has to be asked here too");
    found.extend(comparison.unused().into_iter().map(|path| format!("nothing is hidden at {path}")));
    found.sort();
    assert!(found.is_empty(), "{} differences:\n{}", found.len(), found.join("\n"));
}

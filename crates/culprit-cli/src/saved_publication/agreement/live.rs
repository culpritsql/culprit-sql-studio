//! The same rule for what a database says right now, for two periods of it and for its timeline. A provider gives a
//! recorded answer back as the server gave it, and the app, the command line and an agent each ask for it in their own
//! way.

use super::super::demo::{Demo, fixture};
use super::{EveryStatement, SavedWorkspace, compare};
use crate::test_support::disclosure_probe;
use culprit_checks::history::trends::PlanHotspot;
use culprit_core::{ChangeEvent, Changes, LiveState, QueryProgress, Report, SnapshotAcquisition};
use culprit_model::changes::{
    ChangeRequest, ChangeStatus, Period, PeriodData, PlanPeriods, PlanSwitch, QueryChange, QueryPeriods,
};
use culprit_model::disclosure::SqlDisclosure;
use culprit_model::i18n::{Message, MessageValue};
use culprit_model::plan::PayloadUnavailable;
use culprit_model::{Engine, EngineId, Result, catalog::IndexStat, format, message, t, workload::TimelineSource};
use culprit_portable_roster::BuiltinPlan;
use culprit_protocol::{Session, SourceShutdown};
use culprit_workspace::presentation::{disclosure, records};
use culprit_workspace::{
    AgentAccess, EventLog, EventsRequest, Provider, ProviderConstructionPolicy, ProviderReads, ProviderRegistration,
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// The tools asked here.
pub(super) const ASKED: [&str; 6] = ["live", "blocking", "query_progress", "what_changed", "events", "mark"];

/// The hours around the recorded scans, and a moment in them to mark.
const SINCE: &str = "2026-10-11T09:00:00Z";
const MARKED: &str = "2026-10-11T11:00:00Z";
const UNTIL: &str = "2026-10-11T13:00:00Z";

/// Each recording of sessions, with the demo that has its scan, a recorded run and two recorded periods.
pub(super) const RECORDINGS: [[&str; 4]; 4] = [
    ["mssql-demo.report.json", "mssql", "mssql", "mssql-demo"],
    ["pg-demo.report.json", "postgres", "postgres", "pg-demo"],
    ["pg-demo.report.json", "timescale-demo", "postgres", "pg-demo"],
    ["mysql-demo.report.json", "mysql", "mysql", "mysql-demo"],
];

#[derive(Clone)]
struct Recorded {
    engine: Engine,
    live: LiveState,
    progress: QueryProgress,
    changes: Changes,
}

impl Recorded {
    fn read(engine: Engine, [live, progress, changes]: [&str; 3]) -> Self {
        let mut lives: BTreeMap<String, LiveState> =
            serde_json::from_str(include_str!("../../../../../fixtures/live.sample.json")).unwrap();
        let mut runs: Value = serde_json::from_str(include_str!("../../../../../fixtures/actual.sample.json")).unwrap();
        let mut periods: BTreeMap<String, Changes> =
            serde_json::from_str(include_str!("../../../../../fixtures/changes.sample.json")).unwrap();
        let held = |name: &str, at: usize| RECORDINGS.iter().any(|recording| recording[at] == name);
        assert!(lives.keys().all(|name| held(name, 1)), "a recording of sessions that no door is asked about");
        assert!(periods.keys().all(|name| held(name, 3)), "a recording of two periods that no door is asked about");
        let mut runs: Vec<QueryProgress> = serde_json::from_value(runs["progress"][progress].take()).unwrap();
        let mut recorded = Self {
            engine,
            live: lives.remove(live).unwrap(),
            progress: runs.swap_remove(3),
            changes: periods.remove(changes).unwrap(),
        };
        recorded.add_what_the_recordings_lack();
        recorded
    }

    /// Two requests of one session that both wait, somebody who waits alone for a row and far longer than the recorded
    /// sessions and whose SQL this login may not see,
    /// a step whose progress nobody measured (a fraction alone would be worked out again from the rows), and the
    /// recipes of the texts. An engine words those itself, so a recipe that shows every name stands for its own.
    fn add_what_the_recordings_lack(&mut self) {
        let sessions = &mut self.live.sessions;
        if let Some(waiter) = sessions.iter().find(|session| session.blocked_by.is_some()).cloned() {
            let alone = Session {
                id: "9001".into(),
                blocked_by: Some("9002".into()),
                wait_ms: Some(600_000.0),
                wait_resources: Some(vec![disclosure_probe::locked_row()]),
                activity_key: None,
                action_target: None,
                sql: None,
                sql_context: None,
                code: None,
                sql_unavailable: Some(PayloadUnavailable::Restricted),
                ..waiter.clone()
            };
            sessions.extend([waiter, alone]);
            self.live.blocking = culprit_core::blocking::analyze_in(self.engine.spec(), sessions, &[], &[]);
        }
        if let Some(step) = self.progress.nodes.first_mut() {
            (step.rows, step.fraction) = (None, None);
        }
        self.progress.note = self.progress.note.as_deref().map(|note| recipe(note).into());
        for event in &mut self.changes.events {
            event.title = recipe(event.title.text()).into();
            event.detail = event.detail.as_ref().map(|detail| recipe(detail.text()).into());
        }
    }
}

#[async_trait::async_trait]
impl culprit_workspace::ScanSource for Recorded {
    fn engine(&self) -> Engine {
        self.engine
    }
    fn source_shutdown(&self) -> SourceShutdown {
        SourceShutdown::Quiescent
    }
    async fn probe(&self) -> Result<culprit_model::ServerInfo> {
        unreachable!("no door needs the server for these answers")
    }
    async fn acquire(
        &self,
        _: &str,
        _: &culprit_model::snapshot_options::SnapshotOptions,
    ) -> Result<SnapshotAcquisition> {
        unreachable!("no door scans for these answers")
    }
}

#[async_trait::async_trait]
impl ProviderReads for Recorded {
    /// The recorded run, as the session that somebody asks about.
    async fn query_progress(&self, session: &str, _: bool) -> Result<QueryProgress> {
        Ok(QueryProgress { session: session.into(), ..self.progress.clone() })
    }
    /// What was measured in the recorded periods. The doors compare it anew.
    async fn period_stats(
        &self,
        _: &Period,
        _: &Period,
        _: Option<&culprit_model::NativeIdentity>,
    ) -> Result<Option<PeriodData>> {
        let changes = self.changes.clone();
        let queries = changes.queries.into_iter().map(|query| QueryPeriods {
            plans: query
                .plan_switch
                .as_ref()
                .map(|switch| plans_of(switch, &query, changes.source))
                .unwrap_or_default(),
            untracked: query
                .reason
                .as_deref()
                .filter(|_| query.status == ChangeStatus::NotComparable)
                .map(|why| recipe(why).into()),
            query_id: query.query_id,
            text: query.text,
            object_name: query.object_name,
            baseline: query.baseline,
            recent: query.recent,
        });
        Ok(Some(PeriodData {
            source: changes.source,
            population: changes.population,
            queries: queries.collect(),
            baseline: changes.baseline,
            recent: changes.recent,
            baseline_total: changes.baseline_total,
            recent_total: changes.recent_total,
            baseline_coverage: changes.baseline_coverage,
            // A query whose recent runs weren't recorded says so itself.
            recent_coverage: Some(1.0),
            recorded_until: None,
            // The comparison writes them anew.
            notes: Vec::new(),
            unavailable: None,
            periods_from_scans: changes.periods_from_scans,
        }))
    }
    /// The two plans of a recorded switch read one table differently. Any other plan asks for an index.
    async fn stored_plan(&self, _: &str, plan: &str) -> Result<Option<BuiltinPlan>> {
        let mut switches = self.changes.queries.iter().filter_map(|query| query.plan_switch.as_ref());
        let native = match switches.find_map(|switch| [&switch.from, &switch.to].iter().position(|id| *id == plan)) {
            Some(0) => include_str!("../../../../culprit-workspace/tests/plans/mssql-seek.sqlplan"),
            Some(_) => include_str!("../../../../culprit-workspace/tests/plans/mssql-scan.sqlplan"),
            None => include_str!("../../../../culprit-workspace/tests/insights/mssql-missing.sqlplan"),
        };
        Ok(Some(culprit_workspace::plan_io::read(native, &culprit_portable_roster::builtin_roster()).unwrap()))
    }
    async fn recorded_changes_in(
        &self,
        _: &str,
        _: culprit_model::engine_access::EngineAccess,
    ) -> Result<Vec<ChangeEvent>> {
        Ok(self.changes.events.clone())
    }
}

#[async_trait::async_trait]
impl culprit_workspace::QuerySession for Recorded {
    async fn explain(&self, _: &str, _: culprit_model::interactive::ExplainMode) -> Result<BuiltinPlan> {
        unreachable!("no door explains for these answers")
    }
    async fn live(&self) -> Result<LiveState> {
        Ok(self.live.clone())
    }
    async fn run(&self, _: &str, _: usize) -> Result<culprit_model::interactive::ResultSet> {
        unreachable!("no door runs SQL for these answers")
    }
}

impl Provider for Recorded {}

/// What a recording says, as a sentence that shows every name.
fn recipe(said: &str) -> Message {
    message!("engine.marks.title", text = MessageValue::name(said))
}

/// The two plans of a recorded switch. A scan names the costliest step of its plan, and Query Store is asked for its
/// plans.
fn plans_of(switch: &PlanSwitch, query: &QueryChange, source: TimelineSource) -> Vec<PlanPeriods> {
    let label = |said: &str| {
        let (operator, object) = said.split_once(" on ")?;
        Some(PlanHotspot { operator: operator.into(), object: Some(object.into()) }.label())
    };
    let named = |said: Option<&str>| said.filter(|_| source == TimelineSource::Scans).and_then(label);
    vec![
        PlanPeriods {
            id: switch.from.clone(),
            label: named(switch.from_label.as_deref()),
            baseline: query.baseline.clone(),
            ..Default::default()
        },
        PlanPeriods {
            id: switch.to.clone(),
            label: named(switch.to_label.as_deref()),
            recent: query.recent.clone(),
            first_recent: switch.at.clone(),
            ..Default::default()
        },
    ]
}

/// What the recorded sessions add up to, worked out here from the rows and not from the chains.
struct Blocked {
    waiting: usize,
    /// The status and the sentence of the chain with the longest wait.
    worst: Option<[Value; 2]>,
    /// Every chain's sentence in the order of the record.
    headlines: Vec<String>,
}

impl Blocked {
    fn of(record: &Value) -> Self {
        let rows = record["sessions"].as_array().unwrap().iter();
        let waiting: BTreeSet<_> =
            rows.filter(|row| !row["blocked_by"].is_null()).map(|row| row["id"].to_string()).collect();
        let chains: Vec<_> = record["blocking"]["chains"].as_array().into_iter().flatten().collect();
        let longest = |chain: &&&Value| chain["longest_wait_ms"].as_f64().unwrap_or_default() as u64;
        let worst = chains.iter().max_by_key(longest);
        Self {
            waiting: waiting.len(),
            worst: worst.map(|chain| ["status", "headline"].map(|field| chain[field].clone())),
            headlines: chains.iter().map(|chain| chain["headline"].as_str().unwrap().into()).collect(),
        }
    }

    /// What a dashboard's tile about right now has to say of it, beside what it says. A masked tile keeps no sentence.
    fn in_tile(&self, board: &Value, app: &LiveState, masked: bool) -> [Value; 2] {
        let named = |list: &Value, key: &str| {
            list.as_array().unwrap().iter().find(|entry| entry["key"] == key).cloned().unwrap_or_default()
        };
        let tile = named(&board["tiles"], "now");
        let count = named(&tile["metrics"], "blocked")["value"].as_f64();
        let known = (!app.blocking_incomplete()).then_some(self.waiting as f64);
        let Some([status, headline]) = &self.worst else { return [json!([count]), json!([known])] };
        if masked {
            return [json!([count, tile["status"]]), json!([known, status])];
        }
        [json!([count, tile["status"], tile["takeaway"]]), json!([known, status, headline])]
    }
}

/// The record of the sessions as the doors print it: the parts of its blocking beside each other, what there isn't enough
/// of also if that is nothing, and the sessions in the order of the answer.
fn sessions_as_printed(live: &LiveState, answer: &Value) -> Value {
    let mut record = json!(live);
    record["waiting"] = json!(Blocked::of(&record).waiting);
    record["incomplete"] = json!(live.blocking_incomplete());
    record["shortages"] = json!(live.finished.shortages);
    record["chains"] = json!(live.blocking.as_ref().map(|blocking| &blocking.chains[..]).unwrap_or_default());
    if let Some(printed) = answer["sessions"].as_array() {
        let rows = record["sessions"].as_array().unwrap();
        let row = |id: &Value| rows.iter().find(|row| row["id"] == *id).cloned().unwrap_or_default();
        record["sessions"] = printed.iter().map(|printed| row(&printed["id"])).collect();
    }
    record
}

/// Each door compares until its own present moment, so its periods may lie a little later than those of the record.
/// Any other difference stays.
fn at_the_periods_of(record: &Value, mut printed: Value) -> Value {
    for edge in ["/baseline/start", "/baseline/end", "/recent/start", "/recent/end"] {
        let moment = |of: &Value| of.pointer(edge)?.as_str()?.parse::<chrono::DateTime<chrono::Utc>>().ok();
        let (Some(said), Some(known)) = (moment(&printed), moment(record)) else { continue };
        if (chrono::TimeDelta::zero()..chrono::TimeDelta::minutes(5)).contains(&(said - known)) {
            printed.pointer_mut(edge).unwrap().clone_from(record.pointer(edge).unwrap());
        }
    }
    printed
}

/// The timeline as a door has to print it. These words are written out here, because the function that masks them for
/// the doors can't vouch for itself: a mark, a name and a definition are shown to everybody, and the value in the filter
/// of an index only to a reader who may see the statements.
fn timeline_as_printed(log: &EventLog, created: &IndexStat, masked: bool) -> Value {
    let table = culprit_model::events::EventTable::new(&created.schema, &created.table).qualified();
    let filtered = if masked { "(status) WHERE status = '?'" } else { "(status) WHERE status = 'paid'" };
    let mut record = json!(log);
    let mut noticed = 0;
    for event in record["events"].as_array_mut().unwrap() {
        if event["kind"] == "index" {
            noticed += 1;
            event["title"]["text"] = json!(format!("Index {} was created on {table}", created.name));
            event["detail"]["text"] = json!(filtered);
            event["detail"]["source"]["arguments"]["expression"]["value"] = json!(filtered);
        }
    }
    assert_eq!(noticed, 1, "the scans differ by one index");
    record
}

/// How far each step is, in the order of the plan, as a person reads it.
fn steps_as_read(progress: &QueryProgress) -> Vec<String> {
    let steps = progress.plan.iter().flat_map(|plan| plan.nodes());
    let known = steps.filter_map(|step| progress.nodes.iter().find(|known| known.node_id == step.id));
    known.map(|step| step.fraction.map_or_else(|| "—".to_owned(), format::percent)).collect()
}

/// Asks about the recorded sessions, periods and changes with access to the statements and without.
pub(super) async fn about_right_now(recording: [&'static str; 4]) -> Vec<super::both_sides::Both> {
    let (demo, recorded, scan) = recorded_demo(recording);
    let mut asked = super::both_sides::Asked::new(&demo, &scan);
    for tool in ["live", "blocking", "what_changed", "dashboard"] {
        asked.ask(tool, json!({})).await;
        let switched = |query: &Value| !query["plan_switch"].is_null();
        let answer = &asked.answers.last().unwrap().original;
        assert!(
            tool != "what_changed" || answer["queries"].as_array().unwrap().iter().any(switched),
            "{recording:?}: no query changed its plan in {answer}"
        );
    }
    asked.ask("mark", json!({ "text": "deploy v3", "at": MARKED })).await;
    asked.ask("events", json!({ "since": SINCE, "until": UNTIL })).await;
    if let Some(session) = recorded.live.sessions.first() {
        asked.ask("query_progress", json!({ "session": session.id })).await;
    }
    // Only Query Store is asked for a plan. The others are in the scan.
    if recorded.changes.source == TimelineSource::IntervalHistory {
        for tool in ["query_plan", "plan_insights"] {
            asked.ask(tool, json!({ "query_id": scan.snapshot.queries()[0].id })).await;
        }
    }
    asked.answers
}

/// The demo of a recording, whose provider gives the recorded answers back. Before the scan that is returned, it saved
/// one that lacks the last index.
fn recorded_demo([demo, live, progress, changes]: [&str; 4]) -> (Demo, Recorded, Report) {
    let roster = culprit_portable_roster::builtin_roster();
    let id: EngineId = {
        let report: Value = serde_json::from_slice(&std::fs::read(fixture(demo)).unwrap()).unwrap();
        serde_json::from_value(report["snapshot"]["server"]["engine"].clone()).unwrap()
    };
    let recorded = Recorded::read(roster.require(&id).unwrap(), [live, progress, changes]);
    let answers = recorded.clone();
    let workspace = SavedWorkspace::reading(move |ws| {
        let answers = answers.clone();
        let registration = ProviderRegistration::new(
            id.clone(),
            Arc::new(move |_, _| Ok(Box::new(answers.clone()) as Box<dyn Provider>)),
            ProviderConstructionPolicy::DeferredNativeWork,
            Vec::new(),
        );
        ws.with_provider(id.clone(), registration.unwrap()).unwrap()
    });
    let (demo, mut scan) = Demo::open(workspace, demo);
    // So that both periods come from the recording: other sources than Query Store compare Culprit's saved scans.
    scan.snapshot.workload.as_mut().unwrap().windowed = true;
    scan.evidence = None;
    let created = scan.snapshot.indexes.last_mut().unwrap();
    (created.columns, created.include) = (vec!["status".into()], Vec::new());
    (created.filter, created.definition, created.is_unique) = (Some("status = 'paid'".into()), None, false);
    demo.save(&scan);
    // So that the timeline has a change that Culprit noticed.
    let mut before = scan.clone();
    before.snapshot.id = "20261011T100000.000Z".into();
    before.snapshot.taken_at = "2026-10-11T10:00:00Z".into();
    before.snapshot.indexes.pop().unwrap();
    demo.save(&before);
    (demo, recorded, scan)
}

#[tokio::test]
async fn every_door_says_a_live_answer_in_the_words_of_its_record() {
    let mut wrong = Vec::new();
    let mut unknown_steps = 0;
    for recording in RECORDINGS {
        let live = recording[1];
        let (demo, recorded, scan) = recorded_demo(recording);
        let created = scan.snapshot.indexes.last().unwrap();
        let Demo { workspace, ws, engine, .. } = &demo;
        let (engine, roster) = (*engine, ws.roster());
        let session = recorded.live.sessions.first().map_or("1".to_owned(), |session| session.id.clone());
        let redacted = SqlDisclosure::redacted(engine);

        // What the app's window receives.
        let connections = ws.connections();
        let selected = connections.select("demo").unwrap();
        let app = ws.execution().live(&selected).await.unwrap().into_live();
        let running = ws.execution().query_progress(&selected, &session, true).await.unwrap();
        let compared = ws.timeline().changes(&selected, &ChangeRequest::default()).await.unwrap();

        unknown_steps += running.nodes.iter().filter(|step| step.fraction.is_none()).count();

        let mut hold = |door: &str, printed: &Value, record: &Value| {
            let mut lines = Vec::new();
            compare(door, printed, record, &mut BTreeSet::new(), &mut lines);
            wrong.extend(lines.into_iter().map(|line| format!("{live}: {line}")));
        };

        // The command line prints the sessions as the app has them. The rest of it is masked.
        let printed = workspace.json(&["--format", "json", "live", "demo"]).await;
        hold("culprit live", &printed, &json!(app));
        let printed = workspace.json(&["--format", "json", "blocking", "demo"]).await;
        hold("culprit blocking", &printed, &sessions_as_printed(&app, &printed));
        let mut masked = running.clone();
        disclosure::query_progress(&mut masked, redacted, roster).unwrap();
        let printed = workspace.json(&["--format", "json", "live", "demo", "--progress", &session]).await;
        hold("culprit live --progress", &printed, &json!(masked));
        let mut masked = compared.clone();
        disclosure::changes(&mut masked, redacted, roster).unwrap();
        let record = json!(masked);
        let printed = workspace.json(&["--format", "json", "changes", "demo"]).await;
        hold("culprit changes", &at_the_periods_of(&record, printed), &record);

        let last_mark = || json!(ws.timeline().marks("demo").unwrap().last().unwrap());
        let printed = workspace.json(&["--format", "json", "mark", "demo", "deploy v2", "--at", MARKED]).await;
        hold("culprit mark", &printed, &last_mark());
        let around = EventsRequest { start: Some(SINCE.into()), end: Some(UNTIL.into()), ..Default::default() };
        let log = ws.timeline().events(&selected, &around).await.unwrap();
        assert!(log.events.iter().any(|event| event.mark_id.is_some()), "{live}: the timeline lacks the mark");
        let noticed = |event: &ChangeEvent| event.table.is_some() && event.detail.is_some() && event.after.is_some();
        assert!(log.events.iter().any(noticed), "{live}: the timeline lacks the change between two scans");
        let printed = workspace.json(&["--format", "json", "events", "demo", "--since", SINCE, "--until", UNTIL]).await;
        hold("culprit events", &printed, &timeline_as_printed(&log, created, true));
        let text = workspace.publish(&["--format", "text", "events", "demo", "--since", SINCE, "--until", UNTIL]).await;
        for words in ["deploy v2", "(status) WHERE status = '?'"] {
            assert!(text.contains(words), "{words} is missing in {text}");
        }
        assert!(!text.contains("'paid'"), "{text}");

        let blocked = Blocked::of(&json!(app));
        let board = workspace.json(&["--format", "json", "dashboard", "demo"]).await;
        let [said, known] = blocked.in_tile(&board, &app, true);
        hold("culprit dashboard", &said, &known);

        // The texts a person reads.
        let text = workspace.publish(&["--format", "text", "live", "demo"]).await;
        let said = match blocked.waiting {
            0 if app.blocking_incomplete() => t!("cli.live.no_blocker"),
            0 => t!("cli.live.no_blocking"),
            n => format!("! {}", t!("cli.live.blocked", n = n, count = n.to_string())),
        };
        hold("the text of culprit live", &json!(text.lines().next()), &json!(said));
        let text = workspace.publish(&["--format", "text", "blocking", "demo"]).await;
        let headlines: Vec<_> = text.lines().filter(|line| blocked.headlines.iter().any(|said| said == line)).collect();
        hold("the text of culprit blocking", &json!(headlines), &json!(blocked.headlines));
        let text = workspace.publish(&["--format", "text", "live", "demo", "--progress", &session]).await;
        let is_bar = |word: &str| word.chars().count() == 10 && word.chars().all(|c| matches!(c, '█' | '░'));
        let steps = text.lines().filter_map(|line| {
            let mut words = line.split_whitespace();
            words.next().is_some_and(is_bar).then(|| words.next()).flatten()
        });
        hold("the text of culprit live --progress", &json!(steps.collect::<Vec<_>>()), &json!(steps_as_read(&running)));

        for access in [AgentAccess::Stats, AgentAccess::Query] {
            let policy = match access {
                AgentAccess::Query => SqlDisclosure::at_publication(engine, &EveryStatement),
                _ => redacted,
            };
            let board = demo.ask(access, "dashboard", &json!({})).await;
            let [said, known] = blocked.in_tile(&board, &app, access == AgentAccess::Stats);
            hold(&format!("MCP dashboard, {access:?}"), &said, &known);
            let (mut app, mut running, mut compared) = (app.clone(), running.clone(), compared.clone());
            disclosure::live(&mut app, policy);
            disclosure::query_progress(&mut running, policy, roster).unwrap();
            disclosure::changes(&mut compared, policy, roster).unwrap();
            let mut hold = |tool: &str, printed: &Value, mut record: Value, text_chars| {
                records::shorten(&mut record, policy, text_chars);
                hold(&format!("MCP {tool}, {access:?}"), printed, &record);
            };
            let printed = demo.ask(access, "live", &json!({})).await;
            hold("live", &printed, sessions_as_printed(&app, &printed), 300);
            let printed = demo.ask(access, "blocking", &json!({})).await;
            hold("blocking", &printed, sessions_as_printed(&app, &printed), 300);
            // Without access to the statements an agent can only ask about a session that is there.
            if access == AgentAccess::Query || !app.sessions.is_empty() {
                let mut printed = demo.ask(access, "query_progress", &json!({ "session": session })).await;
                // It reads the plan as a text, so each step says which operator it is.
                printed.as_object_mut().unwrap().remove("tree");
                for step in printed["nodes"].as_array_mut().unwrap() {
                    step.as_object_mut().unwrap().remove("operator");
                }
                hold("query_progress", &printed, json!(running), 2_000);
            }
            let printed = demo.ask(access, "what_changed", &json!({})).await;
            let record = json!(compared);
            hold("what_changed", &at_the_periods_of(&record, printed), record, 400);
            let mut log = ws.timeline().events(&connections.select("demo").unwrap(), &around).await.unwrap();
            log.notes.iter_mut().for_each(|note| *note = policy.report_text(note));
            // It takes the statements to remove a mark, so only that agent gets its ID.
            let masked = access == AgentAccess::Stats;
            log.events.iter_mut().filter(|_| masked).for_each(|event| event.mark_id = None);
            let printed = demo.ask(access, "events", &json!({ "since": SINCE, "until": UNTIL })).await;
            hold("events", &printed, timeline_as_printed(&log, created, masked), 400);
            let printed = demo.ask(access, "mark", &json!({ "text": "deploy v3", "at": MARKED })).await;
            hold("mark", &printed, last_mark(), 400);
        }
    }
    assert!(unknown_steps > 0, "no recorded run has a step whose progress is unknown");
    assert!(wrong.is_empty(), "{} answers disagree:\n{}", wrong.len(), wrong[..wrong.len().min(40)].join("\n"));
}

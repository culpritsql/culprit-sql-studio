//! Exercise the real CLI parser, saved command dispatcher and MCP server with one provisioned
//! workspace. Each command reopens the saved route. Only the in-memory secret store is shared.
use std::io::{Read, Seek};
use std::sync::Arc;

use chrono::{DateTime, DurationRound, TimeDelta, Utc};
use clap::Parser;
use culprit_workspace::{Workspace, reports::fixtures::ReportFixture, secrets::Memory};

use crate::{Cli, Out, dispatch};

use crate::test_support::{disclosure_probe, disclosure_snapshot, foreign_plan};

mod agreement;
mod demo;
mod plan_parity;

struct SavedWorkspace {
    workspace: Arc<Workspace>,
    /// Gives an opened workspace what reads its databases. Without it no database is read.
    reading: Reading,
    store: Arc<Memory>,
    root: tempfile::TempDir,
}

type Reading = Box<dyn Fn(Workspace) -> Workspace + Send + Sync>;

impl SavedWorkspace {
    fn new() -> Self {
        Self::reading(|workspace| workspace)
    }

    fn reading(reading: impl Fn(Workspace) -> Workspace + Send + Sync + 'static) -> Self {
        let root = tempfile::tempdir().unwrap();
        let roster = Arc::new(culprit_portable_roster::builtin_roster());
        let store = Arc::new(Memory::default());
        let workspace = Workspace::create_in(root.path().join("workspace"), roster, store.clone()).unwrap();
        Self { workspace: Arc::new(reading(workspace)), reading: Box::new(reading), store, root }
    }

    async fn publish(&self, arguments: &[&str]) -> String {
        let cli = Cli::try_parse_from(std::iter::once("culprit").chain(arguments.iter().copied())).unwrap();
        let workspace =
            Workspace::open_in(self.root.path().join("workspace"), Arc::new(culprit_portable_roster::builtin_roster()))
                .with_secrets(self.store.clone())
                .unwrap();
        let mut document = tempfile::tempfile().unwrap();
        let out = Out::plain(cli.format.unwrap_or(crate::Format::Json), Some(document.try_clone().unwrap()));
        let workspace = (self.reading)(workspace);
        assert_eq!(dispatch(cli.command, workspace, &out).await.unwrap(), 0, "{arguments:?}");
        out.flush().unwrap();
        document.rewind().unwrap();
        let mut rendered = String::new();
        document.read_to_string(&mut rendered).unwrap();
        rendered
    }

    async fn json(&self, args: &[&str]) -> serde_json::Value {
        serde_json::from_str(&self.publish(args).await).unwrap()
    }
}

#[tokio::test]
async fn report_exports_read_a_saved_original_and_withhold_values_by_default() {
    use culprit_workspace::{AgentAccess, NewConnection, reports};
    use disclosure_probe::{DATABASE, VALUE, violation};
    use disclosure_snapshot::marked_snapshot;

    let saved = SavedWorkspace::new();
    let ws = &saved.workspace;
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
    reports::save_for_connection(ws, name, &report).unwrap();
    for document in [saved.publish(&["export", name]).await, saved.publish(&["export", name, "--html"]).await] {
        assert_eq!(violation(&document), None);
        let handle = format!("{}.{}", disclosure_probe::SCHEMA, disclosure_probe::TABLE);
        // Both the query handle in the finding and its SQL keep the complete name.
        assert!(document.matches(&handle).count() >= 2, "{handle}");
    }
    let original = saved.publish(&["export", name, "--no-redact"]).await;
    assert!(original.contains(DATABASE) && original.contains(VALUE));
    let findings = saved.publish(&["--format", "json", "findings", name]).await;
    assert_eq!(violation(&findings), None);
    let findings: serde_json::Value = serde_json::from_str(&findings).unwrap();
    let finding = findings["findings"][0]["id"].as_str().expect("demo finding");
    let single = saved.publish(&["export", name, "--finding", finding]).await;
    assert_eq!(violation(&single), None);
    assert!(!single.trim().is_empty());
}

/// With anything that is made from the value, such as a digest of its row, somebody could try values until one fits.
#[tokio::test]
async fn two_scans_that_differ_only_in_a_hidden_value_look_the_same_to_whoever_may_not_see_it() {
    use culprit_workspace::{AgentAccess, NewConnection, reports};
    use disclosure_probe::{TABLE, VALUE};
    const OTHER: &str = "YypWbk8nY3pQ";
    /// An export says when it was made. That's another minute if the clock goes on between the two scans.
    fn without_the_minutes_since(started: DateTime<Utc>, mut answer: String) -> String {
        let mut minute = started.duration_trunc(TimeDelta::minutes(1)).unwrap();
        while minute <= Utc::now() {
            answer = answer.replace(&minute.format("%Y-%m-%d %H:%M UTC").to_string(), "now");
            minute += TimeDelta::minutes(1);
        }
        answer
    }

    let started = Utc::now();
    for engine in disclosure_snapshot::engines() {
        let first = serde_json::to_string(&disclosure_snapshot::marked_snapshot(&engine)).unwrap();
        let mut answers = Vec::new();
        for scan in [first.replace(VALUE, OTHER), first] {
            let saved = SavedWorkspace::new();
            let ws = &saved.workspace;
            let input = if engine == culprit_portable_roster::engine_ids::SQLITE {
                "sqlite:///offline/fixture.sqlite".to_owned()
            } else {
                format!("{}://reader@fixture.invalid/shop", engine.as_str())
            };
            ws.connections()
                .add(NewConnection {
                    name: "shop".into(),
                    input: input.into(),
                    engine: Some(engine.clone()),
                    ..Default::default()
                })
                .unwrap();
            ws.set_agent_access("shop", AgentAccess::Stats).unwrap();
            let owner = ws.roster().require(&engine).unwrap();
            let snapshot = serde_json::from_str(&scan).unwrap();
            let report = culprit_core::analysis::analyze_admitted(snapshot, &[], ws.roster(), owner).unwrap();
            reports::save_for_connection(ws, "shop", &report).unwrap();
            let read = culprit_core::ResolvedReport::resolve(&report, ws.roster()).unwrap();
            let shared = culprit_workspace::presentation::disclosure::report(&read).unwrap();
            let mut answer = vec![
                ("shared report", serde_json::to_string(&shared.findings).unwrap()),
                ("export", saved.publish(&["export", "shop"]).await),
                ("export --html", saved.publish(&["export", "shop", "--html"]).await),
            ];
            let server = culprit_mcp::CulpritMcp::new(ws.clone(), Default::default());
            let listed = saved.json(&["--format", "json", "findings", "shop"]).await;
            for finding in listed["findings"].as_array().unwrap() {
                let id = finding["id"].as_str().unwrap();
                let shown = saved.publish(&["--format", "json", "show", "shop", id]).await;
                let shown: serde_json::Value = serde_json::from_str(&shown).unwrap();
                assert!(shown["finding"]["facts"]["case"].is_object(), "{}: {id}", engine.as_str());
                answer.push(("show", shown.to_string()));
                for (tool, argument) in [("finding", "id"), ("export_finding", "finding_id")] {
                    let arguments = serde_json::json!({ "connection": "shop", argument: id });
                    let reply = server.handle("contract", tool, arguments.as_object().unwrap().clone()).await;
                    assert_ne!(reply.is_error, Some(true), "{reply:?}");
                    answer.push((tool, reply.content[0].as_text().unwrap().text.clone()));
                }
            }
            let answer = answer.into_iter().map(|(door, text)| (door, without_the_minutes_since(started, text)));
            answers.push(answer.collect::<Vec<_>>());
        }
        let [other, first] = answers.as_slice() else { unreachable!() };
        assert_eq!(other.len(), first.len());
        for ((door, other), (_, first)) in other.iter().zip(first) {
            let same = other.chars().zip(first.chars()).take_while(|(other, first)| other == first).count();
            let differs = |text: &str| text.chars().skip(same.saturating_sub(80)).take(160).collect::<String>();
            let both = [differs(other), differs(first)];
            assert!(other == first, "{}: {door} tells the two values apart: {both:#?}", engine.as_str());
        }
        let cases = first.iter().filter(|(door, _)| *door == "show");
        assert!(cases.into_iter().any(|(_, answer)| answer.contains(TABLE)), "{}", engine.as_str());
    }
}

#[tokio::test]
async fn a_plan_of_another_engine_and_the_passwords_in_a_scan_are_masked_in_every_answer() {
    use culprit_workspace::{NewConnection, reports};
    let scans = disclosure_snapshot::engines().into_iter().flat_map(|engine| {
        let (with_passwords, planted) =
            disclosure_snapshot::with_passwords(&disclosure_snapshot::marked_snapshot(&engine));
        assert!(!planted.is_empty(), "{}", engine.as_str());
        let foreign = foreign_plan::snapshot_with_a_foreign_plan(&engine);
        [(engine.clone(), foreign), (engine, with_passwords)]
    });
    for (engine, snapshot) in scans {
        let saved = SavedWorkspace::new();
        let ws = &saved.workspace;
        let input = if engine == culprit_portable_roster::engine_ids::SQLITE {
            "sqlite:///offline/fixture.sqlite".to_owned()
        } else {
            format!("{}://reader@fixture.invalid/shop", engine.as_str())
        };
        ws.connections()
            .add(NewConnection {
                name: "shop".into(),
                input: input.into(),
                engine: Some(engine.clone()),
                ..Default::default()
            })
            .unwrap();
        let owner = ws.roster().require(&engine).unwrap();
        let report = culprit_core::analysis::analyze_admitted(snapshot, &[], ws.roster(), owner).unwrap();
        reports::save_for_connection(ws, "shop", &report).unwrap();
        let findings = saved.json(&["--format", "json", "findings", "shop"]).await;
        let ids = findings["findings"].as_array().unwrap().iter().map(|finding| finding["id"].as_str().unwrap());
        let shown = ids.map(|id| vec!["show", "shop", id]);
        for command in [vec!["findings", "shop"], vec!["top", "shop"]].into_iter().chain(shown) {
            let answer = saved.publish(&[&["--format", "json"], command.as_slice()].concat()).await;
            assert_eq!(disclosure_probe::violation(&answer), None, "{}: {command:?}", engine.as_str());
        }
        for command in [["export", "shop"].as_slice(), &["export", "shop", "--html"], &["findings", "shop"]] {
            let answer = saved.publish(command).await;
            assert_eq!(disclosure_probe::violation(&answer), None, "{}: {command:?}", engine.as_str());
        }
    }
}

#[tokio::test]
async fn cli_and_mcp_publish_the_same_saved_sections_from_the_original() {
    use culprit_core::Report;
    use culprit_core::telemetry::TelemetryRecord;
    use culprit_model::AuthKind;
    use culprit_portable_roster::engine_ids;
    use culprit_workspace::fixture_admission::{cases::MssqlAgentJobsCase, recorded::mssql_agent_jobs_evidence};
    use culprit_workspace::{AgentAccess, NewConnection, reports};
    use serde_json::{Value, json};

    let saved = SavedWorkspace::new();
    let ws = saved.workspace.clone();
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
        culprit_mssql::suspect_pages::SOURCE,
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
        .set_jobs_fact(Some(culprit_core::facts::EngineFact::jobs_from_source(&source, observations, true).unwrap()))
        .unwrap();
    let owner = ws.roster().require(&snapshot.server.engine).unwrap();
    let mut report: Report = culprit_core::analysis::analyze_admitted(snapshot, &[], ws.roster(), owner).unwrap();
    // Keep an independent reference to the original grant before dropping the saved
    // job projection. Both front doors must recover it from the recorded facts.
    let mut original = json!({});
    culprit_workspace::presentation::sections::ReportSections::prepared(&report.sections)
        .write_json(&mut original, false);
    // A replayed observation owns its clock even when the enclosing scan started earlier.
    original["job_section"]["header"]["provenance"]["taken_at"] =
        json!(source.observation.snapshot().unwrap().observed_until);
    report.set_jobs(None);
    reports::save_for_connection(&ws, name, &report).unwrap();

    let cli = saved.json(&["--format", "json", "waits", name]).await;
    let server = culprit_mcp::CulpritMcp::new(ws.clone(), Default::default());
    let arguments = json!({ "connection": name, "report_id": report.snapshot.id }).as_object().unwrap().clone();
    let reply = server.handle("contract", "waits", arguments.clone()).await;
    let mcp: Value = serde_json::from_str(&reply.content[0].as_text().unwrap().text).unwrap();
    assert_ne!(reply.is_error, Some(true), "{mcp}");

    assert_eq!(cli["connection_outcomes_unavailable"], culprit_model::t!("view.connection_outcomes.invalid"));
    assert_eq!(mcp["connection_outcomes_unavailable"], cli["connection_outcomes_unavailable"]);
    assert!(cli.get("connection_outcomes").is_none());
    assert!(mcp.get("connection_outcomes").is_none());
    // An agent gets the first entries of a section and their count.
    let with_counts = |sections: &Value| {
        let mut sections = sections.clone();
        for section in sections.as_array_mut().unwrap() {
            section["entries"] = json!({"available": 0, "presented": 0});
        }
        sections
    };
    assert_eq!(mcp["sections"], with_counts(&cli["sections"]));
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
    assert_eq!(query["sections"], with_counts(&original["sections"]));
    for (original, shared) in original_rows.iter().zip(rows) {
        for field in ["state", "occurred_at", "observation_key", "job_id"] {
            assert_eq!(shared[field], original[field], "{field}");
        }
    }
}

#[tokio::test]
async fn cli_and_mcp_publish_the_same_bounded_cluster_wait_evidence() {
    use culprit_core::{SnapshotDraft, WaitStat, facts::yugabyte};
    use culprit_model::AuthKind;
    use culprit_portable_roster::engine_ids;
    use culprit_workspace::{AgentAccess, NewConnection, reports};
    use culprit_yugabyte_portable::reports::{NodeResource, NodeResources, TerminationHistory};
    use serde_json::{Value, json};

    let saved = SavedWorkspace::new();
    let ws = saved.workspace.clone();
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
            source: culprit_model::LocalizedText::engine("Native cluster measurements"),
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
    )
    .unwrap();
    let owner = ws.roster().require(&snapshot.server.engine).unwrap();
    let server = culprit_mcp::CulpritMcp::new(ws.clone(), Default::default());
    for available in [true, false] {
        yugabyte::set_termination_history(
            &mut snapshot,
            available.then(|| TerminationHistory {
                source: culprit_model::LocalizedText::engine("Native termination buffer"),
                requested_start: "2026-09-30T10:00:00Z".into(),
                requested_end: "2026-10-01T10:00:00Z".into(),
                scope: culprit_model::workload::CounterScope::Node,
                nodes: vec![],
                visibility: culprit_model::message!("provider.yugabyte.terminations.complete_visibility").into(),
                partial: false,
                notes: vec![],
                events: vec![],
            }),
        )
        .unwrap();
        snapshot.sources.retain(|source| source.source != "docdb-terminations");
        if !available {
            snapshot.record_unavailable_evidence(
                "docdb-terminations",
                culprit_model::i18n::Message::Text { text: "Native termination history unavailable.".into() },
            );
        }
        let report = culprit_core::analysis::analyze_admitted(snapshot.clone(), &[], ws.roster(), owner).unwrap();
        reports::save_for_connection(&ws, name, &report).unwrap();
        let cli = saved.json(&["--format", "json", "waits", name]).await;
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
        }
        for key in ["node_resources", "terminations"] {
            assert_eq!(granted.get(key), mcp.get(key), "{key}");
        }
        for shared in [&cli, &mcp] {
            let preview = &shared["waits"]["categories"][0]["queries"][0];
            assert_eq!(preview["id"], query_id);
            assert_eq!(preview["text"], "SELECT '?' AS sample");
            assert!(!shared.to_string().contains("wait-query-canary"));
        }
        let preview = &granted["waits"]["categories"][0]["queries"][0];
        assert_eq!(preview["id"], query_id);
        assert_eq!(preview["text"], sql);
        let text = saved.publish(&["--format", "text", "waits", name]).await;
        assert!(!text.contains("wait-query-canary"));
        let resources = &cli["node_resources"];
        assert_eq!(resources["source"]["text"], "Native cluster measurements");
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
            assert_eq!(cli["terminations"]["source"]["text"], "Native termination buffer");
            assert_eq!(cli["terminations"]["requested_end"], "2026-10-01T10:00:00Z");
            assert!(text.contains(cli["terminations"]["requested_end"].as_str().unwrap()));
            assert!(cli.get("terminations_unavailable").is_none());
        } else {
            assert_eq!(cli["terminations_unavailable"], culprit_model::t!("core.redact.collection_omitted"));
            assert_eq!(granted["terminations_unavailable"], "Native termination history unavailable.");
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
        } else {
            assert_eq!(
                saved.snapshot.source_problem(&["docdb-terminations"]).as_deref(),
                Some("Native termination history unavailable.")
            );
        }
        assert!(resources.to_string().contains(&private_node));
        for public in [cli.to_string(), mcp.to_string(), text] {
            assert!(!public.contains("Native termination history unavailable."), "{public}");
        }
    }
}

#[tokio::test]
async fn cli_and_mcp_publish_the_same_native_statement_counters_and_denied_source() {
    use culprit_core::SnapshotDraft;
    use culprit_core::telemetry::{StatementCounterSnapshot, TelemetryRecord};
    use culprit_model::{AuthKind, error::ErrorCode};
    use culprit_portable_roster::engine_ids;
    use culprit_workspace::fixture_admission::recorded::statement_outcome_original;
    use culprit_workspace::{AgentAccess, NewConnection, reports};
    use serde_json::{Value, json};

    let saved = SavedWorkspace::new();
    let ws = saved.workspace.clone();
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
    let (source, records) = statement_outcome_original();
    let rows = records
        .into_iter()
        .map(|record| {
            let TelemetryRecord::Operational(row) = record else { panic!("statement counter") };
            row
        })
        .collect();
    let measured = culprit_core::telemetry::SourceObservation::statement_counter_snapshot(&source, rows).unwrap();
    let denied = StatementCounterSnapshot::unavailable(&measured.source, ErrorCode::PermissionDenied, None);
    let owner = ws.roster().require(&snapshot.server.engine).unwrap();
    let server = culprit_mcp::CulpritMcp::new(ws.clone(), Default::default());
    for (available, counters) in [(true, measured), (false, denied)] {
        snapshot.set_statement_work(Some(Box::new(counters)));
        let report = culprit_core::analysis::analyze_admitted(snapshot.clone(), &[], ws.roster(), owner).unwrap();
        reports::save_for_connection(&ws, name, &report).unwrap();

        let cli = saved.json(&["--format", "json", "waits", name]).await;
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

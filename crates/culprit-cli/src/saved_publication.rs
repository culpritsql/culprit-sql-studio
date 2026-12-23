//! Exercise the real CLI parser, saved command dispatcher and MCP server with one provisioned
//! workspace. Each command reopens the saved route. Only the in-memory secret store is shared.
use culprit_protocol::captured_snapshot::{CapturedReadRef, CapturedStreamRows};
use std::io::{Read, Seek};
use std::sync::Arc;

use clap::Parser;
use culprit_workspace::{Workspace, reports::fixtures::ReportFixture, secrets::Memory};

use crate::{Cli, Out, dispatch};

use crate::test_support::{disclosure_probe, disclosure_snapshot, foreign_plan};

mod agreement;
mod plan_parity;

struct SavedWorkspace {
    workspace: Arc<Workspace>,
    store: Arc<Memory>,
    root: tempfile::TempDir,
}

impl SavedWorkspace {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let roster = Arc::new(culprit_portable_roster::builtin_roster());
        let store = Arc::new(Memory::default());
        let workspace = Workspace::create_in(root.path().join("workspace"), roster, store.clone()).unwrap();
        Self { workspace: Arc::new(workspace), store, root }
    }

    async fn publish(&self, arguments: &[&str]) -> String {
        let cli = Cli::try_parse_from(std::iter::once("culprit").chain(arguments.iter().copied())).unwrap();
        let workspace =
            Workspace::open_in(self.root.path().join("workspace"), Arc::new(culprit_portable_roster::builtin_roster()))
                .with_secrets(self.store.clone())
                .unwrap();
        let mut document = tempfile::tempfile().unwrap();
        let out = Out::plain(cli.format.unwrap_or(crate::Format::Json), Some(document.try_clone().unwrap()));
        assert_eq!(dispatch(cli.command, workspace, &out).await.unwrap(), 0, "{arguments:?}");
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
        let handle = format!("….{}.{}", disclosure_probe::SCHEMA, disclosure_probe::TABLE);
        // Both the query handle in the finding and its SQL keep the complete public name.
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

#[tokio::test]
async fn a_plan_of_another_engine_is_masked_in_the_records_of_its_scan() {
    use culprit_workspace::{NewConnection, reports};
    for engine in disclosure_snapshot::engines() {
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
        let snapshot = foreign_plan::snapshot_with_a_foreign_plan(&engine);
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
    }
}

#[tokio::test]
async fn cli_and_mcp_publish_the_same_saved_sections_from_the_original() {
    use culprit_core::Report;
    use culprit_core::telemetry::TelemetryRecord;
    use culprit_model::{AuthKind, SensitiveKind};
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
        .set_jobs_fact(Some(culprit_core::facts::EngineFact::jobs_from_source(&source, observations, true).unwrap()))
        .unwrap();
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
    let masker = ws.require_local_saved_report(name).unwrap().identity_masker().unwrap();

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
        let observation = private["observation_key"].as_str().unwrap();
        let token = masker.stamp(SensitiveKind::ObservationId, observation).unwrap();
        assert_eq!(public["observation_key"], token.as_str());
        assert_ne!(public["observation_key"], observation);
        if let Some(id) = private["job_id"].as_str() {
            let token = masker.stamp(SensitiveKind::NativeIdentity, id).unwrap();
            assert_eq!(public["job_id"], token.as_str());
            assert_ne!(public["job_id"], id);
        } else {
            assert!(private["job_id"].is_null() && public["job_id"].is_null());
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
    )
    .unwrap();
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
        )
        .unwrap();
        snapshot.sources.retain(|source| source.source != culprit_core::source_id::DOCDB_TERMINATIONS);
        if !available {
            snapshot.record_unavailable_evidence(
                culprit_core::source_id::DOCDB_TERMINATIONS,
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

#[tokio::test]
async fn cli_and_mcp_publish_query_fragments_with_original_windows_and_no_native_receipt() {
    use culprit_core::SnapshotDraft;
    use culprit_core::telemetry::*;
    use culprit_model::AuthKind;
    use culprit_model::{CaptureIdentity, CaptureRevision, plan::digest};
    use culprit_portable_roster::engine_ids;
    use culprit_protocol::{ReferenceCoverage, TelemetryStream};
    use culprit_workspace::fixture_admission::recorded::saved_query_fragments;
    use culprit_workspace::{AgentAccess, NewConnection, reports};
    use serde_json::{Value, json};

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
                rows.into_iter().map(Ok),
                true,
            )
            .unwrap(),
        )
    }

    let saved = SavedWorkspace::new();
    let ws = saved.workspace.clone();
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
    let ((source, rows), (wait_source, wait_rows)) = saved_query_fragments();
    assert_eq!(source.target, wait_source.target);
    let database = source.target.database().unwrap();
    assert_eq!(database.engine, snapshot.server.engine);
    snapshot.server.database.clone_from(&database.database);
    let runtime_window = source.query_history().unwrap().interval.clone();
    let runtime = read(source, rows, TelemetryStream::QueryRuntime);
    culprit_core::facts::mssql::set_runtime_fragments(
        &mut snapshot,
        Some(Box::new(RecordedQueryHistoryRead::Captured { read: runtime })),
    )
    .unwrap();
    let wait_window = wait_source.query_history().unwrap().interval.clone();
    let waits = read(wait_source, wait_rows, TelemetryStream::QueryWaits);
    culprit_core::facts::mssql::set_query_wait_fragments(
        &mut snapshot,
        Some(Box::new(RecordedQueryHistoryRead::Captured { read: waits })),
    )
    .unwrap();
    let owner = ws.roster().require(&snapshot.server.engine).unwrap();
    let report = culprit_core::analysis::analyze_admitted(snapshot, &[], ws.roster(), owner).unwrap();
    reports::save_for_connection(&ws, name, &report).unwrap();

    let cli = saved.json(&["--format", "json", "waits", name]).await;
    let server = culprit_mcp::CulpritMcp::new(ws.clone(), Default::default());
    let args = json!({ "connection": name, "report_id": report.snapshot.id }).as_object().unwrap().clone();
    let reply = server.handle("contract", "waits", args.clone()).await;
    let mcp: Value = serde_json::from_str(&reply.content[0].as_text().unwrap().text).unwrap();
    assert_ne!(reply.is_error, Some(true), "{mcp}");
    ws.set_agent_access(name, AgentAccess::Query).unwrap();
    let query_reply = server.handle("contract", "waits", args).await;
    assert_ne!(query_reply.is_error, Some(true));
    let query: Value = serde_json::from_str(&query_reply.content[0].as_text().unwrap().text).unwrap();
    let markdown = saved.publish(&["--format", "md", "waits", name]).await;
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

//! Exercise the full advertised roster, including optional delegations, through the MCP admission and publication paths.

use super::incidents::tests::{Host, body, report};
use super::*;
use crate::CompletedTool;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::{
    error::{Error, Result},
    snapshot_options::SnapshotOptions,
};
use culprit_workspace::{AuditOutcome, NewConnection};
use rmcp::model::{CallToolResult, JsonObject};
use std::time::Duration;

#[path = "../../../../tests/support/disclosure_event.rs"]
mod disclosure_event;
#[path = "../../../../tests/support/disclosure.rs"]
pub(super) mod disclosure_probe;
#[path = "../../../../tests/support/disclosure_snapshot.rs"]
mod disclosure_snapshot;
#[path = "../../../../tests/support/foreign_plan.rs"]
mod foreign_plan;
#[path = "../../../../tests/support/hidden_value.rs"]
pub(super) mod hidden_value;

pub(super) const BROKEN_TOOL: &str = "test_broken_statement";
fn broken_definition() -> Tool {
    let mut broken = Tool::new(BROKEN_TOOL, "test", schema_for_type::<SqlArgs>())
        .with_title("test")
        .with_annotations(ToolAnnotations::new().read_only(true).destructive(false).open_world(false));
    std::sync::Arc::make_mut(&mut broken.input_schema)["properties"]["label_b"] = json!({"type":"string"});
    broken
}

const PRIVATE: &str = "private-argument-canary-7461";

fn valid_arguments(tool: &Tool, host: &Host) -> JsonObject {
    let reference = &report(&host.database()).incidents[0].case.participants.entries[0].evidence[0];
    let examples = json!({
        "connection": PRIVATE, "a": PRIVATE, "b": PRIVATE, "text": PRIVATE, "session": "41", "by": "reads",
        "sql": format!("SELECT '{PRIVATE}'"), "with_indexes": [format!("CREATE INDEX ix ON shop.orders({PRIVATE})")],
        "id": PRIVATE, "finding_id": PRIVATE, "query_id": PRIVATE,
        "xml": "<events/>", "xel_base64": "YQ==", "analysis": "page_server_reads", "observation_id": "a".repeat(32),
        "resource": host.selector(), "around": "2020-01-01T12:00:00Z",
        "from": "2020-01-01T12:00:00Z", "until": "2020-01-01T13:00:00Z",
        "full_payloads": true, "references": [reference], "reference": reference, "plan_a": reference, "plan_b": reference,
    });
    // Supply exactly the required properties and the first advertised required alternative.
    let schema = &tool.input_schema;
    let required = schema.get("required").and_then(Value::as_array).into_iter().flatten();
    let alternative = schema.get("oneOf").and_then(|branches| branches[0]["required"].as_array()).into_iter().flatten();
    required
        .chain(alternative)
        .map(|key| {
            let key = key.as_str().unwrap();
            assert!(schema["properties"].get(key).is_some(), "{}: {key}", tool.name);
            let value = examples.get(key).unwrap_or_else(|| panic!("{} requires a control value for {key}", tool.name));
            (key.to_owned(), value.clone())
        })
        .collect()
}

fn assert_capacity(result: &CallToolResult) {
    assert_eq!(result.is_error, Some(true));
    let error = &body(result)["error"];
    assert_eq!(error["message"], "The answer is larger than 64.0 KB, so it wasn't sent.");
    assert_eq!(error["detail"], json!({"delivery": "capacity"}));
    assert!(serde_json::to_vec(result).unwrap().len() <= response::MAX_OUTPUT_BYTES);
}

#[tokio::test]
async fn every_registered_tool_rejects_private_unknown_arguments_and_caps_publication() {
    let host = Host::new();
    let server = host.standard_server_with_warehouse().with_local_captures(local_captures::tests::refused_reader());
    let tools = definitions(
        server.options.tool_mode,
        server.local_captures.is_some(),
        server.warehouse.is_some(),
        server.roster(),
    );
    fn oversized() -> Result<Value> {
        let value = json!({"value": "\\".repeat(response::MAX_OUTPUT_BYTES / 3)});
        assert!(value.to_string().len() < response::MAX_OUTPUT_BYTES, "only the wire envelope exceeds the limit");
        assert!(!response::admits(&value).unwrap());
        Ok(value)
    }

    let originals = disclosure_probe::OriginalDigests::default().withheld_in(&report(&host.database()));
    assert!(!originals.is_empty());
    let names = tools.iter().map(|tool| tool.name.as_ref()).collect::<std::collections::BTreeSet<_>>();
    assert_eq!(names, CulpritMcp::registered_tool_names().into_iter().collect());
    for tool in tools {
        let name = tool.name.as_ref();
        assert_eq!(tool.input_schema.get("additionalProperties"), Some(&json!(false)), "{name}");
        let mut input = valid_arguments(&tool, &host);
        if let Some(sql) = input.get_mut("sql") {
            *sql = json!(disclosure_probe::planted_sql());
        }
        let control = server.handle("contract", name, input.clone()).await;
        assert_eq!(disclosure_probe::violation(&serde_json::to_string(&control).unwrap()), None, "{name}");
        assert_eq!(originals.shown_in(&serde_json::to_string(&control).unwrap()), None, "{name}");
        assert!(serde_json::to_vec(&control).unwrap().len() <= response::MAX_OUTPUT_BYTES, "{name}");
        let control_row = server.ws.audit_log(1).unwrap().pop().unwrap();
        assert_eq!(disclosure_probe::violation(&serde_json::to_string(&control_row).unwrap()), None, "{name} audit");
        assert_eq!(control_row.connection.as_deref(), input.get("connection").and_then(Value::as_str), "{name}");
        assert!(control_row.sql.is_none() && control_row.with_indexes.is_none(), "unresolved engine for {name}");
        assert!(tool.input_schema.get("properties").is_none_or(|fields| fields.get(PRIVATE).is_none()));
        input.insert(PRIVATE.into(), json!(PRIVATE));
        input.insert(disclosure_probe::LOGIN.into(), json!(disclosure_probe::planted_sql()));
        let rejected = server.handle("contract", name, input).await;
        assert_eq!(rejected.is_error, Some(true), "{name}");
        assert_eq!(disclosure_probe::violation(&serde_json::to_string(&rejected).unwrap()), None, "{name}");
        assert!(serde_json::to_vec(&rejected).unwrap().len() <= response::MAX_OUTPUT_BYTES, "{name}");
        let error = &body(&rejected)["error"];
        assert_eq!(error["code"], "invalid_input", "{name}");
        assert_ne!(&body(&control)["error"], error, "{name}: control arguments must pass decoding");
        assert!(!serde_json::to_string(&rejected).unwrap().contains(PRIVATE), "{name}");
        let entry = server.ws.audit_log(1).unwrap().pop().unwrap();
        assert_eq!(entry.tool, name);
        assert_eq!(entry.outcome, AuditOutcome::Error, "{name}");
        assert!(entry.connection.is_none() && entry.sql.is_none() && entry.with_indexes.is_none(), "{name}");
        assert!(!serde_json::to_string(&entry).unwrap().contains(PRIVATE), "{name}");
        assert_eq!(disclosure_probe::violation(&serde_json::to_string(&entry).unwrap()), None, "{name}");

        let minimal = valid_arguments(&tool, &host);
        for key in minimal.keys() {
            let mut missing = minimal.clone();
            missing.remove(key);
            let result = server.handle("contract", name, missing).await;
            assert_eq!(body(&result)["error"]["code"], "invalid_input", "{name}: missing {key}");
            assert!(server.ws.audit_log(1).unwrap()[0].connection.is_none(), "{name}: missing {key}");
        }
        for field in CONNECTION_FIELDS.into_iter().filter(|key| minimal.contains_key(*key)) {
            let mut invalid_name = minimal.clone();
            invalid_name.insert(field.into(), json!(format!("/{PRIVATE}")));
            assert_private_refusal(&server, name, Value::Object(invalid_name)).await;
        }
        let mut injected =
            host.standard_server_with_warehouse().with_local_captures(local_captures::tests::refused_reader());
        injected.completed_result = Some(oversized);
        let result = injected.handle("contract", name, valid_arguments(&tool, &host)).await;
        assert_eq!(
            body(&result)["error"]["detail"]["delivery"],
            "capacity",
            "{name}: schema control must pass argument admission"
        );
        assert_capacity(&result);
        assert_eq!(server.ws.audit_log(1).unwrap()[0].outcome, AuditOutcome::Ok, "{name}");
        assert_eq!(
            server.ws.audit_log(1).unwrap()[0].message.as_deref(),
            Some("The response was not delivered."),
            "{name}"
        );
    }

    add_shop(&server);
    let sql = format!("SELECT '{PRIVATE}'");
    let denied = server
        .handle("contract", "run_query", json!({"connection":"shop", "sql":sql}).as_object().unwrap().clone())
        .await;
    assert_eq!(body(&denied)["error"]["code"], "permission_denied");
    let row = server.ws.audit_log(1).unwrap().pop().unwrap();
    assert_eq!(
        (row.outcome, row.connection.as_deref(), row.sql.as_deref()),
        (AuditOutcome::Denied, Some("shop"), Some("SELECT '?'"))
    );
    assert_eq!(row.sql_len, Some(sql.len()));
    assert!(!serde_json::to_string(&row).unwrap().contains(PRIVATE));
}

#[tokio::test]
async fn cancellation_before_dispatch_and_refused_worker_admission_audit_only_the_call() {
    struct UnavailableWorker;
    impl culprit_workspace::LocalCaptureReader for UnavailableWorker {
        fn timeout(&self) -> Duration {
            Duration::MAX // OperationGuard refuses an unrepresentable admission deadline.
        }
        fn analyze<'a>(
            &'a self,
            _: culprit_workspace::LocalCaptureRequest<'a>,
        ) -> culprit_workspace::LocalCaptureTask<'a> {
            panic!("a refused worker cannot receive a request")
        }
    }

    let host = Host::new();
    let server = host.standard_server_with_warehouse().with_local_captures(std::sync::Arc::new(UnavailableWorker));
    let input = json!({"connection":PRIVATE, PRIVATE:PRIVATE}).as_object().unwrap().clone();
    let cancelled = server.handle_cancellable("contract", "scan", input.clone(), async {}).await;
    assert_eq!(body(&cancelled)["error"]["detail"]["collection-stopped"], "cancelled");
    assert_eq!(body(&cancelled)["provider_acquisition"]["evidence"]["native_disposition"], "not-started");
    let refused = server.handle("contract", LOCAL_CAPTURE_TOOL, input).await;
    assert_eq!(
        body(&refused)["error"],
        json!(culprit_model::limits::OperationGuard::new(Duration::MAX).err().unwrap())
    );
    let entries = server.ws.audit_log(2).unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].tool, "scan");
    assert_eq!(entries[1].tool, LOCAL_CAPTURE_TOOL);
    for entry in entries {
        assert_eq!(entry.outcome, AuditOutcome::Error);
        assert!(entry.connection.is_none() && entry.sql.is_none() && entry.with_indexes.is_none());
        assert!(!serde_json::to_string(&entry).unwrap().contains(PRIVATE));
    }
}

#[test]
fn an_original_file_failure_obeys_the_same_path_policy_as_the_primary_error() {
    use culprit_model::error::{FailureClass, IoFailure};

    let source = Error::invalid(PRIVATE)
        .with_hint(PRIVATE)
        .with_class(FailureClass::Io { kind: IoFailure::Corrupt, code: None });
    let completed = CompletedTool {
        result: Err(AgentReadFailure::Ordinary(source.clone())),
        original_failure: Some(source),
        acquisition: None,
    };
    let value = body(&completed.publish().0);
    assert_eq!(value["error"], value["original_error"]);
    assert_eq!(value["error"]["class"], "io.corrupt");
    assert!(value["error"]["hint"].is_null());
    assert!(!value.to_string().contains(PRIVATE));
}

#[test]
fn the_final_cap_includes_failure_details_and_scan_metadata_and_preserves_inner_refusals() {
    let large = PRIVATE.repeat(response::MAX_OUTPUT_BYTES / PRIVATE.len() + 1);
    let render = |completed: CompletedTool| completed.publish().0;
    for result in [Ok(Disclosed::without_evidence(json!({}))), Err(Error::internal("replay error"))] {
        assert_capacity(&render(CompletedTool {
            result: result.map_err(AgentReadFailure::Ordinary),
            acquisition: Some(culprit_core::ProviderAcquisitionReport::Unavailable { reason: large.clone() }),
            original_failure: None,
        }));
    }
    assert_capacity(&render(CompletedTool::plain(Err(Error::internal(large.clone())))));
    assert_capacity(&render(CompletedTool {
        result: Err(AgentReadFailure::Ordinary(Error::internal("replay error"))),
        acquisition: None,
        original_failure: Some(Error::internal(large)),
    }));
    let capped = response::bounded(json!("x".repeat(response::MAX_OUTPUT_BYTES)));
    assert_capacity(&render(CompletedTool::plain(capped.map(Disclosed::without_evidence))));
}

#[test]
fn serialization_failures_are_integrity_errors_without_serializer_text() {
    struct Fails;
    impl serde::Serialize for Fails {
        fn serialize<S: serde::Serializer>(&self, _: S) -> std::result::Result<S::Ok, S::Error> {
            Err(serde::ser::Error::custom(PRIVATE))
        }
    }
    let error = response::value(Fails).unwrap_err();
    assert_eq!(serde_json::to_value(error).unwrap(), json!(DeliveryProblem::Integrity.error()));
}

#[test]
fn each_finding_selector_has_one_published_spelling() {
    for (name, field, alternate, required) in [
        ("finding", "id", "finding_id", true),
        ("export_finding", "finding_id", "id", true),
        ("verify", "finding_ids", "ids", false),
    ] {
        let schema = native_definitions(&culprit_portable_roster::builtin_roster())
            .into_iter()
            .find(|t| t.name == name)
            .unwrap()
            .input_schema;
        let properties = &schema["properties"];
        assert!(properties[field].is_object());
        assert!(properties.get(alternate).is_none());
        assert_eq!(schema["required"].as_array().unwrap().iter().any(|key| key == field), required);
        assert_eq!(schema["additionalProperties"], false);
    }
}

#[test]
fn finding_selectors_decode_only_their_published_fields() {
    let finding = args::<FindingArgs>(json!({"connection":"shop","id":"issue"})).unwrap();
    let export = args::<ExportFindingArgs>(json!({"connection":"shop","finding_id":"issue"})).unwrap();
    let verify = args::<VerifyArgs>(json!({"connection":"shop","finding_ids":["issue"]})).unwrap();
    assert_eq!(finding.id, "issue");
    assert_eq!(export.finding_id, "issue");
    assert_eq!(verify.finding_ids.unwrap(), ["issue"]);
    assert!(args::<VerifyArgs>(json!({"connection":"shop"})).unwrap().finding_ids.is_none());
    assert!(args::<VerifyArgs>(json!({"connection":"shop","ids":["issue"]})).is_err());
    assert!(args::<ExportFindingArgs>(json!({"connection":"shop","id":"issue"})).is_err());
    assert!(args::<FindingArgs>(json!({"connection":"shop","finding_id":"issue"})).is_err());
}

fn add_shop(server: &CulpritMcp) {
    server
        .ws
        .connections()
        .add(NewConnection {
            name: "shop".into(),
            input: "Server=localhost;Database=shop".into(),
            engine: Some(culprit_portable_roster::engine_ids::MSSQL),
            auth: Some(culprit_model::AuthKind::PASSWORD),
            ..Default::default()
        })
        .unwrap();
}

#[tokio::test]
async fn unredacted_export_requires_query_access_before_selecting_a_report() {
    let host = Host::new();
    let server = host.standard_server_with_warehouse();
    add_shop(&server);
    server.ws.set_agent_access("shop", AgentAccess::Stats).unwrap();
    let reply = server
        .handle(
            "contract",
            "export_finding",
            json!({"connection":"shop", "finding_id":"fixture", "redact":false}).as_object().unwrap().clone(),
        )
        .await;
    assert_eq!(body(&reply)["error"], json!(require_query_grant("shop", AgentAccess::Stats).unwrap_err()));
    host.assert_source_free();
}

#[tokio::test]
async fn saved_waits_projects_both_query_lists_and_rechecks_the_route() {
    let host = Host::new();
    let mut server = CulpritMcp::new(host.server.ws.clone(), Default::default());
    let name = "activity-demo";
    server
        .ws
        .connections()
        .add(NewConnection {
            name: name.into(),
            input: "postgres://reader@fixture.invalid:5433/culprit_yugabyte".into(),
            engine: Some(culprit_portable_roster::engine_ids::YUGABYTE),
            auth: Some(culprit_model::AuthKind::NONE),
            ..Default::default()
        })
        .unwrap();
    let mut saved: Report =
        serde_json::from_str(include_str!("../../../../fixtures/yugabyte-demo.report.json")).unwrap();
    // Both display previews end inside the literal. Its full text is available in the saved workload.
    let sql = format!("SELECT '{}' AS sample", "sample".repeat(40));
    let wait = culprit_core::WaitStat {
        category: "CPU".into(),
        wait_type: Some("CPU".into()),
        wait_ms: Some(75.0),
        tasks: None,
        mechanism: None,
    };
    saved.snapshot.waits = vec![culprit_core::WaitStat { wait_ms: Some(150.0), ..wait.clone() }];
    let query = &mut saved.snapshot.workload.as_mut().unwrap().queries[0];
    query.text.clone_from(&sql);
    query.waits = vec![wait];
    let id = query.id.clone();
    culprit_yugabyte_knowledge::evidence::scan::set_activity_history(
        &mut saved.snapshot,
        Some(culprit_model::waits::ActivityHistory {
            period: culprit_model::waits::ActivityPeriod {
                source: culprit_model::LocalizedText::engine("Fixture activity"),
                requested_start: "2026-10-24T05:00:00Z".into(),
                requested_end: "2026-10-24T06:00:00Z".into(),
                first_sample: None,
                last_sample: None,
                scope: culprit_model::workload::CounterScope::Node,
                nodes: vec![],
                observations: 1.0,
                weighted_observations: 2.0,
                partial: false,
                notes: vec![],
            },
            events: vec![culprit_model::waits::ActivityEvent {
                category: "CPU".into(),
                component: "YSQL".into(),
                wait_event: "OnCpu_Active".into(),
                query_id: Some(id.clone()),
                node: None,
                observations: 1.0,
                weighted_observations: 2.0,
            }],
        }),
    )
    .unwrap();
    culprit_workspace::reports::save_for_connection(&server.ws, name, &saved).unwrap();
    let path = server.ws.reports().directory(name).unwrap().join(format!("{}.json", saved.snapshot.id));
    let original_bytes = std::fs::read(&path).unwrap();
    let args = json!({"connection": name, "report_id": saved.snapshot.id}).as_object().unwrap().clone();

    server.ws.set_agent_access(name, AgentAccess::Query).unwrap();
    let reply = server.handle("contract", "waits", args.clone()).await;
    let mut expected = body(&reply);
    assert_ne!(reply.is_error, Some(true), "{expected}");
    assert_eq!(expected["waits"]["activity"]["period"]["source"]["text"], "Fixture activity");
    let recorded = &mut expected["waits"]["categories"][0]["queries"][0];
    assert_eq!(recorded["id"], id);
    assert_eq!(recorded["wait_ms"].as_f64(), Some(75.0));
    assert_eq!(recorded["text"], sql.chars().take(160).collect::<String>());
    recorded["text"] = json!("SELECT '?' AS sample");
    let activity = &mut expected["waits"]["activity"]["categories"][0]["queries"][0];
    assert_eq!(activity["id"], id);
    assert_eq!(activity["weighted_observations"].as_f64(), Some(2.0));
    assert_eq!(activity["text"], sql.chars().take(160).collect::<String>());
    activity["text"] = json!("SELECT '?' AS sample");

    server.ws.set_agent_access(name, AgentAccess::Stats).unwrap();
    let reply = server.handle("contract", "waits", args.clone()).await;
    assert_ne!(reply.is_error, Some(true), "{}", body(&reply));
    assert_eq!(body(&reply), expected, "only query text should differ across grants");

    server.ws.set_agent_access(name, AgentAccess::Query).unwrap();
    let workspace = server.ws.clone();
    server.saved_report_probe = Some(std::sync::Arc::new(move || {
        workspace.set_agent_access(name, AgentAccess::Off).unwrap();
    }));
    let revoked = server.handle("contract", "waits", args.clone()).await;
    assert_eq!(revoked.is_error, Some(true));
    assert_eq!(body(&revoked)["error"], json!(hidden_connection(name)));
    assert_eq!(body(&revoked), body(&server.handle("contract", "waits", args).await));
    assert_eq!(std::fs::read(path).unwrap(), original_bytes);
    host.assert_source_free();
}

fn save_postgres_waits(host: &Host, report: &Report) -> (CulpritMcp, JsonObject) {
    let server = CulpritMcp::new(host.server.ws.clone(), Default::default());
    let name = "saved-waits";
    server
        .ws
        .connections()
        .add(NewConnection {
            name: name.into(),
            input: "postgres://reader@fixture.invalid:55432/demo".into(),
            engine: Some(culprit_portable_roster::engine_ids::POSTGRES),
            auth: Some(culprit_model::AuthKind::NONE),
            ..Default::default()
        })
        .unwrap();
    server.ws.set_agent_access(name, AgentAccess::Stats).unwrap();
    let args = json!({"connection": name, "report_id": report.snapshot.id}).as_object().unwrap().clone();
    culprit_workspace::reports::save_for_connection(&server.ws, name, report).unwrap();
    (server, args)
}

#[tokio::test]
async fn saved_waits_publishes_measured_waits_with_unavailable_jobs() {
    let host = Host::new();
    let mut report = culprit_workspace::fixture_admission::recorded::saved_waits_with_unavailable_jobs();
    let (server, args) = save_postgres_waits(&host, &report);
    let reply = server.handle("contract", "waits", args.clone()).await;
    let available_waits = body(&reply);
    assert_ne!(reply.is_error, Some(true), "{available_waits}");
    let wait = &available_waits["waits"]["categories"][0];
    assert_eq!(wait["top_wait"], "data file reads and writes");
    let original_ms = report.snapshot.waits[0].wait_ms.unwrap();
    assert!((wait["wait_ms"].as_f64().unwrap() - original_ms).abs() < 0.001);
    let jobs = &available_waits["job_section"];
    assert_eq!(jobs["header"]["status"], "unavailable");
    assert_eq!(jobs["header"]["unavailable_reasons"][0]["message"]["text"], culprit_model::t!("view.jobs.invalid"));
    assert!(jobs["header"]["observed_rows"].is_null());
    assert_eq!(jobs["rows"], json!([]));

    report.snapshot.set_jobs_fact(None).unwrap();
    culprit_workspace::reports::save_for_connection(&server.ws, "saved-waits", &report).unwrap();
    let source_only = server.handle("contract", "waits", args).await;
    assert_ne!(source_only.is_error, Some(true), "{}", body(&source_only));
    assert_eq!(body(&source_only), available_waits);
    host.assert_source_free();
}

#[tokio::test]
async fn saved_waits_rechecks_grant_and_route_after_projection() {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };

    for revoke_grant in [true, false] {
        let host = Host::new();
        let report = culprit_workspace::fixture_admission::recorded::saved_waits_with_unavailable_jobs();
        let (mut server, args) = save_postgres_waits(&host, &report);
        let connection = args["connection"].as_str().unwrap();
        let visible = server.handle("contract", "waits", args.clone()).await;
        assert_ne!(visible.is_error, Some(true), "{}", body(&visible));
        assert_eq!(body(&visible)["waits"]["categories"][0]["top_wait"], "data file reads and writes");

        let entered = Arc::new(AtomicBool::new(false));
        let observe = entered.clone();
        let workspace = server.ws.clone();
        let name = connection.to_owned();
        server.saved_report_probe = Some(Arc::new(move || {
            assert!(!observe.swap(true, Ordering::SeqCst));
            if revoke_grant {
                workspace.set_agent_access(&name, AgentAccess::Off).unwrap();
            } else {
                workspace.connections().set_environment(&name, culprit_model::Environment::Production).unwrap();
            }
        }));
        let refused = server.handle("contract", "waits", args.clone()).await;
        assert!(entered.load(Ordering::SeqCst), "the report was projected");
        assert_eq!(refused.is_error, Some(true));
        assert_eq!(body(&refused)["error"], json!(hidden_connection(connection)));

        server.saved_report_probe = None;
        server.ws.set_agent_access(connection, AgentAccess::Off).unwrap();
        let hidden = server.handle("contract", "waits", args).await;
        assert_eq!(body(&refused), body(&hidden));
        host.assert_source_free();
    }
}

/// Culprit wrote this statement itself, and it has no value of a customer in it.
#[tokio::test]
async fn a_dashboard_tile_shows_the_sql_that_culprit_wrote_with_every_access() {
    let host = Host::new();
    let server = CulpritMcp::new(host.server.ws.clone(), Default::default());
    add_shop(&server);
    let saved: Report =
        serde_json::from_str(include_str!("../../../../fixtures/mssql-demo-staging.report.json")).unwrap();
    culprit_workspace::reports::save_for_connection(&server.ws, "shop", &saved).unwrap();
    let args = json!({"connection": "shop", "live": false}).as_object().unwrap().clone();

    let expected = json!("ALTER DATABASE CURRENT SET QUERY_STORE = ON (OPERATION_MODE = READ_WRITE);");
    for access in [AgentAccess::Query, AgentAccess::Stats] {
        server.ws.set_agent_access("shop", access).unwrap();
        let reply = server.handle("contract", "dashboard", args.clone()).await;
        assert_ne!(reply.is_error, Some(true), "{}", body(&reply));
        let reply = body(&reply);
        let tile = reply["tiles"].as_array().unwrap().iter().find(|tile| tile["key"] == "statistics").unwrap();
        assert_eq!(tile["items"][0]["kind"], "capability");
        assert_eq!(tile["items"][0]["id"], "query-store");
        assert_eq!(tile["status"], "bad");
        assert_eq!(tile.get("fix_sql"), Some(&expected));
    }
    host.assert_source_free();
}

async fn marked_reply(server: &CulpritMcp, tool: ToolId, arguments: Value) -> Value {
    let name = tool.name();
    let reply = server.handle("contract", name, arguments.as_object().unwrap().clone()).await;
    assert_eq!(disclosure_probe::violation(&serde_json::to_string(&reply).unwrap()), None, "{name}");
    let result = body(&reply);
    assert_ne!(reply.is_error, Some(true), "{name}: {result}");
    assert!(!result.is_null(), "{name}");
    let entry = server.ws.audit_log(1).unwrap().pop().unwrap();
    assert_eq!(entry.tool, name);
    assert_eq!(entry.outcome, AuditOutcome::Ok, "{name}");
    assert_eq!(disclosure_probe::violation(&serde_json::to_string(&entry).unwrap()), None, "{name} audit");
    result
}

#[tokio::test]
async fn supplied_event_tool_withholds_native_context_and_statement_values() {
    let host = Host::new();
    let result =
        marked_reply(&host.server, ToolId::NativeEvents, json!({"xml": disclosure_event::marked_event_xml()})).await;
    assert!(result["native_events"]["timeline"].as_array().is_some_and(|events| !events.is_empty()));
    host.assert_source_free();
}

fn save_marked_report(server: &CulpritMcp, engine: &culprit_model::EngineId) -> Report {
    let (snapshot, planted) = disclosure_snapshot::with_passwords(&disclosure_snapshot::marked_snapshot(engine));
    assert!(!planted.is_empty(), "{}", engine.as_str());
    save_scan(server, snapshot)
}

/// Saves the connection "shop", which an agent may read.
fn save_connection(server: &CulpritMcp, engine: &culprit_model::EngineId) {
    use culprit_model::AuthKind;
    use culprit_portable_roster::engine_ids;
    let (input, auth) = if engine == &engine_ids::SQLITE {
        ("sqlite:///offline/fixture.sqlite".to_owned(), AuthKind::NONE)
    } else {
        (format!("{}://reader@fixture.invalid/shop", engine.as_str()), AuthKind::PASSWORD)
    };
    server
        .ws
        .connections()
        .add(NewConnection {
            name: "shop".into(),
            input: input.into(),
            engine: Some(engine.clone()),
            auth: Some(auth),
            ..Default::default()
        })
        .unwrap();
    server.ws.set_agent_access("shop", AgentAccess::Stats).unwrap();
}

fn save_scan(server: &CulpritMcp, mut snapshot: culprit_core::SnapshotDraft) -> Report {
    let engine = &snapshot.server.engine.clone();
    save_connection(server, engine);
    snapshot.connection = "shop".into();
    let roster = server.roster();
    let owner = roster.require(engine).unwrap();
    let report = culprit_core::analysis::analyze_admitted(snapshot, &[], roster, owner).unwrap();
    culprit_workspace::reports::save_for_connection(&server.ws, "shop", &report).unwrap();
    report
}

/// Tools the two tests below can't ask, with the reason. Every other tool must be asked.
const NOT_FROM_A_SCAN: &[(ToolId, &str)] = &[
    (ToolId::Mark, "writes a mark"),
    (ToolId::CloudMetrics, "reads the cloud account"),
    (ToolId::Explain, "reads the database now"),
    (ToolId::Live, "reads the database now"),
    (ToolId::Blocking, "reads the database now"),
    (ToolId::Deadlocks, "reads the database now"),
    (ToolId::QueryProgress, "reads the database now"),
    (ToolId::RunQuery, "reads the database now, and needs a person's approval"),
    (ToolId::LastActualPlan, "a measured run, not a scan"),
    (ToolId::Window, "reads the warehouse"),
    (ToolId::Artifacts, "reads the warehouse"),
    (ToolId::Incident, "reads the warehouse"),
    (ToolId::Resources, "reads the warehouse"),
    (ToolId::FleetAttention, "reads the warehouse"),
    (ToolId::WarehousePlanInsights, "reads the warehouse"),
    (ToolId::WarehousePlanCompare, "reads the warehouse"),
    (ToolId::LocalCapture, "reads a captured file"),
    (ToolId::NativeEvents, "reads the events it is sent"),
    (ToolId::NativeEventsXel, "reads the events it is sent"),
];

/// Tools that open the database's provider, so they are asked with one that returns the marked scan.
const WITH_A_PROVIDER: [ToolId; 6] =
    [ToolId::Scan, ToolId::Verify, ToolId::QueryPlan, ToolId::PlanInsights, ToolId::WhatChanged, ToolId::Events];

#[tokio::test]
async fn saved_tool_outputs_are_checked_with_admitted_reports_from_every_engine() {
    let mut exports = 0;
    let mut asked = std::collections::BTreeSet::new();
    for engine in disclosure_snapshot::engines() {
        let host = Host::new();
        let server = host.standard_server_with_warehouse();
        let report = save_marked_report(&server, &engine);
        let query = &report.snapshot.workload.as_ref().unwrap().queries[0];
        assert!(query.text.starts_with(&disclosure_probe::planted_sql()));
        let connection = json!({"connection":"shop"});
        let table = report.snapshot.tables.first().map(|table| table.qualified());
        for (tool, arguments) in [
            (ToolId::Schema, json!({"connection":"shop", "table":table})),
            (ToolId::ListConnections, json!({})),
            (ToolId::Dashboard, json!({"connection":"shop","live":false})),
            (ToolId::TopQueries, connection.clone()),
            (ToolId::Waits, json!({"connection":"shop", "report_id": report.snapshot.id})),
            (ToolId::Query, json!({"connection":"shop", "query_id":query.id})),
            (ToolId::Schema, connection.clone()),
            (ToolId::IndexAdvice, connection.clone()),
            (ToolId::Drift, json!({"a":"shop","b":"shop"})),
            (
                ToolId::LintSql,
                json!({"connection":"shop","sql":format!("ALTER TABLE orders ADD COLUMN token varchar(80) NOT NULL DEFAULT '{}'", disclosure_probe::VALUE)}),
            ),
        ] {
            marked_reply(&server, tool, arguments).await;
            asked.insert(tool.name());
        }
        let findings = marked_reply(&server, ToolId::Findings, connection).await;
        asked.insert(ToolId::Findings.name());
        if let Some(id) = findings["findings"][0]["id"].as_str() {
            marked_reply(&server, ToolId::Finding, json!({"connection":"shop","id":id})).await;
            let file = marked_reply(
                &server,
                ToolId::ExportFinding,
                json!({"connection":"shop", "finding_id":id, "redact":true}),
            )
            .await;
            assert_eq!(file["redacted"], true);
            assert!(file["markdown"].as_str().is_some_and(|body| !body.trim().is_empty()));
            exports += 1;
            asked.extend([ToolId::Finding.name(), ToolId::ExportFinding.name()]);
        }
        host.assert_source_free();
    }
    assert!(
        exports * 2 >= disclosure_snapshot::engines().len(),
        "too few reports reached the single-finding publisher"
    );
    let excused = NOT_FROM_A_SCAN.iter().map(|(tool, _)| tool.name()).chain(WITH_A_PROVIDER.map(ToolId::name));
    for name in excused {
        assert!(asked.insert(name), "{name} is asked, so it needs no reason");
    }
    assert_eq!(asked, ToolId::ALL.iter().map(|tool| tool.name()).collect(), "every tool is asked or says why not");
}

/// Answers every scan with the marked one, and every estimate with the first plan in it.
struct MarkedScan {
    engine: culprit_model::Engine,
    snapshot: std::sync::Arc<culprit_core::SnapshotDraft>,
}

#[async_trait::async_trait]
impl culprit_workspace::ScanSource for MarkedScan {
    fn engine(&self) -> culprit_model::Engine {
        self.engine
    }
    fn source_shutdown(&self) -> culprit_protocol::SourceShutdown {
        culprit_protocol::SourceShutdown::Quiescent
    }
    async fn probe(&self) -> Result<culprit_model::ServerInfo> {
        unreachable!("a scan does not probe")
    }
    async fn acquire(&self, _: &str, _: &SnapshotOptions) -> Result<culprit_core::SnapshotAcquisition> {
        culprit_core::SnapshotAcquisition::from_snapshot((*self.snapshot).clone())
    }
}

impl culprit_workspace::ProviderReads for MarkedScan {}

#[async_trait::async_trait]
impl culprit_workspace::QuerySession for MarkedScan {
    async fn explain(
        &self,
        _: &str,
        _: culprit_model::interactive::ExplainMode,
    ) -> Result<culprit_portable_roster::BuiltinPlan> {
        Ok(self.snapshot.queries().iter().find_map(|query| query.plan.clone()).unwrap())
    }
    async fn live(&self) -> Result<culprit_core::LiveState> {
        unreachable!("a scan does not read live sessions")
    }
    async fn run(&self, _: &str, _: usize) -> Result<culprit_model::interactive::ResultSet> {
        unreachable!("a scan runs no statement of an agent")
    }
}

impl culprit_workspace::Provider for MarkedScan {}

/// A server whose database answers every scan with `snapshot`, which is also its saved report.
fn server_with_scan(host: &Host, mut snapshot: culprit_core::SnapshotDraft) -> (CulpritMcp, Report) {
    snapshot.connection = "shop".into();
    let scanned = std::sync::Arc::new(snapshot.clone());
    let server = server_with_provider(host, &snapshot.server.engine, move |engine| MarkedScan {
        engine,
        snapshot: scanned.clone(),
    });
    let report = save_scan(&server, snapshot);
    (server, report)
}

fn server_with_provider<P: culprit_workspace::Provider + 'static>(
    host: &Host,
    engine: &culprit_model::EngineId,
    provider: impl Fn(culprit_model::Engine) -> P + Send + Sync + 'static,
) -> CulpritMcp {
    use culprit_workspace::{ProviderConstructionPolicy, ProviderRegistration};
    let roster = std::sync::Arc::new(culprit_portable_roster::builtin_roster());
    let owner = roster.require(engine).unwrap();
    let registration = ProviderRegistration::new(
        engine.clone(),
        std::sync::Arc::new(move |_, _| Ok(Box::new(provider(owner)))),
        ProviderConstructionPolicy::DeferredNativeWork,
        Vec::new(),
    )
    .unwrap();
    let ws = host.reopen(roster).with_provider(engine.clone(), registration).unwrap();
    CulpritMcp::new(std::sync::Arc::new(ws), Default::default())
}

/// Its server answers for the sessions only once somebody asks it to stop.
struct EndsWhenAsked {
    engine: culprit_model::Engine,
    asked: std::sync::Arc<tokio::sync::Notify>,
    confirmed: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

#[async_trait::async_trait]
impl culprit_workspace::ScanSource for EndsWhenAsked {
    fn engine(&self) -> culprit_model::Engine {
        self.engine
    }
    fn source_shutdown(&self) -> culprit_protocol::SourceShutdown {
        culprit_protocol::SourceShutdown::Quiescent
    }
    async fn probe(&self) -> Result<culprit_model::ServerInfo> {
        unreachable!("the sessions need no probe")
    }
    async fn acquire(&self, _: &str, _: &SnapshotOptions) -> Result<culprit_core::SnapshotAcquisition> {
        unreachable!("nobody asks for a scan")
    }
}

impl culprit_workspace::ProviderReads for EndsWhenAsked {}

#[async_trait::async_trait]
impl culprit_workspace::QuerySession for EndsWhenAsked {
    async fn explain(
        &self,
        _: &str,
        _: culprit_model::interactive::ExplainMode,
    ) -> Result<culprit_portable_roster::BuiltinPlan> {
        unreachable!("nobody asks for a plan")
    }
    async fn live(&self) -> Result<culprit_core::LiveState> {
        let unanswered = culprit_workspace::Unanswered::begin();
        self.asked.notify_one();
        unanswered.stop_asked().await;
        tokio::task::yield_now().await;
        self.confirmed.store(true, std::sync::atomic::Ordering::SeqCst);
        Err(culprit_model::error_detail::CollectionStop::Cancelled.error())
    }
    async fn run(&self, _: &str, _: usize) -> Result<culprit_model::interactive::ResultSet> {
        unreachable!("nobody runs a statement")
    }
}

impl culprit_workspace::Provider for EndsWhenAsked {}

/// An agent gives up more often than a person. Dropping the read would leave a connection of which nobody can say whether
/// its server still works for it.
#[tokio::test]
async fn an_agent_that_cancels_a_read_waits_until_the_server_has_ended_it() {
    let host = Host::new();
    let asked = std::sync::Arc::new(tokio::sync::Notify::new());
    let confirmed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (begun, ended) = (asked.clone(), confirmed.clone());
    let engine = &disclosure_snapshot::engines()[0];
    let server = server_with_provider(&host, engine, move |engine| EndsWhenAsked {
        engine,
        asked: begun.clone(),
        confirmed: ended.clone(),
    });
    save_connection(&server, engine);
    let input = json!({"connection":"shop"}).as_object().unwrap().clone();
    let cancelled = server.handle_cancellable("contract", ToolId::Live.name(), input, asked.notified()).await;
    assert!(confirmed.load(std::sync::atomic::Ordering::SeqCst), "{}", body(&cancelled));
    assert_eq!(body(&cancelled)["error"]["detail"]["collection-stopped"], "cancelled");
}

/// `scan` and `verify` publish what the provider just returned, with IDs that the other tools accept.
#[tokio::test]
async fn a_new_scan_from_every_engine_withholds_what_a_saved_one_does() {
    let mut asked = std::collections::BTreeSet::new();
    for engine in disclosure_snapshot::engines() {
        let host = Host::new();
        let (server, report) = server_with_scan(
            &host,
            disclosure_snapshot::with_passwords(&disclosure_snapshot::marked_snapshot(&engine)).0,
        );
        let abilities = server.roster().require(&engine).unwrap().spec().abilities();
        let connection = json!({"connection":"shop"});
        let scan = marked_reply(&server, ToolId::Scan, connection.clone()).await;
        let findings = scan["findings"].as_array().unwrap();
        assert!(!findings.is_empty(), "{}", engine.as_str());
        for finding in findings {
            marked_reply(&server, ToolId::Finding, json!({"connection":"shop","id":finding["id"]})).await;
        }
        let planned = report.snapshot.queries().iter().find(|query| query.plan.is_some());
        let planned = planned.map(|query| json!({"connection":"shop", "query_id":query.id}));
        for (tool, arguments) in [
            (ToolId::Verify, Some(connection.clone())),
            (ToolId::QueryPlan, planned.clone()),
            (ToolId::PlanInsights, planned),
            (ToolId::WhatChanged, abilities.periods.then(|| connection.clone())),
            (ToolId::Events, Some(connection)),
        ] {
            if let Some(arguments) = arguments {
                marked_reply(&server, tool, arguments).await;
                asked.insert(tool.name());
            }
        }
        asked.insert(ToolId::Scan.name());
    }
    assert_eq!(asked, WITH_A_PROVIDER.iter().map(|tool| tool.name()).collect());
}

/// Query access to a database covers what its own engine wrote. A plan of another engine in the same scan stays masked,
/// and so does what the findings say about it.
#[tokio::test]
async fn query_access_to_a_scan_withholds_a_plan_of_another_engine() {
    let mut leaks = Vec::new();
    for engine in disclosure_snapshot::engines() {
        let host = Host::new();
        let (server, report) = server_with_scan(&host, foreign_plan::snapshot_with_a_foreign_plan(&engine));
        server.ws.set_agent_access("shop", AgentAccess::Query).unwrap();
        let query = &report.snapshot.queries()[0];
        assert_ne!(query.plan.as_ref().unwrap().engine, engine);
        let connection = json!({"connection":"shop"});
        let about_the_query = json!({"connection":"shop", "query_id":query.id});
        let table = report.snapshot.tables.first().map(|table| table.qualified());
        let mut asked = vec![
            (ToolId::TopQueries, connection.clone()),
            (ToolId::Query, about_the_query.clone()),
            (ToolId::QueryPlan, about_the_query.clone()),
            (ToolId::PlanInsights, about_the_query),
            (ToolId::Findings, connection.clone()),
            (ToolId::Schema, json!({"connection":"shop", "table":table})),
            (ToolId::IndexAdvice, connection.clone()),
            (ToolId::Waits, json!({"connection":"shop", "report_id":report.snapshot.id})),
            (ToolId::Dashboard, json!({"connection":"shop", "live":false})),
            (ToolId::Drift, json!({"a":"shop", "b":"shop"})),
            (ToolId::LintSql, json!({"connection":"shop", "sql":"ALTER TABLE orders ADD COLUMN note varchar(80)"})),
        ];
        for finding in &report.findings {
            asked.push((ToolId::Finding, json!({"connection":"shop", "id":finding.id})));
            asked.push((ToolId::ExportFinding, json!({"connection":"shop", "finding_id":finding.id, "redact":false})));
        }
        // A new scan replaces the saved one, so what is asked by ID comes first.
        asked.extend([ToolId::Scan, ToolId::Verify, ToolId::Events].map(|tool| (tool, connection.clone())));
        if server.roster().require(&engine).unwrap().spec().abilities().periods {
            asked.push((ToolId::WhatChanged, connection));
        }
        for (tool, arguments) in asked {
            let name = tool.name();
            let reply = server.handle("contract", name, arguments.as_object().unwrap().clone()).await;
            // A plan is only opened by its own engine's connection.
            let refused = matches!(tool, ToolId::QueryPlan | ToolId::PlanInsights);
            assert_eq!(reply.is_error == Some(true), refused, "{}: {name}: {}", engine.as_str(), body(&reply));
            if let Some(leak) = disclosure_probe::violation(&serde_json::to_string(&reply).unwrap()) {
                leaks.push(format!("{}: {name}: {leak}", engine.as_str()));
            }
        }
    }
    leaks.dedup();
    assert!(leaks.is_empty(), "{} leaks:\n{}", leaks.len(), leaks.join("\n"));
}

#[tokio::test]
async fn saved_tools_publish_the_same_evidence_after_query_access_is_removed() {
    let host = Host::new();
    let server = host.standard_server_with_warehouse();
    add_shop(&server);
    let mut report: Report = serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.report.json")).unwrap();
    const CANARY: &str = "fixture_disclosure_value";
    let query = &mut report.snapshot.workload.as_mut().unwrap().queries[0];
    query.text = format!(
        "SELECT * FROM orders WHERE token = '{CANARY}' AND enabled = TRUE AND tag = '{}'",
        disclosure_probe::VALUE
    );
    query.parameters = Some(format!("@p nvarchar(40) = N'{CANARY}'"));
    let query_id = query.id.clone();
    let table = {
        let column = &mut report.snapshot.columns[0];
        column.default = Some(format!("'{CANARY}'"));
        format!("{}.{}", column.schema, column.table)
    };
    culprit_workspace::reports::save(&server.ws.reports().directory("shop").unwrap(), &report).unwrap();

    let saved = server.ws.reports().latest("shop", Default::default()).unwrap().unwrap();
    let finding_id = saved.findings.iter().filter(|f| f.check == "missing-index").nth(1).unwrap().id.clone();
    let tools = [
        ("findings", json!({"connection":"shop", "limit":100})),
        ("finding", json!({"connection":"shop", "id":finding_id})),
        ("query", json!({"connection":"shop", "query_id":query_id})),
        ("schema", json!({"connection":"shop", "table":table})),
        ("export_finding", json!({"connection":"shop", "finding_id":finding_id, "redact":true})),
    ];
    let mut query_grant = Vec::new();
    server.ws.set_agent_access("shop", AgentAccess::Query).unwrap();
    for (name, args) in &tools {
        let reply = server.handle("contract", name, args.as_object().unwrap().clone()).await;
        assert_ne!(reply.is_error, Some(true), "{name}: {}", body(&reply));
        query_grant.push(body(&reply));
    }
    server.ws.set_agent_access("shop", AgentAccess::Stats).unwrap();
    for ((name, args), full) in tools.iter().zip(query_grant) {
        let reply = server.handle("contract", name, args.as_object().unwrap().clone()).await;
        assert_ne!(reply.is_error, Some(true), "{name}: {}", body(&reply));
        assert_eq!(disclosure_probe::violation(&serde_json::to_string(&reply).unwrap()), None, "{name}");
        let limited = body(&reply);
        assert!(!limited.to_string().contains(CANARY), "{name}: {limited}");
        match *name {
            "findings" => {
                let originals = full["findings"].as_array().unwrap();
                let published = limited["findings"].as_array().unwrap();
                assert_eq!(originals.len(), saved.findings.len());
                assert_eq!(published.len(), originals.len());
                let shared = culprit_workspace::presentation::disclosure::report(
                    &culprit_workspace::resolve_report(&saved, server.roster()).unwrap(),
                )
                .unwrap();
                for (public, shared) in published.iter().zip(&shared.findings) {
                    assert_eq!(public["title"], shared.title, "an agent reads what a shared report says");
                }
                for ((raw, public), finding) in originals.iter().zip(published).zip(&saved.findings) {
                    assert_eq!(raw["id"], finding.id.as_str());
                    for key in ["id", "severity", "confidence", "category"] {
                        assert_eq!(public[key], raw[key]);
                    }
                }
                let titles = |reply: &Value| {
                    let findings = reply["findings"].as_array().unwrap().iter();
                    findings.map(|finding| finding["title"].as_str().unwrap().to_owned()).collect::<Vec<_>>()
                };
                assert_eq!(titles(&full), titles(&limited), "no title of this scan holds a private value");
            }
            "finding" => {
                let (full, limited) = (&full["finding"], &limited["finding"]);
                assert_ne!(limited["title"], "…");
                assert_eq!(full["id"], finding_id.as_str());
                for key in ["id", "severity", "confidence", "actionability", "category"] {
                    assert_eq!(limited[key], full[key]);
                }
            }
            "query" => {
                assert!(full["query"]["text"].as_str().unwrap().contains(CANARY));
                assert!(!limited["query"]["text"].as_str().unwrap().contains("TRUE"));
                for key in ["id", "executions", "total_time_ms", "costs", "cost"] {
                    assert_eq!(limited["query"][key], full["query"][key]);
                }
            }
            "schema" => {
                assert!(full.to_string().contains(CANARY));
                assert_eq!(limited["table"], full["table"]);
                assert_eq!(limited["columns"].as_array().unwrap().len(), full["columns"].as_array().unwrap().len());
            }
            "export_finding" => {
                fn unstamped(text: &str) -> String {
                    let mut out = text.to_string();
                    let mut from = 0;
                    while let Some(at) = out[from..].find("Exported from Culprit on ").map(|at| at + from) {
                        let start = at + "Exported from Culprit on ".len();
                        let Some(end) = out[start..].find(" UTC").map(|end| end + start) else { break };
                        out.replace_range(start..end, "<when>");
                        from = start;
                    }
                    out
                }
                assert_eq!(limited["redacted"], full["redacted"]);
                assert_eq!(limited.as_object().unwrap().len(), full.as_object().unwrap().len());
                let markdown = limited["markdown"].as_str().unwrap();
                let full_markdown = full["markdown"].as_str().unwrap();
                assert_eq!(unstamped(markdown), unstamped(full_markdown));
                assert!(markdown.contains(finding_id.as_str()));
            }
            _ => unreachable!(),
        }
    }
    host.assert_source_free();
}

/// The arguments that name a saved connection.
const CONNECTION_FIELDS: [&str; 3] = ["connection", "a", "b"];

/// Puts another connection in the place of "shop" right after the tool selected it. The tool must select each connection
/// it is asked for once, and then answer as if there were none.
async fn assert_replacement_is_never_opened(
    host: &Host,
    tool: &str,
    arguments: Value,
    prepare_replacement: impl Fn(&culprit_workspace::Workspace) + Send + Sync + 'static,
) {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    let args = arguments.as_object().unwrap().clone();
    let named = CONNECTION_FIELDS.into_iter().filter(|field| args.contains_key(*field)).count();
    let mut server = CulpritMcp::new(host.server.ws.clone(), Default::default())
        .with_local_captures(local_captures::tests::refused_reader());
    let missing = server.handle("contract", tool, args.clone()).await;
    assert_eq!(body(&missing), json!({"error": hidden_connection("shop")}), "{tool}");
    add_shop(&server);
    server.ws.set_agent_access("shop", AgentAccess::Stats).unwrap();
    let selected = Arc::new(AtomicUsize::new(0));
    let calls = selected.clone();
    let ws = server.ws.clone();
    let original = ws.connections().get("shop").unwrap();
    server.after_agent_route_selected = Some(Arc::new(move || {
        if calls.fetch_add(1, Ordering::SeqCst) > 0 {
            return;
        }
        ws.connections()
            .replace(NewConnection {
                name: "shop".into(),
                input: "Server=replacement.invalid;Database=culprit_demo".into(),
                // SQL Server does not admit a connection with no sign-in method.
                auth: Some(culprit_model::AuthKind::PASSWORD),
                ..Default::default()
            })
            .unwrap();
        ws.set_agent_access("shop", AgentAccess::Off).unwrap();
        prepare_replacement(&ws);
    }));
    let stale = server.handle("contract", tool, args).await;
    assert_eq!(body(&stale), body(&missing), "{tool}");
    assert_eq!(stale.is_error, missing.is_error);
    assert_eq!(selected.load(Ordering::SeqCst), named, "{tool}");
    assert_ne!(server.ws.connections().get("shop").unwrap().host, original.host);
    host.assert_source_free();
}

#[tokio::test]
async fn dashboard_does_not_open_the_replacement_with_a_saved_report() {
    let host = Host::new();
    assert_replacement_is_never_opened(&host, "dashboard", json!({"connection":"shop", "live":true}), |ws| {
        let report: Report = serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.report.json")).unwrap();
        let directory = ws.reports().directory("shop").unwrap();
        // Seed the replacement's report outside the running tool's effect scope.
        std::thread::spawn(move || culprit_workspace::reports::save(&directory, &report).unwrap()).join().unwrap();
        assert!(ws.reports().latest("shop", Default::default()).unwrap().is_some());
    })
    .await;
    let workspace = &host.server.ws;
    assert_eq!(workspace.agent_access("shop").unwrap(), AgentAccess::Off);
    workspace.execution().dashboard("shop", None, true).await.unwrap();
    assert_eq!(host.factory_calls(), 1);
}

/// Tools that take no saved connection, so nobody can put another one in its place. Every other tool must be asked.
const WITHOUT_A_CONNECTION: &[(ToolId, &str)] = &[
    (ToolId::ListConnections, "lists them all"),
    (ToolId::Window, "reads the warehouse"),
    (ToolId::Artifacts, "reads the warehouse"),
    (ToolId::Incident, "reads the warehouse"),
    (ToolId::Resources, "reads the warehouse"),
    (ToolId::FleetAttention, "reads the warehouse"),
    (ToolId::WarehousePlanInsights, "reads the warehouse"),
    (ToolId::WarehousePlanCompare, "reads the warehouse"),
    (ToolId::NativeEvents, "reads the events it is sent"),
    (ToolId::NativeEventsXel, "reads the events it is sent"),
];

#[tokio::test]
async fn no_tool_opens_a_connection_that_replaced_the_selected_one() {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    #[derive(Default)]
    struct CloudCalls(AtomicUsize);

    #[async_trait::async_trait]
    impl culprit_cloud::MetricsProvider for CloudCalls {
        fn name(&self) -> &str {
            "route-probe"
        }
        fn recognizes(&self, _: &culprit_cloud::CloudConnection) -> bool {
            true
        }
        async fn resolve(&self, _: &culprit_cloud::CloudConnection) -> Result<Value> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Err(Error::internal("fixture attempted a cloud lookup"))
        }
        async fn read(&self, _: &Value, _: f64, _: f64) -> Result<culprit_model::cloud::CloudSignals> {
            unreachable!("resolution must succeed before a cloud read")
        }
    }

    let mut asked = std::collections::BTreeSet::new();
    for tool in definitions(crate::ToolMode::Standard, true, true, &culprit_portable_roster::builtin_roster()) {
        let name = tool.name.as_ref();
        let accepts = |field: &str| tool.input_schema.get("properties").is_some_and(|all| all.get(field).is_some());
        if WITHOUT_A_CONNECTION.iter().any(|(excused, _)| excused.name() == name) {
            assert!(!CONNECTION_FIELDS.into_iter().any(accepts), "{name} takes a connection, so it must be asked");
            continue;
        }
        let mut arguments = valid_arguments(&tool, &Host::new());
        for field in CONNECTION_FIELDS {
            arguments.entry(field).and_modify(|connection| *connection = json!("shop"));
        }
        let mut requests = vec![arguments.clone()];
        if accepts("now") {
            // Without it the tool answers from a saved scan.
            arguments.insert("now".into(), json!(true));
            requests.push(arguments);
        }
        for arguments in requests {
            let cloud = Arc::new(CloudCalls::default());
            let host = Host::new_with_metrics(Some(cloud.clone()));
            assert_replacement_is_never_opened(&host, name, Value::Object(arguments), |_| {}).await;
            assert_eq!(cloud.0.load(Ordering::SeqCst), 0, "{name}");
        }
        asked.insert(name.to_owned());
    }
    asked.extend(WITHOUT_A_CONNECTION.iter().map(|(tool, _)| tool.name().to_owned()));
    assert_eq!(asked, ToolId::ALL.iter().map(|tool| tool.name().to_owned()).collect());
}

#[tokio::test]
async fn excessive_sql_and_hypothetical_indexes_are_refused_before_any_connection_receipt() {
    use culprit_model::sql::lexer::{MAX_SQL_BYTES, MAX_SQL_STATEMENTS};

    let host = Host::new();
    let server = host.standard_server_with_warehouse();
    let sql = format!("{PRIVATE}{}", " ".repeat(MAX_SQL_BYTES - PRIVATE.len() + 1));
    for name in ["plan_insights", "explain", "lint_sql", "run_query"] {
        assert_private_refusal(&server, name, json!({"connection": "absent", "sql": sql})).await;
    }
    let large_index = "x".repeat(MAX_SQL_BYTES / 2);
    for indexes in [vec![large_index.clone(), large_index], vec![PRIVATE.to_owned(); MAX_SQL_STATEMENTS + 1]] {
        assert_private_refusal(
            &server,
            "explain",
            json!({"connection":"absent", "sql":"SELECT 1", "with_indexes": indexes}),
        )
        .await;
    }
    let ddl = "CREATE INDEX ix ON t (k)";
    let exact = " ".repeat(MAX_SQL_BYTES - ddl.len());
    let control = json!({"connection":"absent", "sql":exact, "with_indexes":[ddl]});
    let (input, _audit) = CallArguments::new(control.as_object().unwrap().clone(), true);
    assert!(input.prepare::<ExplainArgs, _>(Ok).is_ok());
}

#[tokio::test]
async fn malformed_arguments_precede_connection_lookup_and_authorization() {
    let host = Host::new();
    let server = host.standard_server_with_warehouse();
    add_shop(&server);
    for access in [AgentAccess::Stats, AgentAccess::Off] {
        server.ws.set_agent_access("shop", access).unwrap();
        for connection in ["shop", "absent"] {
            for (name, mut input) in [
                ("plan_insights", json!({"query_id":"42", "sql":format!("SELECT '{PRIVATE}'")})),
                ("plan_insights", json!({"plan_id":PRIVATE, "sql":"SELECT 1"})),
                ("waits", json!({"now":true,"window":PRIVATE})),
                ("events", json!({"since":PRIVATE})),
                ("mark", json!({"at":"3000-01-01T00:00:00Z","text":PRIVATE})),
                ("mark", json!({"text":PRIVATE.repeat(20)})),
            ] {
                input["connection"] = json!(connection);
                assert_private_refusal(&server, name, input).await;
            }
        }
    }
    for bad in [format!("{PRIVATE}/bad"), PRIVATE.repeat(3200)] {
        for (name, input) in [
            ("live", json!({"connection":bad})),
            ("drift", json!({"a":"missing","b":bad})),
            ("drift", json!({"a":bad,"b":"shop"})),
        ] {
            assert_private_refusal(&server, name, input).await;
        }
    }
}

async fn assert_private_refusal(server: &CulpritMcp, name: &str, input: Value) {
    let result = server.handle("contract", name, input.as_object().unwrap().clone()).await;
    assert_eq!(body(&result)["error"]["code"], "invalid_input", "{name}");
    assert!(!serde_json::to_string(&result).unwrap().contains(PRIVATE), "{name}");
    let row = server.ws.audit_log(1).unwrap().pop().unwrap();
    assert!(row.connection.is_none() && row.sql.is_none() && row.with_indexes.is_none(), "{name}");
    assert!(!serde_json::to_string(&row).unwrap().contains(PRIVATE), "{name}");
}

#[tokio::test]
async fn ready_cancellation_precedes_mark_and_capture_work_and_receipt() {
    let host = Host::new();
    let server = host.standard_server_with_warehouse().with_local_captures(local_captures::tests::refused_reader());
    add_shop(&server);
    for (name, input) in [
        ("mark", json!({"connection":"shop","text":PRIVATE})),
        (
            LOCAL_CAPTURE_TOOL,
            json!({"connection":"shop","observation_id":"a".repeat(32),"analysis":"page_server_reads"}),
        ),
    ] {
        let reply = server.handle_cancellable("contract", name, input.as_object().unwrap().clone(), async {}).await;
        assert!(server.ws.timeline().marks("shop").unwrap().is_empty());
        assert_eq!(body(&reply)["error"]["detail"]["collection-stopped"], "cancelled", "{name}");
        assert!(server.ws.audit_log(1).unwrap()[0].connection.is_none(), "{name}");
    }
}

async fn with_saturated_pool(name: &str, future: impl std::future::Future<Output = CallToolResult>) -> CallToolResult {
    tokio::pin!(future);
    let started = std::time::Instant::now();
    while started.elapsed() < Duration::from_secs(8) {
        tokio::select! { biased; reply = &mut future => return reply, _ = tokio::task::yield_now() => () }
        tokio::time::advance(culprit_model::limits::QUERY_TIMEOUT + Duration::from_secs(1)).await;
    }
    panic!("{name} did not settle with both workers occupied");
}

#[derive(Default)]
struct TwoWorkerReads {
    blocking: culprit_workspace::BlockingPool,
    first_complete: tokio::sync::Notify,
    next: tokio::sync::Notify,
}

impl culprit_workspace::LocalCaptureReader for TwoWorkerReads {
    fn timeout(&self) -> Duration {
        Duration::from_secs(900)
    }
    fn analyze<'a>(&'a self, _: culprit_workspace::LocalCaptureRequest<'a>) -> culprit_workspace::LocalCaptureTask<'a> {
        Box::pin(async move {
            self.blocking.run(|| Ok(())).await?;
            self.first_complete.notify_one();
            self.next.notified().await;
            self.blocking.run(|| Err(DeliveryProblem::Integrity.error())).await
        })
    }
}

#[tokio::test]
async fn round_three_worker_refusals_precede_receipts() {
    let host = Host::new();
    let server = host.standard_server_with_warehouse();
    add_shop(&server);
    // The test reader takes an original observation ID. Stats accepts only a scoped token.
    server.ws.set_agent_access("shop", AgentAccess::Query).unwrap();
    let reader = std::sync::Arc::new(TwoWorkerReads { blocking: server.blocking.clone(), ..Default::default() });
    let nested_server = server.clone().with_local_captures(reader.clone());
    let args = json!({"connection":"shop","analysis":"page_server_reads","observation_id":"a".repeat(32)});
    let mut nested = Box::pin(nested_server.handle("nested", LOCAL_CAPTURE_TOOL, args.as_object().unwrap().clone()));
    tokio::select! { result = &mut nested => panic!("second read not released: {result:?}"), _ = reader.first_complete.notified() => () }
    let mut workers = Vec::new();
    for _ in 0..2 {
        let (entered, started) = tokio::sync::oneshot::channel();
        let (release, wait) = std::sync::mpsc::channel::<()>();
        let task = tokio::spawn(server.blocking.run(move || {
            entered.send(()).unwrap();
            let _ = wait.recv();
            Ok(())
        }));
        started.await.unwrap();
        workers.push((release, task));
    }
    tokio::time::pause();
    reader.next.notify_one();
    let reply = with_saturated_pool(LOCAL_CAPTURE_TOOL, nested).await;
    assert_eq!(body(&reply)["error"]["message"], culprit_model::t!("engine.operation.busy"));
    let rows = server.ws.audit_log(2).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].connection.as_deref(), Some("shop"), "the first real worker already released the receipt");
    server.ws.set_agent_access("shop", AgentAccess::Stats).unwrap();
    let mut refused = std::collections::BTreeSet::new();
    for tool in definitions(crate::ToolMode::Standard, true, true, &culprit_portable_roster::builtin_roster()) {
        let server = host.standard_server_with_warehouse().with_local_captures(local_captures::tests::refused_reader());
        let name = tool.name.as_ref();
        let mut args = valid_arguments(&tool, &host);
        for key in ["connection", "a", "b"] {
            if let Some(name) = args.get_mut(key) {
                *name = json!("shop");
            }
        }
        let reply = with_saturated_pool(name, server.handle("pool", name, args)).await;
        let row = server.ws.audit_log(1).unwrap().pop().unwrap();
        assert_eq!(row.tool, name);
        assert_eq!(row.client, "pool");
        if body(&reply).to_string().contains(&culprit_model::t!("engine.operation.busy")) {
            refused.insert(name.to_owned());
            assert!(row.connection.is_none() && row.sql.is_none() && row.with_indexes.is_none(), "{name}");
        }
    }
    for name in ["dashboard", "query_plan", "last_actual_plan", "plan_insights", "verify", "waits"] {
        assert!(refused.contains(name), "{name} must exercise actual worker refusal");
    }
    for connection in ["missing", "shop"] {
        server.ws.set_agent_access("shop", AgentAccess::Off).unwrap();
        for name in ["dashboard", "query_plan", "last_actual_plan", "plan_insights", "verify"] {
            let mut args = json!({"connection":connection});
            if matches!(name, "query_plan" | "plan_insights" | "last_actual_plan") {
                args["query_id"] = json!("q");
            }
            let reply =
                with_saturated_pool(name, server.handle("hidden", name, args.as_object().unwrap().clone())).await;
            assert_eq!(body(&reply)["error"]["code"], "not_found", "{name}");
            let row = server.ws.audit_log(1).unwrap().pop().unwrap();
            assert_eq!(row.connection.as_deref(), Some(connection));
            assert!(row.sql.is_none() && row.with_indexes.is_none());
        }
    }
    for (release, task) in workers {
        drop(release);
        task.await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn warehouse_optional_fields_and_supported_engines_are_advertised() {
    let roster = culprit_portable_roster::builtin_roster();
    for tool in [resources::definition(), fleet::definition(&roster), windows::definition()] {
        let required = tool.input_schema.get("required").and_then(Value::as_array).cloned().unwrap_or_default();
        for optional in ["after", "window", "engine", "sort"] {
            assert!(!required.contains(&json!(optional)), "{} {optional}", tool.name);
        }
    }
    let fleet = fleet::definition(&roster);
    assert_eq!(
        fleet.input_schema["properties"]["engine"]["anyOf"][1]["enum"],
        json!(["mssql", "postgres", "yugabyte", "mysql", "sqlite", "clickhouse"]),
    );
    let narrow = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
    let narrowed = fleet::definition(&narrow);
    assert_eq!(narrowed.input_schema["properties"]["engine"]["anyOf"][1]["enum"], json!(["postgres"]));
    let host = Host::new();
    let mut server = host.standard_server_with_warehouse();
    server.completed_result = Some(|| Ok(json!({"admitted":true})));
    for engine in roster.engines().map(|engine| engine.id()) {
        let args = json!({"engine":engine}).as_object().unwrap().clone();
        assert_eq!(body(&server.handle("contract", FLEET_ATTENTION_TOOL, args).await), json!({"admitted":true}));
    }
}

#[tokio::test]
async fn dialect_checks_only_admit_sql_for_the_actual_visible_engine() {
    let host = Host::new();
    let server = host.standard_server_with_warehouse();
    add_shop(&server);
    for access in [AgentAccess::Stats, AgentAccess::Off] {
        server.ws.set_agent_access("shop", access).unwrap();
        for connection in ["shop", "missing"] {
            for (name, fields) in [
                ("plan_insights", json!({"sql":format!("SELECT 1; SELECT '{PRIVATE}'")})),
                ("explain", json!({"sql":"SELECT 1","with_indexes":[format!("SELECT '{PRIVATE}'")]})),
                ("run_query", json!({"sql":format!("SELECT 1; SELECT '{PRIVATE}'")})),
                ("query_progress", json!({"session":PRIVATE})),
            ] {
                let mut input = fields;
                input["connection"] = json!(connection);
                let reply = server.handle("contract", name, input.as_object().unwrap().clone()).await;
                let visible = access != AgentAccess::Off && connection == "shop";
                assert_eq!(body(&reply)["error"]["code"], if visible { "invalid_input" } else { "not_found" });
                let row = server.ws.audit_log(1).unwrap().pop().unwrap();
                assert_eq!(row.connection.as_deref(), Some(connection));
                assert!(row.sql.is_none() && row.with_indexes.is_none(), "{name}");
                assert!(!serde_json::to_string(&row).unwrap().contains(PRIVATE));
                assert!(!serde_json::to_string(&reply).unwrap().contains(PRIVATE));
            }
        }
    }
}

#[tokio::test]
async fn admitted_sql_requires_the_key_before_approval_or_provider_work() {
    let host = Host::unprovisioned();
    let server = host.standard_server_with_warehouse();
    add_shop(&server);
    server.ws.set_agent_access("shop", AgentAccess::Query).unwrap();

    for tool in ["explain", "plan_insights", "run_query"] {
        let args = json!({"connection":"shop", "sql":format!("SELECT '{PRIVATE}'")});
        let reply = server.handle("contract", tool, args.as_object().unwrap().clone()).await;
        assert_eq!(reply.is_error, Some(true), "{tool}");
        let error = &body(&reply)["error"];
        assert_eq!(error["code"], "permission_denied", "{tool}");
        assert_eq!(error["message"], culprit_model::t!("engine.secrets.redaction_key_unavailable"), "{tool}");
        let row = server.ws.audit_log(1).unwrap().pop().unwrap();
        assert_eq!(row.outcome, AuditOutcome::Denied);
        assert_eq!(row.tool, tool);
        assert_eq!(row.connection.as_deref(), Some("shop"));
        assert_eq!(row.message.as_deref(), Some("permission_denied: engine.secrets.redaction_key_unavailable"));
        assert!(row.sql.is_none() && row.sql_len.is_none() && row.sql_fingerprint.is_none());
        assert!(row.with_indexes.is_none());
        assert!(!serde_json::to_string(&row).unwrap().contains(PRIVATE));
        assert!(!serde_json::to_string(&reply).unwrap().contains(PRIVATE));
    }
    assert!(server.ws.pending_approvals().unwrap().is_empty());
    host.assert_source_free();
}

#[tokio::test]
async fn excluded_visible_sql_never_reaches_dialect_validation_or_audit_statement() {
    use std::sync::Arc;

    let host = Host::new();
    let full = host.standard_server_with_warehouse();
    add_shop(&full);
    let args = json!({"connection":"shop","sql":"SELECT 1; SELECT 2"}).as_object().unwrap().clone();
    let roster =
        Arc::new(culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap());
    let ws = host.reopen(roster);
    let restricted = CulpritMcp::new(Arc::new(ws), crate::Options::default());
    let invalid = full.handle("contract", "explain", args.clone()).await;
    assert_ne!(body(&invalid)["error"]["hint"], "mssql");
    let excluded = restricted.handle("contract", "explain", args.clone()).await;
    assert_eq!(body(&excluded)["error"]["hint"], "mssql");
    assert!(restricted.ws.audit_log(1).unwrap()[0].sql.is_none());

    let valid = json!({"connection":"shop","sql":"SELECT 1"}).as_object().unwrap().clone();
    let excluded = restricted.handle("contract", "explain", valid).await;
    assert_eq!(body(&excluded)["error"]["hint"], "mssql");
    assert!(restricted.ws.audit_log(1).unwrap()[0].sql.is_none());

    full.ws.set_agent_access("shop", AgentAccess::Off).unwrap();
    let hidden = restricted.handle("contract", "explain", args).await;
    assert_eq!(body(&hidden)["error"], json!(hidden_connection("shop")));
    assert!(restricted.ws.audit_log(1).unwrap()[0].sql.is_none());
    host.assert_source_free();
}

#[tokio::test]
async fn session_and_connection_replies_admit_owners_after_grants() {
    use std::sync::Arc;

    let host = Host::new();
    let full_server = host.standard_server_with_warehouse();
    let full = &full_server.ws;
    full.connections()
        .add(NewConnection {
            name: "shop".into(),
            input: "postgres://reader@database.invalid/orders".into(),
            ..Default::default()
        })
        .unwrap();
    full.set_agent_access("shop", AgentAccess::Query).unwrap();

    let args = json!({"connection":"shop","session":"invalid session"}).as_object().unwrap().clone();
    let legacy = arguments::wrong("session", culprit_model::t!("mcp.error.argument.session")).into_error();
    let reply = full_server.handle("contract", "query_progress", args.clone()).await;
    assert_eq!(body(&reply)["error"], json!(legacy));

    // Less access changes nothing: the engine can't have such a session, so nothing is read to look for it.
    full.set_agent_access("shop", AgentAccess::Stats).unwrap();
    let reply = full_server.handle("contract", "query_progress", args.clone()).await;
    assert_eq!(body(&reply)["error"], json!(legacy));
    host.assert_source_free();

    let excluded = Arc::new(host.reopen(Arc::new(
        culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap(),
    )));
    let server = CulpritMcp::new(excluded, crate::Options::default());
    let malformed = json!({"connection":"shop","session":42}).as_object().unwrap().clone();
    let legacy = full_server.handle("contract", "query_progress", malformed.clone()).await;
    let restricted = server.handle("contract", "query_progress", malformed).await;
    assert_eq!(body(&restricted), body(&legacy));
    let reply = server.handle("contract", "query_progress", args.clone()).await;
    let error = body(&reply)["error"].clone();
    assert_eq!(error["message"], "Can't tell which database engine this is");
    assert_eq!(error["hint"], "postgres");
    assert_eq!(
        server.list_connections(&server.ws.agent_connection_snapshot().unwrap()).unwrap_err().hint.as_deref(),
        Some("postgres")
    );

    full.set_agent_access("shop", AgentAccess::Off).unwrap();
    let denied = server.handle("contract", "query_progress", args).await;
    assert_eq!(body(&denied)["error"], json!(hidden_connection("shop")));
    assert_eq!(
        *server.list_connections(&server.ws.agent_connection_snapshot().unwrap()).unwrap(),
        json!({"connections":[]})
    );
}

#[test]
fn embedding_hosts_can_trace_the_unvalidated_peer_request() {
    let args = json!({"extra":PRIVATE}).as_object().unwrap().clone();
    let request = rmcp::model::CallToolRequestParams::new("live").with_arguments(args);
    assert!(format!("{request:?}").contains(PRIVATE));
}

#[tokio::test]
async fn progress_never_reopens_a_replacement_after_grant_selection() {
    use culprit_model::{AuthKind, Environment};
    use culprit_workspace::{ProviderConstructionPolicy, ProviderRegistration, store::Store};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    let host = Host::new();
    let alias = "shop";
    host.server
        .ws
        .connections()
        .add(NewConnection {
            name: alias.into(),
            input: "postgres://reader@original.invalid/shop".into(),
            environment: Environment::Development,
            ..Default::default()
        })
        .unwrap();
    let store = Store::new(host.server.ws.paths());
    let original = store.get(alias).unwrap();
    let mut replacement = original.clone();
    replacement.id = "replacement".into();
    replacement.engine = culprit_portable_roster::engine_ids::MSSQL;
    replacement.host = "replacement.invalid".into();
    replacement.auth = AuthKind::PASSWORD;
    replacement.agent = Some(AgentAccess::Off);

    let mut outcomes = Vec::new();
    for roster in [
        culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap(),
        culprit_portable_roster::builtin_roster(),
    ] {
        store.put(alias, original.clone()).unwrap();
        let opens = Arc::new(AtomicUsize::new(0));
        let counted = opens.clone();
        let mut ws = host.reopen(Arc::new(roster));
        let replacement_engine = &replacement.engine;
        if ws.roster().resolve(replacement_engine).is_ok() {
            let provider = ProviderRegistration::new(
                replacement_engine.clone(),
                Arc::new(move |_, _| {
                    counted.fetch_add(1, Ordering::SeqCst);
                    Err(Error::internal("replacement provider selected"))
                }),
                ProviderConstructionPolicy::DeferredNativeWork,
                Vec::new(),
            )
            .unwrap();
            ws = ws.with_provider(replacement_engine.clone(), provider).unwrap();
        }
        let server = CulpritMcp::new(Arc::new(ws), crate::Options::default());
        let connections = server.ws.agent_connection_snapshot().unwrap();
        let grant = server.start_agent_read(&connections, alias).unwrap();
        store.put(alias, replacement.clone()).unwrap();

        let error = grant.probe_progress("42").await.unwrap_err();
        outcomes.push((error.code, error.hint, opens.load(Ordering::SeqCst)));
        let tool = server
            .handle(
                "contract",
                "query_progress",
                json!({"connection":alias,"session":"42"}).as_object().unwrap().clone(),
            )
            .await;
        assert_eq!(body(&tool)["error"], json!(hidden_connection(alias)));
        assert_eq!(opens.load(Ordering::SeqCst), outcomes.last().unwrap().2);
    }
    let missing = (culprit_model::error::ErrorCode::NotFound, hidden_connection(alias).hint, 0);
    assert_eq!(outcomes, [missing.clone(), missing]);
    host.assert_source_free();
}

#[test]
fn progress_without_a_plan_rejects_an_excluded_typed_context_before_projection() {
    use culprit_core::{QueryProgress, telemetry};
    use culprit_protocol::activity::SessionProgressContext;
    use std::sync::Arc;

    let host = Host::new();
    let ws = host.reopen(Arc::new(
        culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap(),
    ));
    let server = CulpritMcp::new(Arc::new(ws), crate::Options::default());
    let census: telemetry::ActivityCensusRead = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/session-census.native.json"
    )))
    .unwrap();
    let context = census.source.activity_read_context().unwrap();
    let database = context.target.database().unwrap().database.clone();
    let observed_at = context.observed_until.clone();
    let mut progress =
        QueryProgress::unobserved("42", culprit_portable_roster::engine_ids::POSTGRES, observed_at.clone());
    progress.session_context = Some(Box::new(SessionProgressContext {
        source: census.source.source,
        context,
        database,
        observed_at,
        session: "42".into(),
    }));
    let result = culprit_workspace::admit_progress_reply(
        server.roster(),
        culprit_portable_roster::engine_ids::POSTGRES,
        &progress,
    );
    host.assert_source_free();
    let error = result.unwrap_err();
    assert_eq!(error.message, "Can't tell which database engine this is");
    assert_eq!(error.hint.as_deref(), Some("mssql"));
    let full = host.standard_server_with_warehouse();
    let error = culprit_workspace::admit_progress_reply(
        full.roster(),
        culprit_portable_roster::engine_ids::POSTGRES,
        &progress,
    )
    .unwrap_err();
    assert_eq!(error.message, culprit_model::t!("collection.invalid_source"));
    assert!(error.hint.is_none());
}

#[tokio::test]
async fn a_long_list_of_connections_is_shortened_and_says_how_many_there_are() {
    let host = Host::new();
    let server = host.standard_server_with_warehouse();
    let mut added = 0u32;
    loop {
        added += 1;
        server
            .ws
            .connections()
            .add(NewConnection {
                name: format!("shop{added:04}"),
                input: "Server=localhost;Database=shop".into(),
                engine: Some(culprit_portable_roster::engine_ids::MSSQL),
                auth: Some(culprit_model::AuthKind::PASSWORD),
                ..Default::default()
            })
            .unwrap();
        // To list them all takes a while, and the list may be somewhat too long.
        if !added.is_multiple_of(64) {
            continue;
        }
        let published = server.list_connections(&server.ws.agent_connection_snapshot().unwrap()).unwrap();
        if published.to_string().len() > response::MAX_OUTPUT_BYTES {
            break;
        }
        assert!(added < 4_000, "redacted connection rows stayed under the output cap");
    }
    let result = server.handle("contract", "list_connections", JsonObject::new()).await;
    assert_ne!(result.is_error, Some(true));
    assert!(serde_json::to_vec(&result).unwrap().len() <= response::MAX_OUTPUT_BYTES);
    let listed = body(&result);
    let shown = listed["connections"].as_array().unwrap().len();
    assert!(shown > added as usize / 2 && shown < added as usize, "{shown} of {added}");
    assert_eq!(listed["connections_total"], added);
}

#[tokio::test]
async fn audit_io_failure_preserves_the_tool_response() {
    let host = Host::new();
    let server = host.standard_server_with_warehouse();
    std::fs::create_dir_all(server.ws.paths().data.join("audit.jsonl")).unwrap();
    let reply = server.handle("contract", "list_connections", JsonObject::new()).await;
    assert_eq!(body(&reply), json!({"connections":[]}));
}

#[tokio::test]
async fn non_null_selectors_and_windows_match_the_advertised_alternatives() {
    let host = Host::new();
    let server = host.standard_server_with_warehouse();
    for tool in native_definitions(&culprit_portable_roster::builtin_roster()) {
        let Some(properties) = tool.input_schema.get("properties") else { continue };
        if properties.get("window_days").is_some() {
            assert_eq!(
                tool.input_schema["allOf"],
                json!([{"not":{"allOf":[non_null("window"),non_null("window_days")]}}]),
                "{}",
                tool.name
            );
            for (window, days, valid) in
                [(json!("2d"), json!(2), false), (Value::Null, json!(2), true), (json!("2d"), Value::Null, true)]
            {
                let mut input = valid_arguments(&tool, &host);
                input.insert("window".into(), window);
                input.insert("window_days".into(), days);
                let reply = server.handle("contract", &tool.name, input).await;
                assert_eq!(
                    body(&reply)["error"]["code"],
                    if valid { "not_found" } else { "invalid_input" },
                    "{}",
                    tool.name
                );
            }
        }
        if tool.name == "plan_insights" {
            assert_eq!(tool.input_schema["oneOf"], json!([non_null("query_id"), non_null("sql")]));
            assert_eq!(tool.input_schema["if"], non_null("plan_id"));
            assert_eq!(tool.input_schema["then"], non_null("query_id"));
            for (query, sql, plan, valid) in [
                (json!("q"), Value::Null, json!("p"), true),
                (Value::Null, json!("SELECT 1"), Value::Null, true),
                (Value::Null, Value::Null, Value::Null, false),
                (json!("q"), json!("SELECT 1"), Value::Null, false),
                (Value::Null, json!("SELECT 1"), json!("p"), false),
            ] {
                let input = json!({"connection":"missing","query_id":query,"sql":sql,"plan_id":plan});
                let reply = server.handle("contract", &tool.name, input.as_object().unwrap().clone()).await;
                assert_eq!(body(&reply)["error"]["code"], if valid { "not_found" } else { "invalid_input" });
            }
        }
    }
}

#[tokio::test]
async fn opaque_tokens_are_described_and_tampered_arguments_never_reach_the_reader() {
    let host = Host::new();
    let mut server = host.standard_server_with_warehouse();
    server.completed_result = Some(|| Ok(json!({"admitted":true})));
    for tool in definitions(crate::ToolMode::Standard, true, true, &culprit_portable_roster::builtin_roster()) {
        let Some(properties) = tool.input_schema.get("properties") else { continue };
        for field in ["reference", "references", "plan_a", "plan_b", "continuation", "after"] {
            let Some(schema) = properties.get(field) else {
                continue;
            };
            assert!(
                schema["description"].as_str().is_some_and(|text| text.contains("unchanged")),
                "{} {field}",
                tool.name
            );
            let mut input = valid_arguments(&tool, &host);
            let mut token = input.get(field).cloned().unwrap_or(json!({}));
            if field == "references" {
                token[0]["manifest_sha256"] = json!(PRIVATE);
            } else if field == "reference" {
                // A valid digest with the wrong capture/stream binding passes type decoding.
                token["batch_id"] = json!(culprit_model::plan::digest(PRIVATE.as_bytes()));
            } else {
                token["manifest_sha256"] = json!(PRIVATE);
            }
            input.insert(field.into(), token);
            if field == "after" {
                input.insert("as_of".into(), json!("2020-01-02T00:00:00Z"));
            }
            let rejected = server.handle("contract", &tool.name, input).await;
            assert_eq!(rejected.is_error, Some(true), "{} {field}", tool.name);
            let row = server.ws.audit_log(1).unwrap().pop().unwrap();
            assert!(row.connection.is_none() && row.sql.is_none() && row.with_indexes.is_none());
            for marker in [PRIVATE.to_owned(), culprit_model::plan::digest(PRIVATE.as_bytes())] {
                assert!(!serde_json::to_string(&rejected).unwrap().contains(&marker));
                assert!(!serde_json::to_string(&row).unwrap().contains(&marker));
            }
        }
    }
}

#[tokio::test]
async fn paging_requires_an_explicit_cutoff_and_a_published_window_view() {
    let host = Host::new();
    let mut server = host.standard_server_with_warehouse();
    server.completed_result = Some(|| Ok(json!({"admitted":true})));
    let roster = culprit_portable_roster::builtin_roster();
    for tool in [resources::definition(), fleet::definition(&roster), windows::definition()] {
        let cursor = if tool.name == FLEET_ATTENTION_TOOL {
            json!({"selection_key":"a".repeat(64),"resource_id":"b".repeat(64)})
        } else {
            json!({"selection_key":"a".repeat(64),"position":{"resource_id":"b".repeat(64),"source_id":"c".repeat(64),"range_id":"d".repeat(64)}})
        };
        let mut args = valid_arguments(&tool, &host);
        args.insert("after".into(), cursor);
        assert!(server.handle("contract", &tool.name, args.clone()).await.is_error == Some(true));
        args.insert("as_of".into(), json!("2020-01-02T00:00:00Z"));
        assert_eq!(body(&server.handle("contract", &tool.name, args.clone()).await), json!({"admitted":true}));
        assert_eq!(tool.input_schema["if"], non_null("after"));
        if tool.name == WINDOW_TOOL {
            assert!(tool.input_schema["then"].get("allOf").is_some());
            args.insert("view".into(), json!("compatible-workload"));
            assert!(server.handle("contract", &tool.name, args).await.is_error == Some(true));
        } else {
            assert_eq!(tool.input_schema["then"], non_null("as_of"));
        }
    }
}

#[tokio::test]
async fn round_three_schema_shapes_precede_serde_coercions() {
    let host = Host::new();
    let selector = json!(host.selector());
    let position = json!({"resource_id":"b".repeat(64),"source_id":"c".repeat(64),"range_id":"d".repeat(64)});
    let mut accepted = Vec::new();
    for (name, fields) in [
        ("findings", json!({"connection":"shop","category":{"queries":null}})),
        (
            "incident",
            json!({"resource":[selector["namespace_id"],selector["database"]],"around":"2020-01-01T12:00:00Z"}),
        ),
        ("resources", json!({"window":["2020-01-01T00:00:00Z","2020-01-02T00:00:00Z"]})),
        ("resources", json!({"after":["a".repeat(64),position],"as_of":"2020-01-02T00:00:00Z"})),
    ] {
        let mut server = host.standard_server_with_warehouse();
        server.completed_result = Some(|| Ok(json!("admitted")));
        let reply = server.handle("contract", name, fields.as_object().unwrap().clone()).await;
        if body(&reply)["error"]["code"] != "invalid_input" {
            accepted.push(format!("{name}: {fields}"));
        } else {
            assert!(server.ws.audit_log(1).unwrap()[0].connection.is_none());
        }
    }
    assert!(accepted.is_empty(), "{accepted:?}");
}

#[tokio::test]
async fn saved_tools_refuse_a_same_engine_replacement_after_the_grant() {
    use culprit_workspace::{reports, store::Store};

    let mut replies = Vec::new();
    for tool in ["findings", "mark"] {
        let host = Host::new();
        let mut server = host.standard_server_with_warehouse();
        add_shop(&server);
        let original_id = Store::new(server.ws.paths()).get("shop").unwrap().id;
        let mut replacement = Store::new(server.ws.paths()).get("shop").unwrap();
        replacement.id = "replacement".into();
        replacement.agent = Some(AgentAccess::Off);
        let replacement_path = server.ws.paths().reports_dir(&replacement.id);
        let original_path = server.ws.paths().reports_dir(&original_id);
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/mssql-demo.report.json");
        let report = server.ws.reports().analyze_file(&fixture).unwrap();
        reports::save(&replacement_path, &report).unwrap();

        let workspace = server.ws.clone();
        let replace = move || Store::new(workspace.paths()).put("shop", replacement.clone()).unwrap();
        if tool == "mark" {
            server.mark_probe = Some(std::sync::Arc::new(move |after_write| {
                if !after_write {
                    replace();
                }
            }));
        } else {
            server.saved_report_probe = Some(std::sync::Arc::new(replace));
        }
        let args =
            if tool == "mark" { json!({"connection":"shop","text":"deploy"}) } else { json!({"connection":"shop"}) };
        let result = server.handle("contract", tool, args.as_object().unwrap().clone()).await;
        replies.push((
            body(&result)["error"].clone(),
            culprit_workspace::marks::list(&original_path).unwrap().len(),
            culprit_workspace::marks::list(&replacement_path).unwrap().len(),
        ));
        host.assert_source_free();
    }
    let hidden = json!(hidden_connection("shop"));
    assert_eq!(replies, [(hidden.clone(), 0, 0), (hidden, 0, 0)]);
}

#[tokio::test]
async fn by_name_waits_never_publish_after_the_native_call_replaces_the_alias() {
    use culprit_core::{LiveState, WaitSample};
    use culprit_model::{
        ServerInfo,
        interactive::{ExplainMode, ResultSet},
    };
    use culprit_portable_roster::BuiltinPlan as Plan;
    use culprit_workspace::{Provider, ProviderConstructionPolicy, ProviderReads, ProviderRegistration, store::Store};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    struct WaitReader {
        store: Store,
        calls: Arc<AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl culprit_workspace::ScanSource for WaitReader {
        fn engine(&self) -> culprit_model::Engine {
            culprit_portable_roster::builtin_roster().require(&(culprit_portable_roster::engine_ids::MSSQL)).unwrap()
        }
        fn source_shutdown(&self) -> culprit_protocol::SourceShutdown {
            culprit_protocol::SourceShutdown::Quiescent
        }
        async fn probe(&self) -> Result<ServerInfo> {
            unreachable!()
        }
        async fn acquire(&self, _: &str, _: &SnapshotOptions) -> Result<culprit_core::SnapshotAcquisition> {
            unreachable!()
        }
    }

    #[async_trait::async_trait]
    impl ProviderReads for WaitReader {
        async fn wait_sample(&self, _: u32) -> Result<WaitSample> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let mut row = self.store.get("shop")?;
            row.id = "replacement".into();
            row.agent = Some(AgentAccess::Off);
            self.store.put("shop", row)?;
            Ok(WaitSample {
                engine: culprit_portable_roster::engine_ids::MSSQL,
                taken_at: "2026-01-01T00:00:00Z".into(),
                seconds: 1.0,
                method: culprit_model::i18n::ReportText::display_only("native sample marker"),
                total_ms: 0.0,
                categories: vec![],
                signals: vec![],
                active_sessions: None,
                notes: vec![],
            })
        }
    }

    #[async_trait::async_trait]
    impl culprit_workspace::QuerySession for WaitReader {
        async fn explain(&self, _: &str, _: ExplainMode) -> Result<Plan> {
            unreachable!()
        }
        async fn live(&self) -> Result<LiveState> {
            unreachable!()
        }
        async fn run(&self, _: &str, _: usize) -> Result<ResultSet> {
            unreachable!()
        }
    }

    impl Provider for WaitReader {}

    let host = Host::new();
    add_shop(&host.server);
    let directory = host.server.ws.paths().config.clone();
    let calls = Arc::new(AtomicUsize::new(0));
    let factory_calls = calls.clone();
    let store_path = directory.clone();
    let ws = host
        .reopen(Arc::new(culprit_portable_roster::builtin_roster()))
        .with_provider(
            culprit_portable_roster::engine_ids::MSSQL,
            ProviderRegistration::new(
                culprit_portable_roster::engine_ids::MSSQL,
                Arc::new(move |_, _| {
                    Ok(Box::new(WaitReader {
                        store: Store::new(&culprit_workspace::store::Paths {
                            config: store_path.clone(),
                            data: store_path.clone(),
                        }),
                        calls: factory_calls.clone(),
                    }))
                }),
                ProviderConstructionPolicy::DeferredNativeWork,
                vec![],
            )
            .unwrap(),
        )
        .unwrap();
    let server = CulpritMcp::new(Arc::new(ws), Default::default());
    let args = json!({"connection":"shop","now":true,"seconds":1}).as_object().unwrap().clone();
    let reply = server.handle("contract", "waits", args).await;
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(body(&reply)["error"], json!(hidden_connection("shop")));
    assert!(!body(&reply).to_string().contains("native sample marker"));
}

#[tokio::test]
async fn tool_selection_uses_the_store_snapshot_that_passed_integrity() {
    let host = Host::new();
    let mut server = host.standard_server_with_warehouse();
    add_shop(&server);
    server.ws.set_agent_access("shop", AgentAccess::Off).unwrap();
    let workspace = server.ws.clone();
    server.after_store_snapshot = Some(std::sync::Arc::new(move || {
        workspace.set_agent_access("shop", AgentAccess::Stats).unwrap();
    }));
    let args = json!({"connection":"shop"}).as_object().unwrap().clone();
    let reply = server.handle("contract", "findings", args).await;
    assert_eq!(body(&reply)["error"], json!(hidden_connection("shop")));
    assert_eq!(server.ws.agent_access("shop").unwrap(), AgentAccess::Stats);
    host.assert_source_free();
}

#[tokio::test]
async fn revoked_snapshot_grants_hide_early_query_and_progress_policy_refusals() {
    for remove in [false, true] {
        for (tool, args) in [
            ("run_query", json!({"connection":"shop", "sql":"SELECT 1"})),
            ("query_progress", json!({"connection":"shop", "session":"invalid session"})),
        ] {
            let host = Host::new();
            let mut server = CulpritMcp::new(host.server.ws.clone(), Default::default());
            let args = args.as_object().unwrap().clone();
            let missing = server.handle("contract", tool, args.clone()).await;
            assert_eq!(body(&missing), json!({"error": hidden_connection("shop")}));
            add_shop(&server);
            server.ws.set_agent_access("shop", AgentAccess::Stats).unwrap();
            let visible = server.handle("contract", tool, args.clone()).await;
            assert_ne!(body(&visible), body(&missing));
            let ws = server.ws.clone();
            server.after_store_snapshot = Some(std::sync::Arc::new(move || {
                if remove {
                    ws.connections().remove("shop").unwrap().report_retirement.unwrap();
                } else {
                    ws.set_agent_access("shop", AgentAccess::Off).unwrap();
                }
            }));
            let revoked = server.handle("contract", tool, args).await;
            assert_eq!(serde_json::to_value(revoked).unwrap(), serde_json::to_value(missing).unwrap());
            host.assert_source_free();
        }
    }
}

#[tokio::test]
async fn scan_and_progress_publish_the_same_plain_refusal_for_late_store_damage() {
    use culprit_core::{LiveState, QueryProgress};
    use culprit_model::{
        ServerInfo,
        interactive::{ExplainMode, ResultSet},
    };
    use culprit_portable_roster::BuiltinPlan as Plan;
    use culprit_protocol::SourceShutdown;
    use culprit_workspace::{Provider, ProviderConstructionPolicy, ProviderReads, ProviderRegistration};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    struct StoreDamage {
        path: std::path::PathBuf,
        calls: Arc<AtomicUsize>,
        shutdown: SourceShutdown,
    }

    impl StoreDamage {
        fn damage(&self) -> Error {
            self.calls.fetch_add(1, Ordering::SeqCst);
            std::fs::write(&self.path, b"[private-parse-marker").unwrap();
            Error::internal("private-native-outcome")
        }
    }

    #[async_trait::async_trait]
    impl culprit_workspace::ScanSource for StoreDamage {
        fn engine(&self) -> culprit_model::Engine {
            culprit_portable_roster::builtin_roster().require(&(culprit_portable_roster::engine_ids::MSSQL)).unwrap()
        }
        fn source_shutdown(&self) -> SourceShutdown {
            self.shutdown
        }
        async fn probe(&self) -> Result<ServerInfo> {
            unreachable!()
        }
        async fn acquire(&self, _: &str, _: &SnapshotOptions) -> Result<culprit_core::SnapshotAcquisition> {
            Err(self.damage())
        }
    }

    #[async_trait::async_trait]
    impl ProviderReads for StoreDamage {
        async fn query_progress(&self, _: &str, _: bool) -> Result<QueryProgress> {
            Err(self.damage())
        }
    }

    #[async_trait::async_trait]
    impl culprit_workspace::QuerySession for StoreDamage {
        async fn explain(&self, _: &str, _: ExplainMode) -> Result<Plan> {
            unreachable!()
        }
        async fn live(&self) -> Result<LiveState> {
            unreachable!()
        }
        async fn run(&self, _: &str, _: usize) -> Result<ResultSet> {
            unreachable!()
        }
    }

    impl Provider for StoreDamage {}

    for (tool, shutdown) in [
        ("scan", SourceShutdown::Quiescent),
        ("scan", SourceShutdown::Unconfirmed),
        ("query_progress", SourceShutdown::Quiescent),
    ] {
        let host = Host::new();
        let path = host.server.ws.paths().connections_file();
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = calls.clone();
        let provider_path = path.clone();
        let ws = host
            .reopen(Arc::new(culprit_portable_roster::builtin_roster()))
            .with_provider(
                culprit_portable_roster::engine_ids::MSSQL,
                ProviderRegistration::new(
                    culprit_portable_roster::engine_ids::MSSQL,
                    Arc::new(move |_, _| {
                        Ok(Box::new(StoreDamage { path: provider_path.clone(), calls: counter.clone(), shutdown }))
                    }),
                    ProviderConstructionPolicy::DeferredNativeWork,
                    Vec::new(),
                )
                .unwrap(),
            )
            .unwrap();
        let mut server = CulpritMcp::new(Arc::new(ws), Default::default());
        add_shop(&server);
        server.ws.set_agent_access("shop", AgentAccess::Query).unwrap();
        let healthy = std::fs::read(&path).unwrap();
        let arguments =
            if tool == "scan" { json!({"connection":"shop"}) } else { json!({"connection":"shop","session":"41"}) };
        let args = arguments.as_object().unwrap().clone();
        std::fs::write(&path, b"[private-parse-marker").unwrap();
        let initial = server.handle("contract", tool, args.clone()).await;
        assert_eq!(body(&initial), json!({"error": crate::store_unavailable_error()}));
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        std::fs::write(&path, &healthy).unwrap();
        if tool == "query_progress" {
            let path = path.clone();
            server.before_progress_publication = Some(Arc::new(move || std::fs::write(&path, &healthy).unwrap()));
        }
        let late = server.handle("contract", tool, args).await;
        assert_eq!(calls.load(Ordering::SeqCst), 1, "{tool}");
        assert_eq!(serde_json::to_value(late).unwrap(), serde_json::to_value(initial).unwrap(), "{tool}");
    }
}

#[tokio::test]
async fn required_read_publication_reload_uses_the_same_refusal_as_initial_store_failure() {
    let host = Host::new();
    let mut server = host.standard_server_with_warehouse();
    add_shop(&server);
    let path = server.ws.paths().connections_file();
    let healthy = std::fs::read_to_string(&path).unwrap();
    let duplicate = format!("{healthy}\n{}", healthy.replace("[connections.shop]", "[connections.other]"));
    std::fs::write(&path, &duplicate).unwrap();
    let args = json!({"connection": "shop"}).as_object().unwrap().clone();
    let initial = server.handle("contract", "findings", args.clone()).await;
    std::fs::write(&path, healthy).unwrap();
    server.saved_report_probe = Some(std::sync::Arc::new(move || {
        std::fs::write(&path, &duplicate).unwrap();
    }));
    let publication = server.handle("contract", "findings", args).await;
    assert_eq!(publication.is_error, initial.is_error);
    assert_eq!(body(&publication), body(&initial));
    assert_eq!(body(&publication)["error"], json!(server.store_unavailable()));
    host.assert_source_free();
}

#[tokio::test]
async fn corrupt_store_does_not_disclose_a_path_or_publish_a_mark() {
    let host = Host::new();
    let mut server = host.standard_server_with_warehouse();
    add_shop(&server);
    server.ws.set_agent_access("shop", AgentAccess::Off).unwrap();
    let file = server.ws.paths().connections_file();
    let healthy = std::fs::read_to_string(&file).unwrap();
    let duplicate = format!("{healthy}\n{}", healthy.replace("[connections.shop]", "[connections.other]"));
    let empty = server.handle("contract", "list_connections", Default::default()).await;
    std::fs::write(&file, duplicate).unwrap();
    let refused = server.handle("contract", "list_connections", Default::default()).await;
    assert_eq!(body(&empty), json!({"connections": []}));
    assert_eq!(body(&refused)["error"], json!(server.store_unavailable()));

    std::fs::write(&file, healthy).unwrap();
    server.ws.set_agent_access("shop", AgentAccess::Stats).unwrap();
    let healthy = std::fs::read_to_string(&file).unwrap();
    let duplicate = format!("{healthy}\n{}", healthy.replace("[connections.shop]", "[connections.other]"));
    let report_dir = server.ws.reports().directory("shop").unwrap();
    server.mark_probe = Some(std::sync::Arc::new(move |after_write| {
        std::fs::write(&file, if after_write { &healthy } else { &duplicate }).unwrap();
    }));
    let args = json!({"connection":"shop","text":"deploy"}).as_object().unwrap().clone();
    let mark = server.handle("contract", "mark", args).await;
    assert_eq!(body(&mark)["error"], json!(server.store_unavailable()));
    assert!(culprit_workspace::marks::list(&report_dir).unwrap().is_empty());
}

#[tokio::test]
async fn round_three_mark_owner_settles_after_cancel_or_drop() {
    for committed in [false, true] {
        for drop_request in [false, true] {
            let host = Host::new();
            let mut server = host.standard_server_with_warehouse();
            add_shop(&server);
            let dir = server.ws.reports().directory("shop").unwrap();
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("marks.json.lock");
            culprit_admission::durable_fs::create_file(&path).unwrap();
            let lock = (!committed).then(|| culprit_admission::durable_fs::own_file(&path).ok().unwrap());
            let started = std::sync::Arc::new(tokio::sync::Notify::new());
            let finished = std::sync::Arc::new(tokio::sync::Notify::new());
            let (release, wait) = std::sync::mpsc::channel::<()>();
            let wait = std::sync::Mutex::new(wait);
            server.mark_probe = Some(std::sync::Arc::new({
                let started = started.clone();
                let finished = finished.clone();
                move |after_write| {
                    if committed == after_write {
                        started.notify_one();
                    }
                    if after_write {
                        if committed {
                            wait.lock().unwrap().recv_timeout(Duration::from_secs(5)).unwrap();
                        }
                        finished.notify_one();
                    }
                }
            }));
            let client = server.clone();
            let (cancel, cancelled) = tokio::sync::oneshot::channel::<()>();
            let request = tokio::spawn(async move {
                client
                    .handle_cancellable(
                        "contract",
                        "mark",
                        json!({"connection":"shop","text":"deploy"}).as_object().unwrap().clone(),
                        async {
                            let _ = cancelled.await;
                        },
                    )
                    .await
            });
            started.notified().await;
            if drop_request {
                request.abort();
            } else {
                cancel.send(()).unwrap();
            }
            tokio::task::yield_now().await;
            if committed {
                release.send(()).unwrap();
            }
            if drop_request {
                assert!(request.await.unwrap_err().is_cancelled());
            } else {
                let reply = request.await.unwrap();
                if committed {
                    assert_eq!(body(&reply)["text"], "deploy");
                } else {
                    assert_eq!(body(&reply)["error"]["detail"]["collection-stopped"], "cancelled");
                }
            }
            drop(lock);
            finished.notified().await;
            tokio::time::timeout(Duration::from_secs(3), async {
                while server.ws.audit_log(2).unwrap().is_empty() {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            let rows = server.ws.audit_log(2).unwrap();
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].outcome, if committed { AuditOutcome::Ok } else { AuditOutcome::Error });
            assert_eq!(server.ws.timeline().marks("shop").unwrap().len(), usize::from(committed));
        }
    }
}

fn with_advertised_field(tool: &Tool, host: &Host, key: &str) -> JsonObject {
    let mut args = valid_arguments(tool, host);
    if args.contains_key(key) {
        return args;
    }
    if tool.name == "waits" && key == "seconds" {
        args.insert("now".into(), json!(true));
    }
    let time = "2020-01-02T00:00:00Z";
    let digest = "a".repeat(64);
    let value = match key {
        "finding_id" | "id" => json!("finding"),
        "finding_ids" => json!(["finding"]),
        "sql" => {
            args.remove("query_id");
            json!("SELECT 1")
        }
        "with_indexes" => json!(["CREATE INDEX ix ON dbo.shop (id)"]),
        "window" if tool.input_schema["properties"].get("window_days").is_none() => {
            json!({"from":"2020-01-01T00:00:00Z","until":time})
        }
        "window" => json!("1h"),
        "window_days" | "limit" | "seconds" | "hours" | "since_hours" | "recent_hours" | "min_runs" | "page_rows"
        | "max_age_seconds" => json!(1),
        "category" => json!("queries"),
        "min_severity" => json!("high"),
        "by" => json!("reads"),
        "live" | "redact" | "attention_only" | "now" => json!(false),
        "report_id"
        | "plan_id"
        | "table"
        | "shared_group"
        | "workload_population"
        | "label_a"
        | "label_b"
        | "environment" => json!("test"),
        "engine" => json!(culprit_portable_roster::engine_ids::MSSQL),
        "at" | "since" | "until" | "as_of" => json!(time),
        "view" => json!("published-answers"),
        "sort" => json!("resource"),
        "expected_sql_sha256" => json!(digest),
        "after" => {
            args.insert("as_of".into(), json!(time));
            if tool.name == FLEET_ATTENTION_TOOL {
                json!({"selection_key":digest,"resource_id":digest})
            } else {
                json!({"selection_key":digest,"position":{"resource_id":digest,"source_id":digest,"range_id":digest}})
            }
        }
        "continuation" => {
            let reference = &report(&host.database()).incidents[0].case.participants.entries[0].evidence[0];
            json!({"binding":digest,"reference_key":reference.key().unwrap(),"capture_key":reference.capture_ref().key().unwrap(),
                "location":"/record/sql","payload_sha256":digest,"chunk_chars":1,"next_character":0})
        }
        _ => panic!("{} advertises {key}; supply a valid non-null control", tool.name),
    };
    args.insert(key.into(), value);
    args
}

async fn contract_violations(host: &Host, tool: &Tool) -> Vec<String> {
    let mut violations = Vec::new();
    let Some(properties) = tool.input_schema.get("properties").and_then(Value::as_object) else {
        return violations;
    };
    for key in properties.keys() {
        let mut server =
            host.standard_server_with_warehouse().with_local_captures(local_captures::tests::refused_reader());
        server.completed_result = Some(|| Ok(json!("admitted")));
        let mut args = with_advertised_field(tool, host, key);
        let dialect_specific =
            matches!(key.as_str(), "sql" | "with_indexes" | "session") && !(tool.name == "lint_sql" && key == "sql");
        for name in ["connection", "a", "b"] {
            if let Some(value) = args.get_mut(name) {
                *value = json!("shop");
            }
        }
        let reply = server.handle("contract", &tool.name, args.clone()).await;
        if body(&reply) != "admitted" {
            violations.push(format!("rejected {key}: {}", body(&reply)));
        }
        // lint_sql analyzes offline scripts. Every statement, index or session sent to a database needs its dialect.
        if !dialect_specific {
            continue;
        }
        let mut input = args;
        let malformed = match key.as_str() {
            "sql" => {
                let text = format!("SELECT $$one;{PRIVATE}$$");
                let postgres = server.roster().require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap();
                let mssql = server.roster().require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
                assert!(culprit_model::sql::single_statement_for_grammar(&text, postgres.grammar()).is_ok());
                assert!(culprit_model::sql::single_statement_for_grammar(&text, mssql.grammar()).is_err());
                json!(text)
            }
            "with_indexes" => json!([format!("SELECT '{PRIVATE}'")]),
            _ => {
                let engine = server.roster().require(&culprit_portable_roster::engine_ids::CLICKHOUSE).unwrap();
                assert!(engine.spec().validate_session_id(PRIVATE).is_ok());
                json!(PRIVATE)
            }
        };
        input.insert(key.clone(), malformed);
        let reply = server.handle("contract", &tool.name, input).await;
        let row = server.ws.audit_log(1).unwrap().pop().unwrap();
        if body(&reply)["error"]["code"] != "invalid_input"
            || row.connection.as_deref() != Some("shop")
            || row.sql.is_some()
            || row.with_indexes.is_some()
            || serde_json::to_string(&row).unwrap().contains(PRIVATE)
            || serde_json::to_string(&reply).unwrap().contains(PRIVATE)
        {
            violations.push(format!("unchecked {key}"));
        }
    }
    violations
}

#[tokio::test]
async fn every_advertised_field_and_engine_specific_argument_survives_registry_mutations() {
    let host = Host::new();
    add_shop(&host.server);
    // Native session syntax is validated only for grants that can supply native session ids.
    host.server.ws.set_agent_access("shop", AgentAccess::Query).unwrap();
    let mut roster = definitions(crate::ToolMode::Standard, true, true, &culprit_portable_roster::builtin_roster());
    roster.push(broken_definition());
    let mut failures = std::collections::BTreeMap::new();
    for tool in roster {
        let violations = contract_violations(&host, &tool).await;
        if !violations.is_empty() {
            failures.insert(tool.name, violations);
        }
    }
    let violations = failures.remove(BROKEN_TOOL).expect("the registry check must catch the throwaway tool");
    assert!(failures.is_empty(), "{failures:?}");
    assert_eq!(violations.len(), 2, "{violations:?}");
    assert!(violations.iter().any(|issue| issue.starts_with("rejected label_b")));
    assert!(violations.contains(&"unchecked sql".to_owned()));
}

#[tokio::test]
async fn round_four_publication_panic_preserves_the_written_mark() {
    let host = Host::new();
    let mut server = host.standard_server_with_warehouse();
    add_shop(&server);
    server.completed_result = Some(|| panic!("publication interrupted"));
    let args = json!({"connection":"shop","text":"deploy"});
    let reply = server.handle("contract", "mark", args.as_object().unwrap().clone()).await;
    assert_eq!(body(&reply)["error"], json!(DeliveryProblem::Integrity.error()));
    assert_eq!(server.ws.timeline().marks("shop").unwrap().len(), 1);
    let rows = server.ws.audit_log(2).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].outcome, AuditOutcome::Ok);
    assert_eq!(rows[0].message.as_deref(), Some("The mark was written. The response was not delivered."));
}

#[tokio::test]
async fn list_connections_says_when_the_latest_scan_cannot_be_read() {
    let host = Host::new();
    let server = host.standard_server_with_warehouse();
    add_shop(&server);
    let row = async || {
        body(&server.handle("contract", "list_connections", Default::default()).await)["connections"][0].clone()
    };
    let never = row().await;
    assert!(never["latest_scan"].is_null() && never.get("latest_scan_error").is_none());

    let directory = server.ws.reports().directory("shop").unwrap();
    std::fs::create_dir_all(&directory).unwrap();
    let latest = directory.join("latest.json");
    std::fs::write(&latest, "{").unwrap();
    let damaged = row().await;
    assert!(damaged["latest_scan"].is_null());
    let said = format!("{} can't be read, so Culprit can't tell which scan is the latest.", latest.display());
    assert_eq!(damaged["latest_scan_error"], said);
}

#[tokio::test]
async fn list_connections_publishes_all_rows_from_one_final_grant_snapshot() {
    use culprit_core::Report;
    use culprit_model::AuthKind;
    use culprit_workspace::reports;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    for change in ["off", "rename", "replace", "excluded"] {
        let host = Host::new();
        let original = host.standard_server_with_warehouse();
        let roster = if change == "excluded" {
            culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap()
        } else {
            culprit_portable_roster::builtin_roster()
        };
        add_shop(&original);
        original
            .ws
            .connections()
            .add(NewConnection {
                name: "spare".into(),
                input: "postgres://reader@fixture.invalid/orders".into(),
                auth: Some(AuthKind::NONE),
                ..Default::default()
            })
            .unwrap();
        for (alias, fixture, title) in [
            ("shop", include_str!("../../../../fixtures/mssql-demo.report.json"), "First summary canary"),
            ("spare", include_str!("../../../../fixtures/pg-demo.report.json"), "Second summary canary"),
        ] {
            let mut report: Report = serde_json::from_str(fixture).unwrap();
            report.summary.headline = title.into();
            report.summary.headline_message = None;
            reports::save(&original.ws.reports().directory(alias).unwrap(), &report).unwrap();
        }
        original.ws.set_agent_access("shop", AgentAccess::Off).unwrap();
        let ws = Arc::new(host.reopen(Arc::new(roster)));
        let mut server = CulpritMcp::new(ws.clone(), crate::Options::default());
        let ws = original.ws.clone();
        let hidden = server.handle("contract", "list_connections", Default::default()).await;
        assert_eq!(body(&hidden)["connections"][0]["latest_scan"]["headline"], "…");
        assert!(!body(&hidden).to_string().contains("Second summary canary"));
        assert_eq!(body(&hidden)["connections"].as_array().unwrap().len(), 1);
        ws.set_agent_access("shop", AgentAccess::Stats).unwrap();
        if change != "excluded" {
            let visible = server.handle("contract", "list_connections", Default::default()).await;
            assert_eq!(body(&visible)["connections"][0]["latest_scan"]["headline"], "…");
            assert!(!body(&visible).to_string().contains("First summary canary"));
        }
        let reads = Arc::new(AtomicUsize::new(0));
        let counted = reads.clone();
        server.saved_report_probe = Some(Arc::new(move || {
            if counted.fetch_add(1, Ordering::SeqCst) != 1 {
                return;
            }
            match change {
                "off" | "excluded" => {
                    ws.set_agent_access("shop", AgentAccess::Off).unwrap();
                }
                "rename" => {
                    ws.connections().rename("shop", "renamed").unwrap();
                }
                "replace" => {
                    ws.connections()
                        .replace(NewConnection {
                            name: "shop".into(),
                            input: "Server=replacement.invalid;Database=shop".into(),
                            engine: Some(culprit_portable_roster::engine_ids::MSSQL),
                            auth: Some(AuthKind::PASSWORD),
                            ..Default::default()
                        })
                        .unwrap();
                }
                _ => unreachable!(),
            }
        }));
        let published = server.handle("contract", "list_connections", Default::default()).await;
        assert_eq!(reads.load(Ordering::SeqCst), 2, "{change}");
        assert_eq!(published.is_error, hidden.is_error, "{change}");
        assert_eq!(body(&published), body(&hidden), "{change}");
    }
}

#[tokio::test]
async fn list_connections_stops_publishing_a_row_revoked_after_summary_lookup() {
    let host = Host::new();
    let mut server = host.standard_server_with_warehouse();
    add_shop(&server);
    let before = server.handle("contract", "list_connections", Default::default()).await;
    assert_eq!(body(&before)["connections"][0]["name"], "shop");
    let ws = server.ws.clone();
    server.saved_report_probe = Some(std::sync::Arc::new(move || {
        ws.set_agent_access("shop", AgentAccess::Off).unwrap();
    }));
    let after = server.handle("contract", "list_connections", Default::default()).await;
    assert_eq!(body(&after), json!({"connections": []}));
}

#[tokio::test]
async fn live_waits_rejects_out_of_range_seconds_without_clamping_or_opening_provider() {
    let host = Host::new();
    let server = host.standard_server_with_warehouse();
    add_shop(&server);
    for access in [AgentAccess::Stats, AgentAccess::Off] {
        server.ws.set_agent_access("shop", access).unwrap();
        for connection in ["shop", "absent"] {
            for seconds in [0u32, 31, 60, u32::MAX] {
                assert_private_refusal(
                    &server,
                    "waits",
                    json!({"connection": connection, "now": true, "seconds": seconds}),
                )
                .await;
            }
        }
    }
}

#[tokio::test]
async fn lint_sql_rejects_replaced_retargeted_or_revoked_rows_before_publication() {
    use culprit_workspace::{reports, store::Store};
    for change in ["replacement", "retarget", "revocation", "rewrite"] {
        let host = Host::new();
        let mut server = host.standard_server_with_warehouse();
        add_shop(&server);
        server.ws.set_agent_access("shop", AgentAccess::Query).unwrap();
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/mssql-demo.report.json");
        let report = server.ws.reports().analyze_file(&fixture).unwrap();
        reports::save_for_connection(&server.ws, "shop", &report).unwrap();
        let ws = server.ws.clone();
        let mut row = Store::new(ws.paths()).get("shop").unwrap();
        match change {
            "replacement" => row.id = "different-shop".into(),
            "retarget" => {
                row.host = "other.example".into();
                row.agent = None;
            }
            "revocation" => row.agent = Some(AgentAccess::Off),
            "rewrite" => {}
            _ => unreachable!(),
        }
        let changed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = changed.clone();
        server.saved_report_probe = Some(std::sync::Arc::new(move || {
            Store::new(ws.paths()).put("shop", row.clone()).unwrap();
            flag.store(true, std::sync::atomic::Ordering::SeqCst);
        }));
        let args = json!({"connection":"shop","sql":"ALTER TABLE shop.orders DROP COLUMN customer_id;"});
        let reply = server.handle("contract", "lint_sql", args.as_object().unwrap().clone()).await;
        assert!(changed.load(std::sync::atomic::Ordering::SeqCst), "{change}");
        assert_eq!(body(&reply)["error"], json!(hidden_connection("shop")), "{change}");
        assert!(body(&reply).get("findings").is_none());
        host.assert_source_free();
    }
}

#[tokio::test]
async fn lint_sql_preserves_decisions_and_names_the_column_when_query_access_is_downgraded() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    let host = Host::new();
    let mut server = host.standard_server_with_warehouse();
    let roster = culprit_portable_roster::builtin_roster();
    let pg = roster.require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap();

    let mut snap: culprit_core::SnapshotDraft =
        serde_json::from_str(include_str!("../../../../fixtures/postgres-demo.json")).unwrap();
    let hex_canary = "deadbeef01234567";
    let query = snap.workload.as_mut().and_then(|w| w.queries.first_mut()).expect("demo workload query");
    query.text = format!("SELECT {hex_canary}, note FROM orders WHERE id = 1");
    query.plan = None;
    let analyzed = culprit_core::analysis::analyze_admitted(snap.clone(), &[], &roster, pg).unwrap();

    server
        .ws
        .connections()
        .add(NewConnection {
            name: "pg-toctou".into(),
            input: "postgres://reader@localhost/demo".into(),
            engine: Some(culprit_portable_roster::engine_ids::POSTGRES),
            ..Default::default()
        })
        .unwrap();
    culprit_workspace::reports::save_for_connection(&server.ws, "pg-toctou", &analyzed).unwrap();

    let probe_sql = format!("ALTER TABLE public.orders DROP COLUMN {hex_canary};");
    let args = json!({ "connection": "pg-toctou", "sql": probe_sql });

    // 1. Positive control on Query: unredacted workload query triggers a workload-break finding.
    server.ws.set_agent_access("pg-toctou", AgentAccess::Query).unwrap();
    let on_query = server.handle("contract", "lint_sql", args.as_object().unwrap().clone()).await;
    assert_ne!(on_query.is_error, Some(true), "{}", body(&on_query));
    let query_findings = body(&on_query)["findings"].as_array().expect("query findings").clone();
    assert!(
        query_findings.iter().any(|f| {
            f["id"].as_str().is_some_and(|id| id.contains("workload-break")) && f["category"] == "queries"
        }),
        "Query lint_sql must report workload-break (category queries) for unredacted workload query: {}",
        body(&on_query)
    );

    // The column decides whether the migration breaks the workload, and its name is shown at every access level.
    server.ws.set_agent_access("pg-toctou", AgentAccess::Stats).unwrap();
    let clean_stats = server.handle("contract", "lint_sql", args.as_object().unwrap().clone()).await;
    assert_ne!(clean_stats.is_error, Some(true), "{}", body(&clean_stats));
    let clean_stats_body = body(&clean_stats);
    let clean_stats_findings = clean_stats_body["findings"].as_array().expect("stats findings");
    assert_eq!(clean_stats_body["total"], body(&on_query)["total"]);
    assert_eq!(clean_stats_findings.len(), query_findings.len());
    assert!(body(&on_query).to_string().contains(hex_canary));
    assert!(clean_stats_body.to_string().contains(hex_canary));
    for (index, (original, projected)) in query_findings.iter().zip(clean_stats_findings).enumerate() {
        for field in ["category", "severity", "confidence"] {
            assert_eq!(original[field], projected[field], "{field} at {index}");
        }
        assert_eq!(original["fix"].is_object(), projected["fix"].is_object());
        assert_eq!(original["verify"].as_array().unwrap().len(), projected["verify"].as_array().unwrap().len());
        assert_eq!(projected["id"], original["id"]);
        assert!(projected["fix"]["sql"].is_null());
        for field in ["title", "summary"] {
            if original[field].as_str().is_some_and(|text| !text.is_empty()) {
                assert_ne!(projected[field], "…", "{field} at {index}");
            }
        }
    }

    // 3. TOCTOU downgrade: start at Query, downgrade to Stats via saved_report_probe before publication.
    server.ws.set_agent_access("pg-toctou", AgentAccess::Query).unwrap();
    let downgraded = Arc::new(AtomicBool::new(false));
    let downgraded_flag = downgraded.clone();
    let ws = server.ws.clone();
    server.saved_report_probe = Some(Arc::new(move || {
        downgraded_flag.store(true, Ordering::SeqCst);
        ws.set_agent_access("pg-toctou", AgentAccess::Stats).unwrap();
    }));
    let after_downgrade = server.handle("contract", "lint_sql", args.as_object().unwrap().clone()).await;
    assert!(downgraded.load(Ordering::SeqCst), "lint_sql must execute saved_report_probe before publication");
    assert_ne!(after_downgrade.is_error, Some(true), "{}", body(&after_downgrade));
    assert_eq!(body(&after_downgrade), clean_stats_body);

    // Replacing the saved observation during a grant edit invalidates the first
    // analysis. A fresh report without the reference cannot support the finding.
    server.ws.set_agent_access("pg-toctou", AgentAccess::Query).unwrap();
    snap.workload.as_mut().unwrap().queries[0].text = "SELECT note FROM orders WHERE id = 1".into();
    let fresh = culprit_core::analysis::analyze_admitted(snap, &[], &roster, pg).unwrap();
    let ws = server.ws.clone();
    server.saved_report_probe = Some(Arc::new(move || {
        ws.set_agent_access("pg-toctou", AgentAccess::Stats).unwrap();
        culprit_workspace::reports::save_for_connection(&ws, "pg-toctou", &fresh).unwrap();
    }));
    let replaced = server.handle("contract", "lint_sql", args.as_object().unwrap().clone()).await;
    assert_ne!(replaced.is_error, Some(true), "{}", body(&replaced));
    let fresh_body = body(&replaced);
    assert!(!fresh_body["findings"].as_array().unwrap().iter().any(|row| row["category"] == "queries"));
    assert!(fresh_body["total"].as_u64().unwrap() < clean_stats_body["total"].as_u64().unwrap());
    host.assert_source_free();
}

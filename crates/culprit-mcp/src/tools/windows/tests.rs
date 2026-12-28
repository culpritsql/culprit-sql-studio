//! Delegation/cancellation/presentation only. The Engine controls reopen genuine canonical archive originals.

use super::super::{
    contract_tests::disclosure_probe::OriginalDigests,
    incidents::tests::{Host, body, report},
};
use super::*;
use culprit_checks::case::Case;
use culprit_core::*;
use culprit_model::derived_diagnosis::DerivedParticipantRole;
use culprit_model::identity::NativeQueryIdentity;
use culprit_model::plan::{DefinitionPayload, PayloadUnavailable, digest};
use culprit_model::{error_detail::DeliveryProblem, t};
use culprit_protocol::derived_diagnosis::{
    DerivedCase,
    participants::{
        DerivedParticipant, DerivedParticipantStatement, DerivedReason, DerivedRelation, DerivedStatement,
        DerivedStatementIdentity, DerivedStatementSupport, DerivedWhen,
    },
};
use culprit_protocol::{
    DiagnosticEvidenceRef, PublishedResourceCursor, PublishedResourcePosition, PublishedResourceRequest,
    PublishedResourceSelector, PublishedResourceWindow, WarehouseWindowGap, WarehouseWindowQuery, WarehouseWindowView,
    WindowNativeClock,
};
use culprit_workspace::{WarehouseIncidentReader, WarehouseIncidentTask, WarehouseResourcesTask, WarehouseWindowTask};
use rmcp::ServerHandler;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};
use tokio::sync::{Notify, oneshot};

fn request(host: &Host) -> WarehouseWindowQuery {
    WarehouseWindowQuery {
        resource: host.selector(),
        window: PublishedResourceWindow { from: "2020-01-01T11:00:00Z".into(), until: "2020-01-01T13:00:00Z".into() },
        as_of: "2020-01-01T14:00:00Z".into(),
        view: WarehouseWindowView::PublishedAnswers,
        page_rows: 1,
        after: None,
    }
}
fn arguments(host: &Host) -> serde_json::Map<String, Value> {
    let query = request(host);
    json!({"resource":query.resource,"from":query.window.from,"until":query.window.until,"as_of":query.as_of})
        .as_object()
        .unwrap()
        .clone()
}
fn window_report(host: &Host) -> WarehouseWindowReport {
    WarehouseWindowReport {
        request: request(host),
        discovery_complete: false,
        originals: vec![],
        workload: WindowWorkload::NotRequested,
        next: Some(PublishedResourceCursor {
            selection_key: digest(b"bound continuation"),
            position: PublishedResourcePosition {
                resource_id: digest(b"resource"),
                source_id: digest(b"source"),
                range_id: digest(b"range"),
            },
        }),
        answers: Default::default(),
        incidents: report(&host.database()),
        incident_limitations: vec![],
        published: vec![],
        gaps: vec![WarehouseWindowGap::MorePublishedAnalyses],
        archive_work: Default::default(),
        qualifications: vec![t!("window.reader.more")],
        telemetry: None,
    }
}
struct Reader {
    calls: AtomicUsize,
    value: Mutex<Option<WarehouseWindowReport>>,
    wait: bool,
    foreign: bool,
    started: Notify,
    release: Notify,
    finished: AtomicUsize,
}
impl WarehouseIncidentReader<culprit_workspace::BuiltinWarehouseReplies> for Reader {
    fn resources<'a>(
        &'a self,
        _: &'a PublishedResourceRequest,
        _: &'a CancellationToken,
    ) -> WarehouseResourcesTask<'a> {
        Box::pin(async { Err(DeliveryProblem::UnsupportedSchema.error()) })
    }
    fn artifacts<'a>(
        &'a self,
        _: &'a culprit_protocol::WarehouseArtifactQuery,
        _: &'a CancellationToken,
    ) -> culprit_workspace::WarehouseArtifactsTask<'a> {
        Box::pin(async { Err(DeliveryProblem::UnsupportedSchema.error()) })
    }
    fn incident<'a>(
        &'a self,
        _: &'a PublishedResourceSelector,
        _: culprit_workspace::IncidentTime<'a>,
        _: &'a CancellationToken,
    ) -> WarehouseIncidentTask<'a> {
        Box::pin(async { Err(DeliveryProblem::UnsupportedSchema.error()) })
    }
    fn window<'a>(&'a self, query: &'a WarehouseWindowQuery, _: &'a CancellationToken) -> WarehouseWindowTask<'a> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            self.started.notify_one();
            if self.wait {
                self.release.notified().await;
            }
            let mut result = self.value.lock().unwrap().take().unwrap();
            result.request = query.clone();
            if self.foreign {
                result.request.resource.namespace_id = digest(b"foreign namespace");
            }
            self.finished.fetch_add(1, Ordering::SeqCst);
            Ok(result)
        })
    }
}
fn reader(host: &Host, wait: bool, foreign: bool) -> Arc<Reader> {
    Arc::new(Reader {
        calls: AtomicUsize::new(0),
        value: Mutex::new(Some(window_report(host))),
        wait,
        foreign,
        started: Notify::new(),
        release: Notify::new(),
        finished: AtomicUsize::new(0),
    })
}
fn no_case() -> DerivedCase {
    let judged = Case::default().judge(culprit_checks::case::who::LOCK_HOLDER);
    DerivedCase::new(judged.verdict, vec![], judged.participants)
}

/// The query that a check found, with its text or the reason why it isn't there.
fn case_of(reference: DiagnosticEvidenceRef, sql: DefinitionPayload) -> DerivedCase {
    let identity = NativeQueryIdentity { query_id: "17".into(), qualifiers: Default::default() };
    let statement = DerivedStatement {
        identity: Some(DerivedStatementIdentity::StatementCounters(identity)),
        ..DerivedStatement::new(sql)
    };
    let when = DerivedWhen::look("2020-01-01T12:00:00Z");
    let mut participant = DerivedParticipant::new(None, when.clone(), [DerivedParticipantRole::Contributor]);
    let relations = vec![DerivedRelation::at(when)];
    let support = vec![DerivedReason { why: DerivedStatementSupport::FoundByCheck, relations }];
    participant.statements.push(DerivedParticipantStatement::Supported { statement, support });
    participant.evidence = vec![reference];
    let mut case = Case::default();
    case.add(participant).unwrap();
    let judged = case.judge(culprit_checks::case::who::LOCK_HOLDER);
    DerivedCase::new(judged.verdict, vec![], judged.participants)
}

#[tokio::test]
async fn delegated_window_is_source_free_and_returns_bound_continuation_and_unknown_workload_without_healthy_empty() {
    let host = Host::new();
    assert!(host.server.get_tool(WINDOW_TOOL).is_none());
    let reader = reader(&host, false, false);
    let (server, _) = host.install(reader.clone());
    let definition = server.get_tool(WINDOW_TOOL).unwrap();
    assert_eq!(definition.annotations.unwrap().read_only_hint, Some(true));
    let result = server.handle("window-test", WINDOW_TOOL, arguments(&host)).await;
    assert_ne!(result.is_error, Some(true));
    let value = body(&result);
    assert_eq!(value["discovery_complete"], false);
    assert_eq!(value["workload"], json!({ "kind": "not-requested" }));
    let originals = OriginalDigests::default().withheld_in(&window_report(&host));
    assert!(!originals.is_empty());
    assert_eq!(originals.shown_in(&serde_json::to_string(&result).unwrap()), None);
    let incident = &value["incidents"]["incidents"][0];
    assert_eq!(incident["revision_reference"]["payload_sha256"], "withheld", "{incident}");
    assert!(value["next"]["selection_key"].is_string());
    assert_eq!(value["request"]["as_of"], request(&host).as_of);
    assert_eq!(reader.calls.load(Ordering::SeqCst), 1);
    host.assert_source_free();
}

#[tokio::test]
async fn window_without_workload_refuses_a_typed_excluded_blocking_context() {
    use culprit_core::telemetry::{ActivityFrameRow, TelemetryRecord};
    use culprit_protocol::DiagnosticCaptureRef;
    use culprit_workspace::fixture_admission::cases::OutputBlockingCaseFixture;
    use culprit_workspace::fixture_admission::recorded::output_blocking_fixture;

    let host = Host::new();
    let reader = reader(&host, false, false);
    let fixture = output_blocking_fixture(OutputBlockingCaseFixture::Mssql);
    let rows = fixture
        .records
        .iter()
        .map(|record| {
            let TelemetryRecord::Activity(observation) = record else { panic!("blocking fixture") };
            ActivityFrameRow { observation, reference: None }
        })
        .collect::<Vec<_>>();
    let blocking = culprit_core::analysis::focused_blocking::explain_in_roster(
        &fixture.source,
        &rows,
        true,
        &culprit_portable_roster::builtin_roster(),
    )
    .unwrap();
    let original = DiagnosticCaptureRef {
        capture: blocking.original.capture.clone(),
        manifest_sha256: blocking.original.manifest_sha256.clone(),
        source_scope_id: blocking.original.source_scope_id.clone(),
    };
    reader.value.lock().unwrap().as_mut().unwrap().telemetry = Some(WindowTelemetry {
        activity: vec![WindowActivityPoint {
            original,
            native_clock: WindowNativeClock::Unknown,
            read_complete: true,
            active_sessions: 1,
            blocked_sessions: 1,
            idle_in_transaction_sessions: 0,
            waiting_on_lock_sessions: 1,
            max_elapsed_ms: None,
            max_wait_ms: None,
            max_transaction_age_ms: None,
            blocking: Some(blocking),
        }],
        ..Default::default()
    });
    let full_reader = self::reader(&host, false, false);
    *full_reader.value.lock().unwrap() = reader.value.lock().unwrap().clone();
    let (full, _) = host.install(full_reader.clone());
    let (_, delegation) = host.install(reader.clone());
    let roster =
        Arc::new(culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap());
    let ws = host.reopen(roster);
    let server = CulpritMcp::new(Arc::new(ws), crate::Options::default()).with_warehouse(delegation);
    let result = server.handle("window-test", WINDOW_TOOL, arguments(&host)).await;
    host.assert_source_free();
    assert_eq!(reader.finished.load(Ordering::SeqCst), 1);
    assert_eq!(result.is_error, Some(true));
    assert_eq!(body(&result)["error"]["hint"], "mssql");
    let mismatched = full.handle("window-test", WINDOW_TOOL, arguments(&host)).await;
    assert_eq!(mismatched.is_error, Some(true));
    assert_eq!(body(&mismatched)["error"], json!(DeliveryProblem::DestinationChanged.error()));
    assert_eq!(full_reader.finished.load(Ordering::SeqCst), 1);
    host.assert_source_free();
}
#[tokio::test]
async fn window_cancellation_and_revocation_wait_for_the_same_started_owner_and_withhold_late_success() {
    for revoke in [false, true] {
        let host = Host::new();
        let reader = reader(&host, true, false);
        let (server, delegation) = host.install(reader.clone());
        let args = arguments(&host);
        let (cancel, cancelled) = oneshot::channel();
        let work = tokio::spawn(async move {
            server
                .handle_cancellable("window-test", WINDOW_TOOL, args, async {
                    let _ = cancelled.await;
                })
                .await
        });
        reader.started.notified().await;
        if revoke {
            delegation.revoke();
        } else {
            cancel.send(()).unwrap();
        }
        tokio::task::yield_now().await;
        assert!(!work.is_finished());
        reader.release.notify_one();
        let result = work.await.unwrap();
        assert_eq!(result.is_error, Some(true));
        assert!(body(&result).get("published").is_none());
        assert_eq!(reader.finished.load(Ordering::SeqCst), 1);
        host.assert_source_free();
    }
}
#[tokio::test]
async fn malformed_private_arguments_and_foreign_result_binding_are_refused_without_source_work() {
    let host = Host::new();
    let reader = reader(&host, false, true);
    let (server, _) = host.install(reader.clone());
    let mut private = arguments(&host);
    private.insert("password".into(), json!("private-canary"));
    let result = server.handle("window-test", WINDOW_TOOL, private).await;
    assert_eq!(result.is_error, Some(true));
    assert!(!serde_json::to_string(&body(&result)).unwrap().contains("private-canary"));
    assert_eq!(reader.calls.load(Ordering::SeqCst), 0);
    let result = server.handle("window-test", WINDOW_TOOL, arguments(&host)).await;
    assert_eq!(result.is_error, Some(true));
    assert!(body(&result).get("published").is_none());
    host.assert_source_free();
}
#[test]
fn bounded_window_presentation_retains_next_and_reports_omissions_and_escaped_text() {
    let host = Host::new();
    let mut report = window_report(&host);
    report.incidents.incidents[0].victim_summary = "native \u{1b} label ".repeat(50_000);
    report.incidents.incidents = vec![report.incidents.incidents[0].clone(); 20];
    report.qualifications = vec!["qualification ".repeat(10_000); 30];
    let value = presentation::value(&report, &culprit_portable_roster::builtin_roster()).unwrap();
    assert!(serde_json::to_vec(&value).unwrap().len() <= super::super::response::MAX_OUTPUT_BYTES);
    assert_eq!(value["presentation_complete"], false);
    assert!(value["qualifications_omitted"].as_u64().unwrap() >= 14);
    assert_eq!(value["next"], serde_json::to_value(&report.next).unwrap());
    assert!(!serde_json::to_string(&value).unwrap().contains('\u{1b}'));
    assert!(value["incidents"]["incidents_omitted"].as_u64().unwrap() >= 15);
}

#[test]
fn a_window_is_told_in_the_names_of_its_record() {
    use culprit_model::{AdvicePresentation, events::EventKind, events::EventSource, present_json_value};
    let host = Host::new();
    let roster = culprit_portable_roster::builtin_roster();
    let target = AdvicePresentation::granted_for(roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap());
    let mut report = window_report(&host);
    let incident = report.incidents.incidents[0].clone();
    let placement = culprit_protocol::WindowRowPlacement {
        time: culprit_protocol::WindowRowTime::Originals { inputs: vec![] },
        overlaps_window: None,
        read_complete: true,
        qualification: String::new(),
    };
    let evaluated = json!({ "state": "evaluated" });
    let change =
        culprit_core::ChangeEvent::new(EventKind::Mark, EventSource::Mark, "a", "2020-01-01T12:00:00Z", "Mark");
    report.published = vec![WindowPublishedAnalysis {
        context: culprit_protocol::IncidentAnalysisContext {
            capture: incident.revision_reference.capture_ref(),
            description: serde_json::from_value(json!({
                "analysis_id": incident.analysis_id, "rules_version": "rules-1", "language": "en",
                "analyzer": { "component": "test", "version": "1", "revision": null }, "display": incident.display,
                "recorded_at": "2020-01-01T12:01:00Z", "observed_from": "2020-01-01T11:00:00Z",
                "observed_until": "2020-01-01T12:00:00Z", "judged_read_from": "2020-01-01T12:00:30Z",
                "judged_read_until": "2020-01-01T12:00:31Z", "inputs": [], "origin": "collected",
                "input_read_complete": true, "counts": { "incidents": 0, "findings": 0, "changes": 1 },
                "output_coverage": { "incidents": evaluated, "findings": evaluated, "changes": evaluated },
                "finding_evaluations": { "checks": [], "assessments": [], "assessment_count": 0, "omitted_assessments": 0 },
                "change_evaluations": [], "context_issues": [],
            }))
            .unwrap(),
        },
        limitations: vec![],
        copies: vec![],
        native_clock: WindowNativeClock::Unknown,
        native_window_qualified: false,
        rules: culprit_protocol::WindowPublishedRules::MatchesCurrentBuiltin,
        findings: vec![],
        conclusive_checks: vec![],
        changes: vec![WindowPublishedChange {
            change: DerivedChange {
                analysis_id: incident.analysis_id.clone(),
                database: incident.database.clone(),
                display: incident.display.clone(),
                change,
                inputs: vec![],
            },
            placement: placement.clone(),
        }],
        read_complete: true,
    }];
    let mut answer = presentation::value(&report, &roster).unwrap();
    assert_eq!(answer["published"][0]["context"]["description"]["observed_from"], "2020-01-01T11:00:00Z");
    // The incidents have the shape of the `incident` tool.
    answer.as_object_mut().unwrap().remove("incidents");
    let record = present_json_value(&report, target).unwrap();
    let own = ["available", "items", "omitted", "presentation_complete", "text_truncated"];
    crate::record_names::assert_from_record(&answer, &record, &own);

    let demo: Report = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/mssql-demo.report.json"
    )))
    .unwrap();
    let places = culprit_checks::cause::Places { own: "a database", server: None };
    for finding in demo.findings {
        let row = DerivedFinding {
            analysis_id: incident.analysis_id.clone(),
            database: incident.database.clone(),
            display: incident.display.clone(),
            advice_engine: None,
            identity: culprit_checks::cause::identify(places, &finding, |_| None).unwrap(),
            finding,
            inputs: vec![],
            unlinked_inputs: None,
            case: no_case(),
            guidance: culprit_model::derived_diagnosis::DerivedGuidance::HistoricalRequiresFreshVerification,
        };
        if row.finding.fix.is_some() {
            // An agent can run the fix as it arrives: JSON alone escapes it, and only once.
            let mut row = row.clone();
            row.finding.title = "Can't reach \"orders\" on HOST\\SQL01".into();
            let sql = "CREATE INDEX \"ix\"\n    ON orders (note) WHERE note <> 'a\\b';";
            let answer = presentation::finding(&row, &placement, Some(sql), true);
            assert_eq!(answer["title"], json!(r#"Can't reach "orders" on HOST\SQL01"#));
            let written = serde_json::to_string(&answer["fix"]["sql"]).unwrap();
            assert_eq!(written, r#""CREATE INDEX \"ix\"\n    ON orders (note) WHERE note <> 'a\\b';""#);
        }
        let answered = |row: &DerivedFinding| {
            let record = json!({ "finding": present_json_value(row, target).unwrap(), "placement": placement });
            let answer = presentation::finding(row, &placement, Some("SELECT 1"), true);
            // The case has the shape of the `incident` tool.
            let mut own = answer.clone();
            own.as_object_mut().unwrap().remove("case");
            crate::record_names::assert_from_record(&own, &record, &["presentation_complete"]);
            answer
        };
        assert_eq!(answered(&row).get("unlinked_inputs"), None);
        let mut row = row;
        for (sql, state, text, reason) in [
            (DefinitionPayload::from_redacted_text("SELECT 1".into()), "available", json!("SELECT 1"), json!(null)),
            (
                DefinitionPayload::Unavailable { reason: PayloadUnavailable::KeptInOriginal },
                "unavailable",
                json!(null),
                json!("kept-in-original"),
            ),
        ] {
            row.case = case_of(incident.revision_reference.clone(), sql);
            let statement = &answered(&row)["case"]["participants"]["items"][0]["statements"]["items"][0];
            assert_eq!(
                (&statement["kind"], &statement["identity"]["data"]["query_id"]),
                (&json!("supported"), &json!("17"))
            );
            assert_eq!((&statement["sql"]["state"], &statement["sql"]["text"]), (&json!(state), &text));
            assert_eq!(statement["sql"]["reason"], reason);
        }
        // Whether a text is cut has the same name here as in an incident.
        assert_eq!(answered(&row)["case"]["text_truncated"], json!(false));
        let mut long = row.clone();
        long.case.headline = Some(culprit_model::i18n::Message::from("x".repeat(8_000)).into());
        assert_eq!(answered(&long)["case"]["text_truncated"], json!(true));
        let missing = DerivedFinding { unlinked_inputs: std::num::NonZeroU32::new(44), ..row };
        assert_eq!(answered(&missing)["unlinked_inputs"], json!(44));
        assert_eq!(answered(&missing).get("outlook"), None);
        let mut warning = missing;
        warning.finding.facts.outlook = Some(culprit_model::outlook::Outlook::WaitsForEachOther {
            waited_ms: 429_000.0,
            elapsed_ms: 1_373_000.0,
            hours: 24,
            read: 23,
        });
        assert_eq!(answered(&warning)["outlook"]["kind"], "waits-for-each-other");
    }
}

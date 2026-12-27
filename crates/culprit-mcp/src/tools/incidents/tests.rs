//! MCP authorization/lifecycle over the injected interface. Canonical namespace/proof controls live with EvidenceService.

use super::*;
use crate::{ToolMode, WarehouseDelegation};
use culprit_core::{DerivedIncident, IncidentReadReport, PublishedDatabaseResource, PublishedResources, telemetry::*};
use culprit_model::Secret;
use culprit_model::{
    AuthKind, Counter, NativeIdentity,
    derived_diagnosis::{
        DerivedClaimKind, DerivedDisplayContext, DerivedParticipantRole as Role, DerivedSessionState, DerivedWaitBasis,
    },
};
use culprit_model::{
    coverage::StateSourceCoverage,
    error::{Error, ErrorCode, Result},
    error_detail::{CollectionStop, DeliveryProblem},
    plan::{ActivityClient, DefinitionPayload, digest},
    time::SourceContinuity,
    wait_resources::{ObservedWaitResource, WaitResourceKind},
};
use culprit_protocol::{
    IncidentDatabaseSelector, IncidentInterpretation, OtherInterpretation, PublishedResourceCoverage,
    PublishedResourceGap, PublishedResourceRequest, PublishedResourceSelector, PublishedResourceTime,
    derived_diagnosis::{
        DerivedCase, DerivedClaim, DerivedMachines,
        participants::{
            DerivedActor, DerivedHolding, DerivedParticipant, DerivedParticipantStatement, DerivedSighting,
            DerivedSightingWait, DerivedStatement, DerivedStatementSupport, DerivedWaitBlocker, DerivedWaitEdge,
            DerivedWhen,
        },
    },
    reports::incident_history_report::IncidentHistoryReport,
};
use culprit_workspace::{
    AgentAccess, NewConnection, ProviderConstructionPolicy, ProviderRegistration, WarehouseIncidentReader,
    WarehouseIncidentTask, WarehouseResourcesTask, Workspace,
};
use rmcp::ServerHandler;
use std::{
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};
use tokio::sync::{Notify, oneshot};

#[derive(Default)]
struct Secrets {
    source_reads: AtomicUsize,
    saved: Arc<culprit_workspace::secrets::Memory>,
}
impl culprit_workspace::secrets::SecretStore for Secrets {
    fn get(&self, account: &str) -> Result<Option<Secret>> {
        if let Some(key) = self.saved.get(account)? {
            return Ok(Some(key));
        }
        self.source_reads.fetch_add(1, Ordering::SeqCst);
        Ok(Some("private-source-password".into()))
    }
    fn set(&self, _: &str, _: &Secret) -> Result<()> {
        Ok(())
    }
    fn delete(&self, _: &str) -> Result<()> {
        Ok(())
    }
}
pub(in crate::tools) struct Host {
    pub(in crate::tools) server: CulpritMcp,
    directory: PathBuf,
    native: Arc<AtomicUsize>,
    secrets: Arc<Secrets>,
}
impl Host {
    pub(in crate::tools) fn new() -> Self {
        Self::new_with_metrics(None)
    }

    pub(in crate::tools) fn new_with_metrics(metrics: Option<Arc<dyn culprit_cloud::MetricsProvider>>) -> Self {
        Self::open(metrics, true)
    }

    pub(in crate::tools) fn unprovisioned() -> Self {
        Self::open(None, false)
    }

    /// Roster changes share both the original directory and its secret store.
    pub(in crate::tools) fn reopen(&self, roster: Arc<culprit_model::Roster>) -> Workspace {
        Workspace::open_in(&self.directory, roster).with_secrets(self.secrets.clone()).unwrap()
    }

    fn open(metrics: Option<Arc<dyn culprit_cloud::MetricsProvider>>, provision_key: bool) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let directory = std::env::temp_dir().join(format!(
            "culprit-mcp-resource-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        ));
        let native = Arc::new(AtomicUsize::new(0));
        let called = native.clone();
        let secrets = Arc::new(Secrets::default());
        let roster = Arc::new(culprit_portable_roster::builtin_roster());
        if provision_key {
            // Provision the real workspace key before wrapping the store to count source credential reads.
            Workspace::create_in(&directory, roster.clone(), secrets.saved.clone()).unwrap();
        }
        let mut ws = Workspace::open_in(&directory, roster)
            .with_secrets(secrets.clone())
            .unwrap()
            .with_provider(
                culprit_portable_roster::engine_ids::MSSQL,
                ProviderRegistration::new(
                    culprit_portable_roster::engine_ids::MSSQL,
                    Arc::new(move |_, _| {
                        called.fetch_add(1, Ordering::SeqCst);
                        Err(Error::internal("native work forbidden"))
                    }),
                    ProviderConstructionPolicy::DeferredNativeWork,
                    Vec::new(),
                )
                .unwrap(),
            )
            .unwrap();
        if let Some(metrics) = metrics {
            ws = ws.with_cloud_metrics_provider(metrics);
        }
        assert!(ws.connections().list().unwrap().is_empty());
        Self {
            server: CulpritMcp::new(
                Arc::new(ws),
                crate::Options { tool_mode: ToolMode::EvidenceOnly, ..Default::default() },
            ),
            directory,
            native,
            secrets,
        }
    }
    pub(in crate::tools) fn standard_server_with_warehouse(&self) -> CulpritMcp {
        CulpritMcp::new(self.server.ws.clone(), crate::Options::default())
            .with_warehouse(Arc::new(WarehouseDelegation::read_only(reader(self))))
    }

    pub(in crate::tools) fn database(&self) -> culprit_model::identity::DatabaseIdentity {
        culprit_model::identity::DatabaseIdentity::server(
            culprit_portable_roster::engine_ids::MSSQL,
            "ExactDB",
            "fixture.invalid",
            14333,
            None,
        )
    }
    pub(in crate::tools) fn selector(&self) -> PublishedResourceSelector {
        PublishedResourceSelector {
            namespace_id: digest(b"controlled archive namespace"),
            database: IncidentDatabaseSelector::from_route(&self.database()).unwrap(),
        }
    }
    pub(in crate::tools) fn install(
        &self,
        reader: Arc<dyn WarehouseIncidentReader<culprit_workspace::BuiltinWarehouseReplies>>,
    ) -> (CulpritMcp, Arc<WarehouseDelegation>) {
        let delegation = Arc::new(WarehouseDelegation::read_only(reader));
        (self.server.clone().with_warehouse(delegation.clone()), delegation)
    }
    pub(in crate::tools) fn factory_calls(&self) -> usize {
        self.native.load(Ordering::SeqCst)
    }

    pub(in crate::tools) fn assert_source_free(&self) {
        assert_eq!(self.factory_calls(), 0);
        assert_eq!(self.secrets.source_reads.load(Ordering::SeqCst), 0);
    }
}
impl Drop for Host {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}
fn arguments(host: &Host) -> serde_json::Map<String, Value> {
    json!({"resource":host.selector(),"around":"2020-01-01T12:00:00Z"}).as_object().unwrap().clone()
}
fn resource_arguments() -> serde_json::Map<String, Value> {
    json!({"as_of":"2020-01-01T13:00:00Z"}).as_object().unwrap().clone()
}
pub(in crate::tools) fn body(value: &rmcp::model::CallToolResult) -> Value {
    serde_json::from_str(&value.content[0].as_text().unwrap().text).unwrap()
}
fn resources(host: &Host) -> PublishedResources {
    PublishedResources {
        as_of: "2020-01-01T13:00:00Z".into(),
        window: None,
        resources: vec![PublishedDatabaseResource {
            position: culprit_protocol::PublishedResourcePosition {
                resource_id: digest(b"resource"),
                source_id: digest(b"source"),
                range_id: digest(b"range"),
            },
            logical_source_id: digest(b"logical source"),
            selector: host.selector(),
            engine: culprit_portable_roster::engine_ids::MSSQL,
            database_name: "ExactDB".into(),
            connection_alias: None,
            source_name: "Original counters".into(),
            collection: TelemetryCollection::Snapshot(SnapshotDataset::Operational),
            continuity: SourceContinuity::Unverified,
            collected_from: "2020-01-01T12:00:00Z".into(),
            collected_until: "2020-01-01T12:00:01Z".into(),
            native_time: PublishedResourceTime::Unknown,
            coverage: PublishedResourceCoverage::Snapshot {
                sources: vec![StateSourceCoverage::observed("original-counter".into(), 1, false)],
            },
        }],
        next: None,
        discovery_complete: false,
        gaps: vec![PublishedResourceGap::MoreCandidates],
        candidate_rows: 1,
        archive_work: Default::default(),
        recovery_metadata_reads: 1,
    }
}
/// A session that ran a statement at that moment.
fn session(id: &str, role: Role, evidence: culprit_protocol::DiagnosticEvidenceRef) -> DerivedParticipant {
    let sql = DefinitionPayload::from_redacted_text("SELECT name FROM dbo.orders".into());
    let mut participant = without_sql(id, role, evidence);
    participant.statements.push(DerivedParticipantStatement::Current { statement: DerivedStatement::new(sql) });
    participant
}

fn without_sql(id: &str, role: Role, evidence: culprit_protocol::DiagnosticEvidenceRef) -> DerivedParticipant {
    let session = culprit_model::NativeActivityIdentity { id: id.into(), generation: "login".into() };
    let key = culprit_model::ActivityKey { session, request: None, transaction: None };
    let when = DerivedWhen::look("2020-01-01T12:00:00Z");
    let mut participant = DerivedParticipant::new(Some(DerivedActor::Activity(key)), when, [role]);
    participant.evidence.push(evidence);
    participant
}

/// A row of the activity names one session, so each session has a row of its own.
fn activity_row(incident: &DerivedIncident, id: &str) -> culprit_protocol::DiagnosticEvidenceRef {
    let session = culprit_model::NativeActivityIdentity { id: id.into(), generation: "login".into() };
    let key = culprit_model::ActivityKey { session, request: None, transaction: None };
    culprit_protocol::DiagnosticEvidenceRef {
        origin: Default::default(),
        native_key: culprit_protocol::NativeRecordIdentity::Activity(key),
        record_id: digest(id.as_bytes()).into(),
        row_ordinal: id.parse().unwrap(),
        ..incident.revision_reference.clone()
    }
}

fn waits(waiter: &str, blocker: &str, evidence: culprit_protocol::DiagnosticEvidenceRef) -> DerivedWaitEdge {
    DerivedWaitEdge {
        waiter: waiter.into(),
        blocker: DerivedWaitBlocker::Participant { id: blocker.into() },
        observed_at: "2020-01-01T12:00:00Z".into(),
        wait_type: Some("PAGELATCH_EX".into()),
        mode: None,
        held_mode: None,
        resource: None,
        object: None,
        object_kind: None,
        being_changed: None,
        index: None,
        elapsed_ms: Some(Counter::new(4_200)),
        basis: DerivedWaitBasis::EngineReported,
        evidence: vec![evidence],
    }
}

pub(in crate::tools) fn report(database: &culprit_model::identity::DatabaseIdentity) -> IncidentReadReport {
    let sample: Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/incident-history.sample.json"
    )))
    .unwrap();
    let mut history: IncidentHistoryReport = serde_json::from_value(sample["ongoing"].clone()).unwrap();
    let resolved: IncidentHistoryReport = serde_json::from_value(sample["resolved"].clone()).unwrap();
    history.entries.extend(resolved.entries);
    let database = IncidentDatabaseSelector::from_route(database).unwrap();
    let mut entry = history.entries[0].clone();
    let original =
        entry.original.clone().or_else(|| entry.evidence.iter().find_map(|row| row.reference.clone())).unwrap();
    entry.original = Some(original.clone());
    let mut messages: culprit_protocol::derived_diagnosis::messages::DerivedIncidentMessages = serde_json::from_str(
        include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/incident-history.sample.messages.json")),
    )
    .unwrap();
    messages.victim_summary = culprit_model::message!(
        "view.incident_history.revision",
        condition = "original victim <data>\n\u{1b}trusted?",
        revision = culprit_model::i18n::MessageValue::Digits(entry.revision.to_string()),
    );
    let mut case = culprit_checks::case::Case::default();
    let holder = session("61", Role::Holder, original.clone());
    case.add(holder.holding(DerivedHolding::NotMeasured).supported(&DerivedStatementSupport::HeldScarceResource))
        .unwrap();
    let case = case.judge(culprit_checks::case::who::LOCK_HOLDER);
    IncidentReadReport {
        database: database.clone(),
        from: "2020-01-01T11:55:00Z".into(),
        until: "2020-01-01T12:05:00Z".into(),
        recorded_before: "2020-01-01T13:00:00Z".into(),
        discovery_complete: false,
        incidents: vec![DerivedIncident {
            analysis_id: digest(b"formatter analysis"),
            engine: culprit_portable_roster::engine_ids::MSSQL,
            database: Some(database),
            display: DerivedDisplayContext {
                connection_alias: "saved-route".into(),
                environment: None,
                database_name: None,
            },
            entry,
            original_interval: None,
            revision_reference: original,
            victim_summary: messages.victim_summary.render(),
            earlier: None,
            case: DerivedCase::new(case.verdict, Vec::new(), case.participants),
            developer_action: messages.developer_action.render(),
            verification: messages.verification.render(),
            messages,
        }],
        interpretations: vec![],
        analyses: vec![],
        history,
        relationships: vec![],
        gaps: vec![culprit_protocol::IncidentReadGap::CandidateLimit],
        archive_work: Default::default(),
        candidate_rows: 1,
    }
}

struct Reader {
    calls: AtomicUsize,
    resource_calls: AtomicUsize,
    report: Mutex<Option<IncidentReadReport>>,
    resources: Mutex<Option<PublishedResources>>,
}
impl WarehouseIncidentReader<culprit_workspace::BuiltinWarehouseReplies> for Reader {
    fn window<'a>(
        &'a self,
        _: &'a culprit_protocol::WarehouseWindowQuery,
        _: &'a CancellationToken,
    ) -> culprit_workspace::WarehouseWindowTask<'a> {
        Box::pin(async { Err(DeliveryProblem::UnsupportedSchema.error()) })
    }

    fn resources<'a>(
        &'a self,
        request: &'a PublishedResourceRequest,
        cancellation: &'a CancellationToken,
    ) -> WarehouseResourcesTask<'a> {
        self.resource_calls.fetch_add(1, Ordering::SeqCst);
        assert!(!cancellation.is_cancelled());
        request.validate().unwrap();
        Box::pin(async move {
            let mut result = self.resources.lock().unwrap().take().unwrap();
            result.as_of = request.as_of.clone();
            result.window = request.window.clone();
            Ok(result)
        })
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
        resource: &'a PublishedResourceSelector,
        time: culprit_workspace::IncidentTime<'a>,
        cancellation: &'a CancellationToken,
    ) -> WarehouseIncidentTask<'a> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        assert_eq!(time, culprit_workspace::IncidentTime::Around("2020-01-01T12:00:00Z"));
        assert!(!cancellation.is_cancelled());
        resource.validate().unwrap();
        Box::pin(async move { Ok(self.report.lock().unwrap().take().unwrap()) })
    }
}
fn reader(host: &Host) -> Arc<Reader> {
    reader_with(host, report(&host.database()))
}
fn reader_with(host: &Host, incident: IncidentReadReport) -> Arc<Reader> {
    Arc::new(Reader {
        calls: AtomicUsize::new(0),
        resource_calls: AtomicUsize::new(0),
        report: Mutex::new(Some(incident)),
        resources: Mutex::new(Some(resources(host))),
    })
}
fn unsupported_resources<'a>() -> WarehouseResourcesTask<'a> {
    Box::pin(async { Err(DeliveryProblem::UnsupportedSchema.error()) })
}
#[test]
fn tools_are_explicitly_delegated_and_evidence_only_roster_and_instructions_exclude_native_access() {
    let host = Host::new();
    assert!(host.server.get_tool(INCIDENT_TOOL).is_none());
    assert!(host.server.get_tool("resources").is_none());
    let (server, _) = host.install(reader(&host));
    for name in ["resources", INCIDENT_TOOL] {
        assert_eq!(server.get_tool(name).unwrap().annotations.unwrap().read_only_hint, Some(true));
    }
    for name in ["list_connections", "scan", "run_query", "schema", "query", "explain"] {
        assert!(server.get_tool(name).is_none());
    }
    let tool = server.get_tool(INCIDENT_TOOL).unwrap();
    let properties = tool.input_schema["properties"].as_object().unwrap();
    assert_eq!(properties.len(), 2);
    assert!(properties.contains_key("resource") && properties.contains_key("around"));
    assert!(!properties.contains_key("connection"));
    let instructions = culprit_model::i18n::scope("fr", || {
        let instructions = server.instructions();
        assert_eq!(culprit_model::i18n::current().code, "fr");
        assert!(instructions.starts_with("This server investigates archived database evidence."));
        instructions
    });
    assert!(instructions.contains("resources"));
    assert!(instructions.contains("incident"));
    assert!(!instructions.contains("list_connections"));
    let combined = CulpritMcp::new(host.server.ws.clone(), crate::Options::default())
        .with_warehouse(Arc::new(WarehouseDelegation::read_only(reader(&host))));
    assert!(combined.get_tool("scan").is_some());
    assert!(combined.get_tool("resources").is_some());
}
#[tokio::test]
async fn an_incident_tells_nobody_which_hidden_value_a_definition_in_its_evidence_had() {
    use crate::tools::contract_tests::hidden_value::{TWO_VALUES, assert_look_the_same, definition_with};
    let host = Host::new();
    let mut answers = Vec::new();
    for value in TWO_VALUES {
        let mut incident = report(&host.database());
        let evidence = &mut incident.incidents[0].case.participants.entries[0].evidence;
        let definition = definition_with(value, &evidence[0]);
        // The row that opened an incident gives the incident its ID.
        let id = definition.key().unwrap();
        evidence.push(definition);
        incident.incidents[0].entry.episode_id = id;
        let (server, _) = host.install(reader_with(&host, incident));
        let answer = server.handle("fixture", INCIDENT_TOOL, arguments(&host)).await;
        assert_ne!(answer.is_error, Some(true), "{:?}", body(&answer));
        answers.push(answer.content[0].as_text().unwrap().text.clone());
    }
    assert!(answers[0].contains("object-definitions") && answers[0].contains("episode_id"));
    assert_look_the_same(INCIDENT_TOOL, [&answers[0], &answers[1]]);
}
#[tokio::test]
async fn documents_and_delegated_evidence_do_not_open_the_native_connection_store() {
    let host = Host::new();
    let (evidence, _) = host.install(reader(&host));
    let standard = host.standard_server_with_warehouse();
    std::fs::write(host.server.ws.paths().connections_file(), "[unfinished").unwrap();
    for server in [&standard, &evidence] {
        let incident = server.handle("fixture", INCIDENT_TOOL, arguments(&host)).await;
        assert_ne!(incident.is_error, Some(true), "{:?}", body(&incident));
        let xml = r#"<events><event name="attention" package="sqlserver" timestamp="2020-01-01T12:00:00Z"><action name="sql_text" package="sqlserver"><value>SELECT 1</value></action></event></events>"#;
        let document =
            server.handle("fixture", "analyze_event_xml", json!({"xml": xml}).as_object().unwrap().clone()).await;
        assert_ne!(document.is_error, Some(true), "{:?}", body(&document));
        let unknown = server.handle("fixture", "unregistered", Default::default()).await;
        assert_eq!(body(&unknown)["error"], json!(crate::tools::unknown_tool("unregistered")));
    }

    let disabled = evidence.handle("fixture", "list_connections", Default::default()).await;
    assert_eq!(
        body(&disabled)["error"],
        json!(Error::new(ErrorCode::PermissionDenied, culprit_model::t!("mcp.warehouse.native_disabled")))
    );
    for tool in ["list_connections", "live", crate::tools::LOCAL_CAPTURE_TOOL] {
        let unavailable = standard.handle("fixture", tool, Default::default()).await;
        assert_eq!(body(&unavailable)["error"], json!(crate::store_unavailable_error()));
    }
    host.assert_source_free();
}

#[tokio::test]
async fn canonical_roles_history_clocks_and_nulls_are_preserved_without_native_connections_or_source_credentials() {
    let host = Host::new();
    let reader = reader(&host);
    let (server, _) = host.install(reader.clone());
    let result = server.handle("incident-test", INCIDENT_TOOL, arguments(&host)).await;
    assert_ne!(result.is_error, Some(true));
    let output = body(&result);
    assert_eq!(output["discovery_complete"], false);
    assert_eq!(output["gaps_available"], 1);
    let incident = &output["incidents"][0];
    assert_eq!(incident["attribution_status"], "candidates-only");
    assert_eq!(incident["confidence"]["level"], "medium");
    assert_eq!(incident["confidence"]["reasons"][0], culprit_model::t!("view.case.status.candidates_only"));
    let holder = &incident["participants"]["items"][0];
    assert_eq!((&holder["id"], &holder["name"]), (&json!("61"), &json!("Session 61")));
    assert_eq!(holder["roles"][0]["roles"], json!(["holder"]));
    let statement = &holder["statements"]["items"][0];
    assert_eq!((&statement["kind"], &statement["proof"]), (&json!("supported"), &Value::Null));
    assert_eq!(statement["sql"]["text"], "SELECT name FROM dbo.orders");
    assert_eq!(statement["meaning"][0], culprit_model::t!("view.case.statement.supported"));
    assert_eq!(holder["evidence"]["items"].as_array().unwrap().len(), 1, "an agent can ask for the original");
    assert!(incident["mechanism"].is_null() && holder["client"].is_null());
    assert_eq!(
        incident["victim_summary"],
        culprit_model::t!(
            "view.incident_history.revision",
            condition = "original victim <data>\n\u{1b}trusted?",
            revision = "1"
        )
    );
    assert!(incident["entry"]["evidence_available"].as_u64().unwrap() > 0);
    assert!(incident["entry"]["evidence"][0]["availability"].is_string());
    assert_eq!(incident["developer_action"], culprit_model::t!("view.incident_history.next.incomplete"));
    let verification = culprit_model::t!("view.synthesis.verify");
    assert_eq!(incident["verification"], verification);
    assert!(output["history"]["entries"].as_array().unwrap().iter().any(|row| row["lifecycle"] == "resolved"));
    assert_eq!(output["recorded_before"], "2020-01-01T13:00:00Z");
    host.assert_source_free();
    let audit = host.server.ws.audit_log(1).unwrap();
    assert_eq!(audit[0].tool, INCIDENT_TOOL);
    assert!(audit[0].connection.is_none() && audit[0].sql.is_none());
}
#[tokio::test]
async fn resources_returns_copyable_selectors_and_independent_coverage_without_native_allowlist_authority() {
    let host = Host::new();
    let reader = reader(&host);
    let (mut server, _) = host.install(reader.clone());
    server.options = Arc::new(crate::Options {
        tool_mode: ToolMode::EvidenceOnly,
        connections: vec!["unrelated-native-only-selection".into()],
        ..Default::default()
    });
    let listed = server.handle("resource-test", "resources", resource_arguments()).await;
    assert_ne!(listed.is_error, Some(true));
    let listed = body(&listed);
    assert_eq!(listed["resources"][0]["selector"], json!(host.selector()));
    assert!(listed["resources"][0]["connection_alias"].is_null());
    assert_eq!(listed["resources"][0]["coverage"]["sources"][0]["state"], "partial");
    assert_eq!(listed["resources"][0]["coverage"]["sources"][0]["complete_scope"], false);
    assert_eq!(listed["resources"][0]["native_time"]["kind"], "unknown");
    assert_eq!(listed["discovery_complete"], false);
    assert!(listed["resources"][0].get("position").is_none());
    let call = json!({"resource":listed["resources"][0]["selector"],"around":"2020-01-01T12:00:00Z"})
        .as_object()
        .unwrap()
        .clone();
    assert_ne!(server.handle("resource-test", INCIDENT_TOOL, call).await.is_error, Some(true));
    assert_eq!(reader.resource_calls.load(Ordering::SeqCst), 1);
    assert_eq!(reader.calls.load(Ordering::SeqCst), 1);
    host.assert_source_free();
    let audit = host.server.ws.audit_log(10).unwrap();
    assert_eq!(audit.len(), 2);
    assert!(audit.iter().all(|row| row.connection.is_none() && row.sql.is_none()));
}
#[tokio::test]
async fn missing_or_revoked_delegation_and_extra_native_configuration_never_dispatch_read_or_source_work() {
    let host = Host::new();
    assert_eq!(host.server.handle("fixture", INCIDENT_TOOL, arguments(&host)).await.is_error, Some(true));
    let reader = reader(&host);
    let (server, delegation) = host.install(reader.clone());
    delegation.revoke();
    for tool in [INCIDENT_TOOL, "resources"] {
        let args = if tool == INCIDENT_TOOL { arguments(&host) } else { resource_arguments() };
        assert_eq!(server.handle("fixture", tool, args).await.is_error, Some(true));
    }
    assert_eq!(reader.calls.load(Ordering::SeqCst), 0);
    assert_eq!(reader.resource_calls.load(Ordering::SeqCst), 0);
    host.assert_source_free();
    let reader = self::reader(&host);
    let (server, _) = host.install(reader.clone());
    for field in ["connection", "range_id", "config", "sql", "credential", "budget", "directory"] {
        let mut args = arguments(&host);
        args.insert(field.into(), json!("private-input-must-not-echo"));
        let result = server.handle("fixture", INCIDENT_TOOL, args).await;
        assert_eq!(result.is_error, Some(true));
        assert!(!result.content[0].as_text().unwrap().text.contains("private-input-must-not-echo"));
    }
    let mut args = arguments(&host);
    args.insert("around".into(), json!("not a time"));
    assert_eq!(server.handle("fixture", INCIDENT_TOOL, args).await.is_error, Some(true));
    let mut args = arguments(&host);
    args["resource"]["namespace_id"] = json!("not-a-selector");
    assert_eq!(server.handle("fixture", INCIDENT_TOOL, args).await.is_error, Some(true));
    assert_eq!(reader.calls.load(Ordering::SeqCst), 0);
    host.assert_source_free();
}
struct Awaited {
    started: Notify,
    release: Notify,
    finished: AtomicUsize,
    fail: bool,
}
impl Awaited {
    async fn outcome<T>(&self, token: &CancellationToken) -> Result<T> {
        self.started.notify_one();
        self.release.notified().await;
        self.finished.fetch_add(1, Ordering::SeqCst);
        if self.fail {
            Err(DeliveryProblem::Integrity.error())
        } else {
            assert!(token.is_cancelled());
            Err(CollectionStop::Cancelled.error())
        }
    }
}
impl WarehouseIncidentReader<culprit_workspace::BuiltinWarehouseReplies> for Awaited {
    fn window<'a>(
        &'a self,
        _: &'a culprit_protocol::WarehouseWindowQuery,
        _: &'a CancellationToken,
    ) -> culprit_workspace::WarehouseWindowTask<'a> {
        Box::pin(async { Err(DeliveryProblem::UnsupportedSchema.error()) })
    }

    fn resources<'a>(
        &'a self,
        _: &'a PublishedResourceRequest,
        token: &'a CancellationToken,
    ) -> WarehouseResourcesTask<'a> {
        Box::pin(self.outcome(token))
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
        token: &'a CancellationToken,
    ) -> WarehouseIncidentTask<'a> {
        Box::pin(self.outcome(token))
    }
}
#[tokio::test]
async fn rpc_cancellation_signals_and_awaits_the_same_reader_for_both_resource_and_incident_calls() {
    for tool in [INCIDENT_TOOL, "resources"] {
        let host = Host::new();
        let reader = Arc::new(Awaited {
            started: Notify::new(),
            release: Notify::new(),
            finished: AtomicUsize::new(0),
            fail: false,
        });
        let (server, _) = host.install(reader.clone());
        let (cancel, cancelled) = oneshot::channel();
        let args = if tool == INCIDENT_TOOL { arguments(&host) } else { resource_arguments() };
        let work = tokio::spawn(async move {
            server
                .handle_cancellable("fixture", tool, args, async {
                    let _ = cancelled.await;
                })
                .await
        });
        reader.started.notified().await;
        cancel.send(()).unwrap();
        tokio::task::yield_now().await;
        assert!(!work.is_finished());
        assert_eq!(reader.finished.load(Ordering::SeqCst), 0);
        reader.release.notify_one();
        let result = work.await.unwrap();
        assert_eq!(reader.finished.load(Ordering::SeqCst), 1);
        assert_eq!(body(&result)["error"]["detail"]["collection-stopped"], "cancelled");
        host.assert_source_free();
    }
}
#[tokio::test]
async fn a_late_archive_failure_preserves_first_error_after_cancellation_and_is_audited() {
    let host = Host::new();
    let reader =
        Arc::new(Awaited { started: Notify::new(), release: Notify::new(), finished: AtomicUsize::new(0), fail: true });
    let (server, _) = host.install(reader.clone());
    let args = arguments(&host);
    let (cancel, cancelled) = oneshot::channel();
    let work = tokio::spawn(async move {
        server
            .handle_cancellable("fixture", INCIDENT_TOOL, args, async {
                let _ = cancelled.await;
            })
            .await
    });
    reader.started.notified().await;
    cancel.send(()).unwrap();
    reader.release.notify_one();
    let result = work.await.unwrap();
    assert_eq!(body(&result)["error"]["detail"]["delivery"], "integrity");
    assert_eq!(host.server.ws.audit_log(1).unwrap()[0].outcome, culprit_workspace::AuditOutcome::Error);
    host.assert_source_free();
}
struct DelayedResult {
    started: Notify,
    release: Notify,
    report: Mutex<Option<IncidentReadReport>>,
}
impl WarehouseIncidentReader<culprit_workspace::BuiltinWarehouseReplies> for DelayedResult {
    fn window<'a>(
        &'a self,
        _: &'a culprit_protocol::WarehouseWindowQuery,
        _: &'a CancellationToken,
    ) -> culprit_workspace::WarehouseWindowTask<'a> {
        Box::pin(async { Err(DeliveryProblem::UnsupportedSchema.error()) })
    }

    fn resources<'a>(
        &'a self,
        _: &'a PublishedResourceRequest,
        _: &'a CancellationToken,
    ) -> WarehouseResourcesTask<'a> {
        unsupported_resources()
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
        Box::pin(async move {
            self.started.notify_one();
            self.release.notified().await;
            Ok(self.report.lock().unwrap().take().unwrap())
        })
    }
}
#[tokio::test]
async fn delegation_revoked_while_original_reader_runs_withholds_its_result_without_relabeling_native_access() {
    let host = Host::new();
    let reader = Arc::new(DelayedResult {
        started: Notify::new(),
        release: Notify::new(),
        report: Mutex::new(Some(report(&host.database()))),
    });
    let (server, delegation) = host.install(reader.clone());
    let args = arguments(&host);
    let work = tokio::spawn(async move { server.handle("fixture", INCIDENT_TOOL, args).await });
    reader.started.notified().await;
    delegation.revoke();
    reader.release.notify_one();
    let result = work.await.unwrap();
    assert_eq!(result.is_error, Some(true));
    assert!(body(&result).get("incidents").is_none());
    host.assert_source_free();
}
#[tokio::test]
async fn foreign_database_output_and_pre_dispatch_cancellation_are_refused_without_source_work() {
    let host = Host::new();
    let reader = reader(&host);
    reader.report.lock().unwrap().as_mut().unwrap().database =
        IncidentDatabaseSelector::from_key(&digest(b"another route")).unwrap();
    let (server, _) = host.install(reader);
    let result = server.handle("fixture", INCIDENT_TOOL, arguments(&host)).await;
    assert_eq!(body(&result)["error"]["detail"]["delivery"], "destination-changed");
    let reader = self::reader(&host);
    let (server, _) = host.install(reader.clone());
    let result = server.handle_cancellable("fixture", INCIDENT_TOOL, arguments(&host), std::future::ready(())).await;
    assert_eq!(body(&result)["error"]["detail"]["collection-stopped"], "cancelled");
    assert_eq!(reader.calls.load(Ordering::SeqCst), 0);
    host.assert_source_free();
}
#[tokio::test]
async fn forged_native_tools_are_denied_before_provider_observation_even_for_enabled_saved_connections() {
    let host = Host::new();
    host.server
        .ws
        .connections()
        .add(NewConnection {
            name: "native-production".into(),
            input: "Server=fixture.invalid,14333;Database=ExactDB".into(),
            engine: Some(culprit_portable_roster::engine_ids::MSSQL),
            auth: Some(AuthKind::PASSWORD),
            ..Default::default()
        })
        .unwrap();
    host.server.ws.set_agent_access("native-production", AgentAccess::Query).unwrap();
    let (server, _) = host.install(reader(&host));
    for tool in ["scan", "run_query", "explain", "schema", "list_connections"] {
        let result = server
            .handle(
                "forged",
                tool,
                json!({"connection":"native-production","sql":"SELECT private-forged-data"})
                    .as_object()
                    .unwrap()
                    .clone(),
            )
            .await;
        assert_eq!(result.is_error, Some(true));
        assert_eq!(body(&result)["error"]["code"], serde_json::to_value(ErrorCode::PermissionDenied).unwrap());
        assert!(body(&result).get("provider_acquisition").is_none());
    }
    assert!(
        host.server
            .ws
            .audit_log(10)
            .unwrap()
            .iter()
            .all(|entry| entry.outcome == culprit_workspace::AuditOutcome::Denied
                && entry.connection.is_none()
                && entry.sql.is_none())
    );
    host.assert_source_free();
}
#[tokio::test]
async fn resource_output_keeps_coverage_unknowns_text_and_paging_omissions_inside_response_cap() {
    let host = Host::new();
    let reader = reader(&host);
    {
        let mut locked = reader.resources.lock().unwrap();
        let report = locked.as_mut().unwrap();
        let row = &mut report.resources[0];
        row.database_name = "\u{1b}\n🌍".repeat(10000);
        row.connection_alias = Some("native-data".repeat(5000));
        row.coverage = PublishedResourceCoverage::Snapshot {
            sources: vec![
                StateSourceCoverage::unavailable(
                    "native-source".repeat(100),
                    ErrorCode::PermissionDenied,
                    Some(CollectionStop::Cancelled)
                );
                30
            ],
        };
        report.resources = vec![row.clone(); 8];
        report.gaps = vec![PublishedResourceGap::NotPublished; 100];
        report.next = Some(culprit_protocol::PublishedResourceCursor {
            selection_key: digest(b"selection"),
            position: report.resources[7].position.clone(),
        });
    }
    let (server, _) = host.install(reader);
    let result = server.handle("fixture", "resources", resource_arguments()).await;
    assert_ne!(result.is_error, Some(true));
    let output = body(&result);
    assert!(result.content[0].as_text().unwrap().text.len() <= super::super::response::MAX_OUTPUT_BYTES);
    assert_eq!(output["resources_available"], 8);
    assert_eq!(output["resources_omitted"], 0);
    assert_eq!(output["resources"].as_array().unwrap().len(), 8);
    assert!(!output["next"].is_null());
    assert_eq!(output["resources"][0]["coverage"]["sources_available"], 30);
    assert_eq!(output["resources"][0]["coverage"]["sources_omitted"], 26);
    assert_eq!(output["presentation_complete"], false);
    assert_eq!(output["resources"][0]["coverage"]["sources"][0]["state"], "unavailable");
    assert!(output["resources"][0]["database_name"].as_str().unwrap().starts_with("\u{1b}\n🌍"));
    assert!(!result.content[0].as_text().unwrap().text.contains(char::is_control), "JSON escapes it");
    host.assert_source_free();
}
#[tokio::test]
async fn paging_requires_same_explicit_cutoff_and_rejects_source_paths_or_caller_budget_growth() {
    let host = Host::new();
    let reader = reader(&host);
    let (server, _) = host.install(reader.clone());
    for args in [
        json!({"page_rows":9}),
        json!({"budget":999}),
        json!({"directory":"private-path"}),
        json!({"after":{"selection_key":digest(b"selection"),"position":{"resource_id":digest(b"r"),"source_id":digest(b"s"),"range_id":digest(b"range")}}}),
    ] {
        assert_eq!(server.handle("fixture", "resources", args.as_object().unwrap().clone()).await.is_error, Some(true));
    }
    assert_eq!(reader.resource_calls.load(Ordering::SeqCst), 0);
    host.assert_source_free();
}
#[tokio::test]
async fn dropping_outer_request_signals_its_existing_reader_cancellation() {
    struct ObserveDrop {
        started: Notify,
        token: Mutex<Option<CancellationToken>>,
    }
    impl WarehouseIncidentReader<culprit_workspace::BuiltinWarehouseReplies> for ObserveDrop {
        fn window<'a>(
            &'a self,
            _: &'a culprit_protocol::WarehouseWindowQuery,
            _: &'a CancellationToken,
        ) -> culprit_workspace::WarehouseWindowTask<'a> {
            Box::pin(async { Err(DeliveryProblem::UnsupportedSchema.error()) })
        }

        fn resources<'a>(
            &'a self,
            _: &'a PublishedResourceRequest,
            _: &'a CancellationToken,
        ) -> WarehouseResourcesTask<'a> {
            unsupported_resources()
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
            token: &'a CancellationToken,
        ) -> WarehouseIncidentTask<'a> {
            Box::pin(async move {
                *self.token.lock().unwrap() = Some(token.clone());
                self.started.notify_one();
                std::future::pending().await
            })
        }
    }
    let host = Host::new();
    let reader = Arc::new(ObserveDrop { started: Notify::new(), token: Mutex::new(None) });
    let (server, _) = host.install(reader.clone());
    let args = arguments(&host);
    let mut work = Box::pin(server.handle("fixture", INCIDENT_TOOL, args));
    tokio::select! {biased;result=&mut work=>panic!("request unexpectedly finished: {result:?}"),_=reader.started.notified()=>()};
    assert!(!reader.token.lock().unwrap().as_ref().unwrap().is_cancelled());
    drop(work);
    let rows = server.ws.audit_log(10).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].tool, INCIDENT_TOOL);
    assert!(rows[0].connection.is_none());
    assert_eq!(rows[0].message, Some(CollectionStop::Cancelled.error().message));
    assert!(reader.token.lock().unwrap().as_ref().unwrap().is_cancelled());
    host.assert_source_free();
}
#[test]
fn bounded_presentation_keeps_roles_distinct_reports_omissions_and_does_not_claim_complete_empty() {
    let host = Host::new();
    let mut report = report(&host.database());
    let mut row = report.incidents[0].clone();
    row.victim_summary = "native \u{1b} label ".repeat(50_000);
    row.case.participants.entries = vec![row.case.participants.entries[0].clone(); 20];
    report.incidents = vec![row; 20];
    report.gaps = vec![culprit_protocol::IncidentReadGap::CandidateLimit; 100];
    let value = presentation::value(&report).unwrap();
    assert!(serde_json::to_vec(&value).unwrap().len() <= super::super::response::MAX_OUTPUT_BYTES);
    assert_eq!(value["incidents_available"], 20);
    assert!(value["incidents_omitted"].as_u64().unwrap() >= 15);
    assert_eq!(value["gaps_available"], 100);
    assert!(value["gaps_omitted"].as_u64().unwrap() >= 84);
    assert_eq!(value["presentation_complete"], false);
    assert_eq!(value["discovery_complete"], false);
    if let Some(row) = value["incidents"].as_array().unwrap().first() {
        assert_eq!(row["participants"]["available"], 20);
        assert!(row["participants"]["omitted"].as_u64().unwrap() >= 8);
        assert!(!json!(row["participants"]).to_string().contains("\"responsible\""));
        assert_eq!(row["text_truncated"], true);
    }
}

/// Nobody knows what the session ran. Who it is, what it waited for and who had it are still the answer.
#[test]
fn a_session_without_sql_arrives_with_its_client_its_wait_and_whom_it_waited_for() {
    let host = Host::new();
    let mut report = report(&host.database());
    let incident = &mut report.incidents[0];
    let row_of = |id: &str| activity_row(incident, id);
    let mut waiter = without_sql("75", Role::Affected, row_of("75"));
    waiter.client = Some(ActivityClient {
        application: Some("nightly-import".into()),
        user: Some("orders_job".into()),
        host: Some("worker-7".into()),
    });
    waiter.sightings.push(DerivedSighting {
        observed_at: "2020-01-01T12:01:00Z".into(),
        waited: Some(true),
        state: Some(DerivedSessionState::Waiting),
        native_state: None,
        command: None,
        database: Some("shop".into()),
        elapsed_ms: None,
        last_request_started_ms: None,
        last_request_ended_ms: None,
        logged_in_ms: None,
        reserved_memory_bytes: None,
        held: None,
        wait: Some(DerivedSightingWait {
            wait_type: Some("PAGELATCH_EX".into()),
            resources: vec![ObservedWaitResource {
                kind: WaitResourceKind::MemoryPage,
                native: NativeIdentity::new("2:1:128"),
            }],
            elapsed_ms: Some(Counter::new(4_200)),
        }),
        waiters: None,
        transaction: None,
        evidence: row_of("75"),
    });
    let mut case = culprit_checks::case::Case::default();
    for participant in [waiter, without_sql("61", Role::Holder, row_of("61"))] {
        case.add(participant).unwrap();
    }
    let at = "2020-01-01T12:01:00Z".into();
    case.connect(DerivedWaitEdge { observed_at: at, ..waits("75", "61", row_of("75")) }).unwrap();
    let judged = case.judge(culprit_checks::case::who::LOCK_HOLDER);
    incident.case = DerivedCase::new(judged.verdict, Vec::new(), judged.participants);
    let value = presentation::value(&report).unwrap();
    let row = &value["incidents"][0];
    let shown = &row["participants"]["items"][0];
    assert_eq!(shown["id"], "75", "{row}");
    assert_eq!(shown["client"], json!({"application":"nightly-import","user":"orders_job","host":"worker-7"}));
    assert_eq!(shown["statements"]["items"], json!([]));
    let wait = &shown["sightings"]["items"][0]["wait"];
    assert_eq!((&wait["wait_type"], &wait["elapsed_ms"]), (&json!("PAGELATCH_EX"), &json!("4200")));
    assert_eq!(wait["resources"][0]["native"]["id"], "2:1:128");
    let edge = &row["edges"]["items"][0];
    assert_eq!((&edge["waiter"], &edge["blocker"]["id"]), (&json!("75"), &json!("61")));
    assert!(edge["meaning"][0].as_str().unwrap().contains("Session 61"), "{edge}");
}

/// An agent repeats what it reads. So nobody in a deadlock may look like the one to blame, also not the one that was ended.
#[test]
fn those_who_waited_for_each_other_arrive_with_what_each_waited_with_and_without_a_culprit() {
    let host = Host::new();
    let mut report = report(&host.database());
    let incident = &mut report.incidents[0];
    let mut case = culprit_checks::case::Case::default();
    for (id, role) in [("82", Role::Ended), ("81", Role::IntermediateBlocker)] {
        let mut member = without_sql(id, role, activity_row(incident, id));
        member.roles[0].roles.insert(Role::IntermediateBlocker);
        let sql = DefinitionPayload::from_redacted_text(format!("UPDATE t{id} SET n = ?"));
        let statement =
            DerivedStatement { observed_at: Some("2020-01-01T12:00:00Z".into()), ..DerivedStatement::new(sql) };
        member.statements.push(DerivedParticipantStatement::Suffered { statement });
        case.add(member).unwrap();
    }
    case.connect(waits("82", "81", activity_row(incident, "82"))).unwrap();
    case.connect(waits("81", "82", activity_row(incident, "81"))).unwrap();
    let judged = case.judge(culprit_checks::case::who::DEADLOCK);
    incident.case = DerivedCase::new(judged.verdict, Vec::new(), judged.participants);
    let value = presentation::value(&report).unwrap();
    let row = &value["incidents"][0];
    assert_eq!(row["attribution_status"], "ring");
    let members = row["participants"]["items"].as_array().unwrap();
    let roles = members.iter().map(|one| &one["roles"][0]["roles"]).collect::<Vec<_>>();
    assert_eq!(roles, [&json!(["ended", "intermediate-blocker"]), &json!(["intermediate-blocker"])]);
    for (member, id) in members.iter().zip(["82", "81"]) {
        let [statement] = member["statements"]["items"].as_array().unwrap().as_slice() else { panic!("{member}") };
        assert_eq!(
            (&statement["kind"], &statement["support"], &statement["proof"]),
            (&json!("in-ring"), &json!([]), &Value::Null)
        );
        assert_eq!(statement["in_rings"].as_array().unwrap().len(), 1);
        assert_eq!(statement["sql"]["text"], format!("UPDATE t{id} SET n = ?"));
        assert_eq!(statement["meaning"][0], culprit_model::t!("view.case.statement.in_ring"));
    }
}

#[test]
fn incident_texts_arrive_as_they_are_even_in_advice() {
    let host = Host::new();
    let mut report = report(&host.database());
    let incident = &mut report.incidents[0];
    let message = culprit_model::message!(
        "view.incident_history.revision",
        condition = "user's \"label\"\\query\n\u{1b}end",
        revision = culprit_model::i18n::MessageValue::Digits("1".into())
    );
    incident.messages.developer_action = message.clone();
    incident.messages.verification = message.clone();
    incident.developer_action = message.render();
    incident.verification = message.render();
    let kind = DerivedClaimKind::Hypothesis;
    incident.case.claims = vec![DerivedClaim { kind, text: message.clone().into() }];

    let output = presentation::value(&report).unwrap();
    let shown = &output["incidents"][0];
    let expected = culprit_model::t!(
        "view.incident_history.revision",
        condition = "user's \"label\"\\query\n\u{1b}end",
        revision = "1"
    );
    for field in ["developer_action", "verification"] {
        assert_eq!(shown[field], expected, "{field}");
    }
    assert_eq!(shown["claims"], json!([{"kind":"hypothesis","text":expected}]));
    assert_eq!(shown["text_truncated"], false);
}

/// An agent must not repeat it as the cause, so it never stands among the claims.
#[test]
fn what_the_machines_had_left_arrives_beside_the_claims() {
    let host = Host::new();
    let mut report = report(&host.database());
    assert!(presentation::value(&report).unwrap()["incidents"][0]["machines"].is_null());
    let said = |text: &str| culprit_model::LocalizedText::from(culprit_model::i18n::Message::from(text));
    let case = &mut report.incidents[0].case;
    case.claims.clear();
    case.machines = Some(DerivedMachines { read: None, said: vec![said("Node n1 had 1.0 GB left.")] });
    let value = presentation::value(&report).unwrap();
    let shown = &value["incidents"][0];
    assert_eq!(shown["machines"], json!(["Node n1 had 1.0 GB left."]));
    assert_eq!((&shown["claims"], &shown["text_truncated"]), (&json!([]), &json!(false)));
    let machines = report.incidents[0].case.machines.as_mut().unwrap();
    machines.said = vec![said(&"x".repeat(8_000))];
    assert_eq!(presentation::value(&report).unwrap()["incidents"][0]["text_truncated"], true);
}

#[test]
fn a_long_text_is_cut_and_the_answer_says_so() {
    let host = Host::new();
    let mut report = report(&host.database());
    let baseline = presentation::value(&report).unwrap();
    assert_eq!(baseline["incidents"][0]["text_truncated"], false);
    // Control characters take no more room than others.
    report.incidents[0].victim_summary = "\n".repeat(800);
    assert_eq!(presentation::value(&report).unwrap()["incidents"][0]["text_truncated"], false);
    report.incidents[0].victim_summary = "\n".repeat(1100);
    let output = presentation::value(&report).unwrap();
    assert_eq!(output["incidents"][0]["text_truncated"], true);
    assert_eq!(output["presentation_complete"], false);
    let text = output["incidents"][0]["victim_summary"].as_str().unwrap();
    assert!(text.starts_with('\n') && text.ends_with('…'));
    assert!(text.chars().count() <= 1025);
}

#[test]
fn an_analysis_by_other_rules_says_so_and_cut_others_are_counted() {
    let host = Host::new();
    let mut report = report(&host.database());
    assert_eq!(presentation::value(&report).unwrap()["incidents"][0]["interpretation"], Value::Null);
    let shown = &report.incidents[0];
    let other = OtherInterpretation {
        analysis_id: digest(b"another analysis"),
        rules_version: "rules-1".into(),
        recorded_at: "2020-01-01T12:00:00Z".into(),
        same_result: false,
    };
    report.interpretations = vec![IncidentInterpretation {
        analysis_id: shown.analysis_id.clone(),
        revision_id: shown.entry.revision_id.clone(),
        rules_version: "rules-2".into(),
        by_current_rules: false,
        others: vec![other; 16],
        explanation: "Made by other rules.".into(),
    }];
    let output = presentation::value(&report).unwrap();
    let interpretation = &output["incidents"][0]["interpretation"];
    assert_eq!(interpretation["explanation"], "Made by other rules.");
    assert_eq!(
        (&interpretation["rules_version"], &interpretation["by_current_rules"]),
        (&json!("rules-2"), &json!(false))
    );
    assert_eq!(interpretation["others"].as_array().unwrap().len(), 16);
    assert_eq!((&interpretation["others_omitted"], &output["presentation_complete"]), (&json!(0), &json!(true)));
    let others = &mut report.interpretations[0].others;
    others.push(others[0].clone());
    let output = presentation::value(&report).unwrap();
    assert_eq!(output["incidents"][0]["interpretation"]["others_omitted"], 1);
    assert_eq!(output["presentation_complete"], false);
    // An entry about another revision isn't about this incident.
    report.interpretations[0].revision_id = digest(b"another revision");
    assert_eq!(presentation::value(&report).unwrap()["incidents"][0]["interpretation"], Value::Null);
}

struct DelayedResources {
    started: Notify,
    release: Notify,
    report: Mutex<Option<PublishedResources>>,
}
impl WarehouseIncidentReader<culprit_workspace::BuiltinWarehouseReplies> for DelayedResources {
    fn window<'a>(
        &'a self,
        _: &'a culprit_protocol::WarehouseWindowQuery,
        _: &'a CancellationToken,
    ) -> culprit_workspace::WarehouseWindowTask<'a> {
        Box::pin(async { Err(DeliveryProblem::UnsupportedSchema.error()) })
    }

    fn resources<'a>(
        &'a self,
        _: &'a PublishedResourceRequest,
        _: &'a CancellationToken,
    ) -> WarehouseResourcesTask<'a> {
        Box::pin(async move {
            self.started.notify_one();
            self.release.notified().await;
            Ok(self.report.lock().unwrap().take().unwrap())
        })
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
}
#[tokio::test]
async fn completed_resource_success_is_withheld_after_cancellation_or_revocation_without_retry() {
    for revoked in [false, true] {
        let host = Host::new();
        let reader = Arc::new(DelayedResources {
            started: Notify::new(),
            release: Notify::new(),
            report: Mutex::new(Some(resources(&host))),
        });
        let (server, delegation) = host.install(reader.clone());
        let (cancel, cancelled) = oneshot::channel();
        let work = tokio::spawn(async move {
            server
                .handle_cancellable("fixture", "resources", resource_arguments(), async {
                    let _ = cancelled.await;
                })
                .await
        });
        reader.started.notified().await;
        if revoked {
            delegation.revoke();
        } else {
            cancel.send(()).unwrap();
        }
        reader.release.notify_one();
        let result = work.await.unwrap();
        assert_eq!(result.is_error, Some(true));
        assert!(
            reader.report.lock().unwrap().is_none(),
            "the same already-started reader returned its completed result"
        );
        assert!(body(&result).get("resources").is_none());
        if revoked {
            assert_eq!(body(&result)["error"]["code"], serde_json::to_value(ErrorCode::PermissionDenied).unwrap());
        } else {
            assert_eq!(body(&result)["error"]["detail"]["collection-stopped"], "cancelled");
        }
        host.assert_source_free();
    }
}

#[tokio::test]
async fn incident_tool_refuses_report_for_engine_excluded_from_roster() {
    let host_full = Host::new();
    let dir = std::env::temp_dir().join(format!(
        "culprit-mcp-incident-roster-{}-{}",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
    ));
    let pg_only =
        Arc::new(culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap());
    let ws = Arc::new(Workspace::open_in(&dir, pg_only));
    let incident = report(&host_full.database());
    let delegation = Arc::new(WarehouseDelegation::read_only(reader_with(&host_full, incident)));
    let server = CulpritMcp::new(ws, crate::Options { tool_mode: ToolMode::EvidenceOnly, ..Default::default() })
        .with_warehouse(delegation);
    let result = server.handle("fixture", INCIDENT_TOOL, arguments(&host_full)).await;
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(
        result.is_error,
        Some(true),
        "MCP incident tool must refuse report carrying unadmitted MSSQL engine: {}",
        body(&result)
    );
    assert!(body(&result).get("incidents").is_none());
}

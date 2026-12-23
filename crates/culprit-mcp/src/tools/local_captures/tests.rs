use super::*;
use culprit_model::error_detail::{CollectionStop, DeliveryProblem};
use culprit_model::{AuthKind, error::ErrorDetail};
use culprit_workspace::{
    AgentAccess, LocalCaptureReader, LocalCaptureRequest, LocalCaptureTask, NewConnection, Workspace,
};
use rmcp::ServerHandler;
use std::{
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};
use tokio::sync::{Notify, oneshot};

struct Host {
    server: CulpritMcp,
    directory: PathBuf,
}
impl Host {
    fn new() -> Self {
        Self::with_saved_connection(
            culprit_portable_roster::engine_ids::MSSQL,
            "Server=localhost,14333;Database=fixture",
        )
    }

    fn with_saved_connection(engine: culprit_model::EngineId, input: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let directory = std::env::temp_dir().join(format!(
            "culprit-local-capture-mcp-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        ));
        let workspace = Arc::new(
            Workspace::create_in(
                &directory,
                std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
                std::sync::Arc::new(culprit_workspace::secrets::Memory::default()),
            )
            .unwrap(),
        );
        let auth =
            if engine == culprit_portable_roster::engine_ids::SQLITE { AuthKind::NONE } else { AuthKind::PASSWORD };
        workspace
            .connections()
            .add(NewConnection {
                name: "local-evidence".into(),
                input: input.into(),
                engine: Some(engine),
                auth: Some(auth),
                ..Default::default()
            })
            .unwrap();
        Self { server: CulpritMcp::new(workspace, crate::Options::default()), directory }
    }
}
impl Drop for Host {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}
fn arguments() -> Value {
    json!({"connection":"local-evidence", "observation_id":"a".repeat(32), "analysis":"page_server_reads"})
}
fn tokenized_arguments(ws: &Workspace) -> Value {
    let token = ws
        .agent_read("local-evidence")
        .unwrap()
        .identity_masker()
        .unwrap()
        .mask(culprit_model::SensitiveKind::ObservationId, &"a".repeat(32));
    json!({"connection":"local-evidence", "observation_id":token, "analysis":"page_server_reads"})
}
fn body(result: &rmcp::model::CallToolResult) -> Value {
    serde_json::from_str(&result.content[0].as_text().unwrap().text).unwrap()
}

pub(in crate::tools) fn refused_reader() -> Arc<dyn LocalCaptureReader> {
    Arc::new(RefusedReader(AtomicUsize::new(0)))
}

struct RefusedReader(AtomicUsize);
impl LocalCaptureReader for RefusedReader {
    fn timeout(&self) -> Duration {
        Duration::from_secs(1)
    }
    fn analyze<'a>(&'a self, _: LocalCaptureRequest<'a>) -> LocalCaptureTask<'a> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Err(DeliveryProblem::Integrity.error()) })
    }
    fn list_scoped_observation_ids<'a>(
        &'a self,
        _: culprit_workspace::AuthorizedLocalCaptureScope,
    ) -> culprit_workspace::LocalCaptureIdsTask<'a> {
        Box::pin(async { Ok(vec!["a".repeat(32)]) })
    }
}

#[test]
fn the_offline_tool_is_absent_by_default_and_has_no_path_or_sql_arguments_when_explicitly_installed() {
    let mut host = Host::new();
    assert!(host.server.get_tool("analyze_capture").is_none());
    host.server = host.server.clone().with_local_captures(refused_reader());
    assert!(
        host.server.get_tool("captured_page_server_reads").is_none(),
        "there is no alias for the replaced operation"
    );
    let tool = culprit_model::i18n::scope("fr", || host.server.get_tool("analyze_capture").unwrap());
    let title = culprit_model::i18n::scope("en", || culprit_model::t!("mcp.local_capture.analyze.title"));
    assert_eq!(tool.title.as_deref(), Some(title.as_str()));
    let description =
        culprit_model::i18n::scope("en", || culprit_model::t!("mcp.local_capture.analyze.snapshot_description"));
    assert!(tool.description.as_deref().unwrap().starts_with(&description));
    assert_eq!(tool.annotations.as_ref().and_then(|value| value.read_only_hint), Some(true));
    assert_eq!(tool.annotations.as_ref().and_then(|value| value.open_world_hint), Some(false));
    let properties = tool.input_schema.get("properties").unwrap().as_object().unwrap();
    assert_eq!(properties.len(), 3);
    assert_eq!(properties["analysis"]["enum"], json!(LocalCaptureAnalysisKind::all().collect::<Vec<_>>()));
    assert!(properties.contains_key("connection") && properties.contains_key("observation_id"));
    assert_eq!(tool.input_schema.get("additionalProperties"), Some(&json!(false)));
}

#[tokio::test]
async fn delegation_and_closed_arguments_are_checked_before_the_local_reader_is_invoked() {
    let mut host = Host::new();
    let reader = Arc::new(RefusedReader(AtomicUsize::new(0)));
    host.server = host.server.clone().with_local_captures(reader.clone());
    host.server.ws.set_agent_access("local-evidence", AgentAccess::Off).unwrap();
    let result = culprit_model::i18n::scope_async(
        "fr",
        host.server.handle("fixture", "analyze_capture", arguments().as_object().unwrap().clone()),
    )
    .await;
    assert_eq!(result.is_error, Some(true));
    assert_eq!(reader.0.load(Ordering::SeqCst), 0);
    host.server.ws.set_agent_access("local-evidence", AgentAccess::Stats).unwrap();
    for extra in ["directory", "sql", "config", "with_recovery_payloads"] {
        let mut args = arguments();
        args[extra] = json!("private-path-or-query");
        let result = host.server.handle("fixture", "analyze_capture", args.as_object().unwrap().clone()).await;
        assert_eq!(result.is_error, Some(true));
        assert_eq!(reader.0.load(Ordering::SeqCst), 0, "{extra}");
    }
    for analysis in [None, Some("unknown"), Some("memory-clerks")] {
        let mut invalid = arguments();
        if let Some(analysis) = analysis {
            invalid["analysis"] = json!(analysis);
        } else {
            invalid.as_object_mut().unwrap().remove("analysis");
        }
        let result = host.server.handle("fixture", "analyze_capture", invalid.as_object().unwrap().clone()).await;
        assert_eq!(result.is_error, Some(true));
        assert_eq!(reader.0.load(Ordering::SeqCst), 0);
    }
    // On Stats, a raw observation_id is refused with NotFound without invoking LocalCaptureReader::analyze.
    let raw_denied = culprit_model::i18n::scope_async(
        "fr",
        host.server.handle("fixture", "analyze_capture", arguments().as_object().unwrap().clone()),
    )
    .await;
    assert_eq!(raw_denied.is_error, Some(true));
    assert_eq!(body(&raw_denied)["error"]["code"], "not_found");
    assert_eq!(reader.0.load(Ordering::SeqCst), 0);

    let result = culprit_model::i18n::scope_async(
        "fr",
        host.server.handle(
            "fixture",
            "analyze_capture",
            tokenized_arguments(&host.server.ws).as_object().unwrap().clone(),
        ),
    )
    .await;
    assert_eq!(result.is_error, Some(true));
    assert_eq!(reader.0.load(Ordering::SeqCst), 1);
    assert_eq!(body(&result)["error"]["detail"]["delivery"], json!("integrity"));
    assert_eq!(
        body(&result)["error"]["message"],
        culprit_model::i18n::scope("en", || DeliveryProblem::Integrity.error().message)
    );
    let audit = host.server.ws.audit_log(1).unwrap();
    assert!(audit[0].sql.is_none());
}

struct AwaitedReader {
    started: Notify,
    release: Notify,
    settled: AtomicUsize,
}
impl LocalCaptureReader for AwaitedReader {
    fn timeout(&self) -> Duration {
        Duration::from_secs(5)
    }
    fn analyze<'a>(&'a self, request: LocalCaptureRequest<'a>) -> LocalCaptureTask<'a> {
        Box::pin(async move {
            self.started.notify_one();
            self.release.notified().await;
            assert!(request.operation.is_cancelled(), "RPC cancellation reaches the same owner handle");
            self.settled.fetch_add(1, Ordering::SeqCst);
            Err(CollectionStop::Cancelled.error())
        })
    }
    fn list_scoped_observation_ids<'a>(
        &'a self,
        _: culprit_workspace::AuthorizedLocalCaptureScope,
    ) -> culprit_workspace::LocalCaptureIdsTask<'a> {
        Box::pin(async { Ok(vec!["a".repeat(32)]) })
    }
}

#[tokio::test]
async fn rpc_cancellation_waits_for_the_started_owner_and_preserves_typed_cancellation() {
    let host = Host::new();
    let reader =
        Arc::new(AwaitedReader { started: Notify::new(), release: Notify::new(), settled: AtomicUsize::new(0) });
    let server = host.server.clone().with_local_captures(reader.clone());
    let args = tokenized_arguments(&host.server.ws).as_object().unwrap().clone();
    let (cancel, cancelled) = oneshot::channel();
    let running = tokio::spawn(async move {
        server
            .handle_cancellable("fixture", "analyze_capture", args, async {
                let _ = cancelled.await;
            })
            .await
    });
    reader.started.notified().await;
    cancel.send(()).unwrap();
    tokio::task::yield_now().await;
    assert!(!running.is_finished(), "the RPC cannot return while its started owner still holds work");
    assert_eq!(reader.settled.load(Ordering::SeqCst), 0);
    reader.release.notify_one();
    let result = running.await.unwrap();
    assert_eq!(reader.settled.load(Ordering::SeqCst), 1);
    assert_eq!(result.is_error, Some(true));
    assert_eq!(body(&result)["error"]["detail"]["collection-stopped"], json!("cancelled"));
    let entry = host.server.ws.audit_log(1).unwrap().pop().unwrap();
    assert_eq!(entry.connection.as_deref(), Some("local-evidence"));
}

#[tokio::test]
async fn dropping_a_started_capture_records_its_admitted_connection_once() {
    let host = Host::new();
    let reader =
        Arc::new(AwaitedReader { started: Notify::new(), release: Notify::new(), settled: AtomicUsize::new(0) });
    let server = host.server.clone().with_local_captures(reader.clone());
    let args = tokenized_arguments(&host.server.ws).as_object().unwrap().clone();
    let mut work = Box::pin(server.handle("fixture", LOCAL_CAPTURE_TOOL, args));
    tokio::select! { biased; _=&mut work=>panic!("reader finished before release"), _=reader.started.notified()=>{} }
    drop(work);
    let rows = server.ws.audit_log(10).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].connection.as_deref(), Some("local-evidence"));
    assert_eq!(rows[0].message, Some(CollectionStop::Cancelled.error().message));
}

#[tokio::test]
async fn expired_capture_admission_precedes_lookup_and_receipt() {
    struct Expired;
    impl LocalCaptureReader for Expired {
        fn timeout(&self) -> Duration {
            Duration::ZERO
        }
        fn analyze<'a>(&'a self, _: LocalCaptureRequest<'a>) -> LocalCaptureTask<'a> {
            panic!("a reader whose deadline has expired cannot start")
        }
    }
    let host = Host::new();
    let server = host.server.clone().with_local_captures(Arc::new(Expired));
    for connection in ["local-evidence", "not-saved"] {
        let mut input = arguments();
        input["connection"] = json!(connection);
        let reply = server.handle("fixture", LOCAL_CAPTURE_TOOL, input.as_object().unwrap().clone()).await;
        assert_eq!(body(&reply)["error"], json!(CollectionStop::TimedOut.error()));
        assert!(server.ws.audit_log(1).unwrap()[0].connection.is_none());
    }
}

#[test]
fn deadline_and_cancellation_remain_distinct_without_any_native_or_store_access() {
    let guard = culprit_model::limits::OperationGuard::new(Duration::ZERO).unwrap();
    assert_eq!(
        check_operation(&guard.handle()).unwrap_err().detail,
        Some(ErrorDetail::CollectionStopped(CollectionStop::TimedOut))
    );
    let guard = culprit_model::limits::OperationGuard::new(Duration::from_secs(1)).unwrap();
    let operation = guard.handle();
    drop(guard);
    assert_eq!(
        check_operation(&operation).unwrap_err().detail,
        Some(ErrorDetail::CollectionStopped(CollectionStop::Cancelled))
    );
}

mod session_census;

mod managed_instance_resources;

mod mysql_metadata_context;

#[tokio::test]
async fn excluded_local_capture_routes_have_the_same_complete_reply_as_a_hidden_connection() {
    use culprit_native_collector::collector::{
        analytical::test_support::{LocalCaptureFixture, SourceAcquisitionCase},
        outbox::{CaptureRoute, CompletedCaptureBudget},
    };
    use culprit_workspace::OutboxCaptureReader;
    const ALIAS: &str = "local-evidence";

    for condition in ["deleted", "replaced", "edited", "missing", "unbound"] {
        let mut host = Host::new();
        let saved = host.server.ws.agent_read(ALIAS).unwrap();
        let route = saved.local_capture_route();
        let fixture = LocalCaptureFixture::source_acquisition_on(
            ALIAS,
            SourceAcquisitionCase::Complete,
            (condition != "unbound").then_some(CaptureRoute { id: route.id, generation: route.generation }),
        )
        .await;
        drop(saved);
        host.server = host.server.clone().with_local_captures(Arc::new(
            OutboxCaptureReader::delivery(
                fixture.outbox.as_ref().unwrap().delivery(),
                CompletedCaptureBudget::default(),
                std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
            )
            .unwrap(),
        ));
        let id = &fixture.manifest.capture.observation_id;
        let masker = host.server.ws.agent_read(ALIAS).unwrap().identity_masker().unwrap();
        let token = masker.mask(culprit_model::SensitiveKind::ObservationId, id);
        let missing_token = masker.mask(culprit_model::SensitiveKind::ObservationId, &"f".repeat(32));
        let arguments = |id: &str| {
            json!({"connection":ALIAS, "observation_id":id,"analysis":"source_overhead"}).as_object().unwrap().clone()
        };
        if condition != "unbound" {
            let raw_refused = host.server.handle("fixture", LOCAL_CAPTURE_TOOL, arguments(id)).await;
            assert_eq!(raw_refused.is_error, Some(true));
            assert_eq!(body(&raw_refused)["error"]["code"], "not_found");
            let positive = host.server.handle("fixture", LOCAL_CAPTURE_TOOL, arguments(&token)).await;
            assert_ne!(positive.is_error, Some(true), "{}", body(&positive));
        }
        let answer = match condition {
            "deleted" => {
                host.server.ws.connections().remove(ALIAS).unwrap().report_retirement.unwrap();
                token.clone()
            }
            "replaced" => {
                host.server
                    .ws
                    .connections()
                    .replace(NewConnection {
                        name: ALIAS.into(),
                        input: "mssql://reader@replacement.example.test/orders".into(),
                        engine: Some(culprit_portable_roster::engine_ids::MSSQL),
                        auth: Some(AuthKind::PASSWORD),
                        ..Default::default()
                    })
                    .unwrap();
                token.clone()
            }
            "edited" => {
                host.server.ws.connections().set_environment(ALIAS, culprit_model::Environment::Production).unwrap();
                token.clone()
            }
            "missing" => missing_token,
            _ => token.clone(),
        };
        let refused = host.server.handle("fixture", LOCAL_CAPTURE_TOOL, arguments(&answer)).await;
        // Request the same observation through an explicit Off grant under the same alias.
        if condition == "deleted" {
            host.server
                .ws
                .connections()
                .add(NewConnection {
                    name: ALIAS.into(),
                    input: "mssql://reader@replacement.example.test/orders".into(),
                    engine: Some(culprit_portable_roster::engine_ids::MSSQL),
                    auth: Some(AuthKind::PASSWORD),
                    ..Default::default()
                })
                .unwrap();
        }
        host.server.ws.set_agent_access(ALIAS, AgentAccess::Off).unwrap();
        let hidden = host.server.handle("fixture", LOCAL_CAPTURE_TOOL, arguments(&answer)).await;
        assert_eq!(serde_json::to_value(refused).unwrap(), serde_json::to_value(hidden).unwrap(), "{condition}");
    }
}

#[tokio::test]
async fn denied_scoped_capture_does_not_acquire_an_owned_outbox() {
    use culprit_native_collector::collector::{
        analytical::test_support::{LocalCaptureFixture, SourceAcquisitionCase},
        outbox::{CompletedCaptureBudget, Outbox},
    };
    use culprit_workspace::OutboxCaptureReader;
    let mut host = Host::new();
    let fixture =
        LocalCaptureFixture::source_acquisition_on("local-evidence", SourceAcquisitionCase::Complete, None).await;
    assert_eq!(
        Outbox::open(std::sync::Arc::new(culprit_portable_roster::builtin_roster()), &fixture.directory)
            .err()
            .unwrap()
            .detail,
        Some(ErrorDetail::Outbox(culprit_model::error_detail::OutboxProblem::Locked))
    );
    host.server = host.server.clone().with_local_captures(Arc::new(
        OutboxCaptureReader::directory(
            fixture.directory.clone(),
            CompletedCaptureBudget::default(),
            std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
        )
        .unwrap(),
    ));
    let mut visible = Vec::new();
    let ids = [&fixture.manifest.capture.observation_id, &"f".repeat(32)];
    let args = |id: &str| {
        json!({
            "connection":"local-evidence", "observation_id":id, "analysis":"blocking",
        })
        .as_object()
        .unwrap()
        .clone()
    };
    for id in ids {
        visible.push(host.server.handle("fixture", LOCAL_CAPTURE_TOOL, args(id)).await);
    }
    host.server.ws.set_agent_access("local-evidence", AgentAccess::Off).unwrap();
    for (id, refused) in ids.into_iter().zip(visible) {
        let hidden = host.server.handle("fixture", LOCAL_CAPTURE_TOOL, args(id)).await;
        assert_eq!(serde_json::to_value(refused).unwrap(), serde_json::to_value(hidden).unwrap());
    }
}

#[tokio::test]
async fn analyze_capture_on_stats_redacts_blocking_sql_and_identities_and_refuses_unprojected_variants() {
    use culprit_core::telemetry::TelemetryRecord;
    use culprit_model::plan::{ActivityClient, DefinitionPayload};
    use culprit_native_collector::collector::{
        analytical::test_support::LocalCaptureFixture,
        outbox::{CaptureRoute, CompletedCaptureBudget},
    };
    use culprit_protocol::SourceShutdown;
    use culprit_workspace::OutboxCaptureReader;
    use culprit_workspace::fixture_admission::{
        cases::SessionCensusCase,
        recorded::{blocking_evidence_with_backend_context, session_census_evidence},
    };

    // 1. Blocking capture carrying raw SQL, client PII, database, and actor keys MUST be masked on Stats.
    let (mut source, mut rows) = blocking_evidence_with_backend_context();
    // A request-database actor has to name the capture's database, so the canary retargets the source and the focus.
    const BLOCKING_DB: &str = "canary_blocking_db";
    if let culprit_protocol::CollectionTarget::Database(identity) = &mut source.target {
        identity.database = BLOCKING_DB.to_owned();
    }
    if let culprit_core::telemetry::SourceObservation::Activity {
        header: Some(culprit_core::telemetry::ActivityCaptureHeader::FocusedBlocking { result }),
        ..
    } = &mut source.observation
    {
        if let culprit_protocol::CollectionTarget::Database(identity) = &mut result.focus.target {
            identity.database = BLOCKING_DB.to_owned();
        }
        result.focus.original.database = Some(BLOCKING_DB.to_owned());
    }
    for row in &mut rows {
        let TelemetryRecord::Activity(obs) = row else { continue };
        obs.client = Some(ActivityClient {
            application: Some("canary-blocking-app".into()),
            user: Some("canary-blocking-user".into()),
            host: Some("canary-blocking-host.invalid".into()),
        });
        obs.database = Some(BLOCKING_DB.into());
        if let Some(ctx) = obs.session_context.as_deref_mut()
            && let Some(culprit_core::telemetry::SessionNativeContext::Postgres(pg)) = ctx.native.as_deref_mut()
        {
            pg.database_name = obs.database.clone();
        }
        obs.statement = DefinitionPayload::from_redacted_text(
            "SELECT id FROM orders WHERE email = 'canary-blocking-secret'".into(),
        );
    }

    let mut host =
        Host::with_saved_connection(culprit_portable_roster::engine_ids::POSTGRES, "postgres://reader@localhost/shop");
    host.server.ws.set_agent_access("local-evidence", AgentAccess::Stats).unwrap();
    let admitted = host.server.ws.agent_read("local-evidence").unwrap();
    let saved = admitted.local_capture_route();
    let route = CaptureRoute { id: saved.id, generation: saved.generation };
    let blocking_fixture = LocalCaptureFixture::with_shutdown_on(source, rows, SourceShutdown::Quiescent, route).await;
    assert_eq!(
        blocking_fixture.manifest.status,
        culprit_protocol::CollectionStatus::Complete,
        "planted blocking capture must be a finished original: {:?}",
        blocking_fixture.manifest.status
    );
    drop(admitted);
    host.server = host.server.clone().with_local_captures(Arc::new(
        OutboxCaptureReader::delivery(
            blocking_fixture.outbox.as_ref().unwrap().delivery(),
            CompletedCaptureBudget::default(),
            Arc::new(culprit_portable_roster::builtin_roster()),
        )
        .unwrap(),
    ));
    let blocking_token = host
        .server
        .ws
        .agent_read("local-evidence")
        .unwrap()
        .identity_masker()
        .unwrap()
        .mask(culprit_model::SensitiveKind::ObservationId, &blocking_fixture.manifest.capture.observation_id);
    let raw_args = json!({
        "connection": "local-evidence",
        "observation_id": blocking_fixture.manifest.capture.observation_id,
        "analysis": "blocking",
    });
    let raw_reply = host.server.handle("fixture", LOCAL_CAPTURE_TOOL, raw_args.as_object().unwrap().clone()).await;
    assert_eq!(raw_reply.is_error, Some(true), "{}", body(&raw_reply));
    assert_eq!(body(&raw_reply)["error"]["code"], "not_found");
    let args = json!({
        "connection": "local-evidence",
        "observation_id": blocking_token,
        "analysis": "blocking",
    });
    let stats_reply = host.server.handle("fixture", LOCAL_CAPTURE_TOOL, args.as_object().unwrap().clone()).await;
    assert_ne!(stats_reply.is_error, Some(true), "{}", body(&stats_reply));
    let raw = body(&stats_reply).to_string();
    for canary in [
        "canary-blocking-secret",
        "canary-blocking-app",
        "canary-blocking-user",
        "canary-blocking-host.invalid",
        "canary_blocking_db",
        "2020-01-01T11:00:42.000000Z",
    ] {
        assert!(!raw.contains(canary), "analyze_capture(blocking) on Stats leaked `{canary}`: {raw}");
    }

    // 2. Unprojected variant (`session_census`) MUST be refused on Stats and allowed on Query.
    let (census_source, census_rows) = session_census_evidence(SessionCensusCase::PostgresSharedLabels);
    let admitted = host.server.ws.agent_read("local-evidence").unwrap();
    let saved = admitted.local_capture_route();
    let route = CaptureRoute { id: saved.id, generation: saved.generation };
    let census_fixture =
        LocalCaptureFixture::with_shutdown_on(census_source, census_rows, SourceShutdown::Quiescent, route).await;
    drop(admitted);
    host.server = host.server.clone().with_local_captures(Arc::new(
        OutboxCaptureReader::delivery(
            census_fixture.outbox.as_ref().unwrap().delivery(),
            CompletedCaptureBudget::default(),
            Arc::new(culprit_portable_roster::builtin_roster()),
        )
        .unwrap(),
    ));
    let census_args = json!({
        "connection": "local-evidence",
        "observation_id": census_fixture.manifest.capture.observation_id,
        "analysis": "session_census",
    });
    let stats_census =
        host.server.handle("fixture", LOCAL_CAPTURE_TOOL, census_args.as_object().unwrap().clone()).await;
    assert_eq!(
        stats_census.is_error,
        Some(true),
        "unprojected analyze_capture variant must be refused on Stats: {}",
        body(&stats_census)
    );
    assert_eq!(body(&stats_census)["error"]["code"], "permission_denied");

    host.server.ws.set_agent_access("local-evidence", AgentAccess::Query).unwrap();
    // A grant change issues a new capture generation, so Query reads an original sealed on that generation.
    let (census_source, census_rows) = session_census_evidence(SessionCensusCase::PostgresSharedLabels);
    let admitted = host.server.ws.agent_read("local-evidence").unwrap();
    let saved = admitted.local_capture_route();
    let route = CaptureRoute { id: saved.id, generation: saved.generation };
    let census_fixture =
        LocalCaptureFixture::with_shutdown_on(census_source, census_rows, SourceShutdown::Quiescent, route).await;
    drop(admitted);
    host.server = host.server.clone().with_local_captures(Arc::new(
        OutboxCaptureReader::delivery(
            census_fixture.outbox.as_ref().unwrap().delivery(),
            CompletedCaptureBudget::default(),
            Arc::new(culprit_portable_roster::builtin_roster()),
        )
        .unwrap(),
    ));
    let query_args = json!({
        "connection": "local-evidence",
        "observation_id": census_fixture.manifest.capture.observation_id,
        "analysis": "session_census",
    });
    let query_census = host.server.handle("fixture", LOCAL_CAPTURE_TOOL, query_args.as_object().unwrap().clone()).await;
    assert_ne!(query_census.is_error, Some(true), "{}", body(&query_census));
}

fn assert_stats_blocking_prose(blocking: &Value, masker: &culprit_workspace::presentation::mask::IdentityMasker<'_>) {
    use culprit_model::{SensitiveKind, t};
    const OPAQUE: &str = "…";

    // Display-only strings remain opaque. Typed messages can retain catalog words and counts.
    assert_eq!(blocking["title"], OPAQUE);
    assert_eq!(blocking["summary"], t!("view.blocking.summary.observed", n = 2, count = "2"));
    assert_eq!(blocking["investigation"], t!("view.blocking.investigation"));
    assert_eq!(blocking["verify"], t!("view.blocking.verify"));
    assert_eq!(
        blocking["limitations"],
        json!([
            t!("view.blocking.limit.point"),
            t!("view.blocking.limit.session"),
            t!("view.blocking.limit.population")
        ])
    );

    let queue = &blocking["metadata_queue"];
    assert_eq!(queue["summary"], OPAQUE);
    assert_eq!(
        queue["limitations"],
        json!([
            t!("view.metadata_queue.limit.scope"),
            t!("view.metadata_queue.limit.sql"),
            t!("view.metadata_queue.limit.point")
        ])
    );

    let gate = masker.mask(SensitiveKind::SessionId, "43");
    let resource = masker.mask(SensitiveKind::NativeIdentity, "public.orders");
    let cascade = &queue["evidence"]["cascades"][0];
    assert_eq!(cascade["gatekeeper"]["session"]["id"], gate);
    assert_eq!(cascade["object_label"], resource);
    let explanations = queue["explanations"].as_array().expect("metadata_queue.explanations array");
    assert_eq!(explanations.len(), 1);
    let explanation = &explanations[0];
    assert_eq!(explanation["key"], cascade["key"]);
    assert_eq!(explanation["victim_summary"], t!("view.metadata_queue.victim", count = 1, gate = &gate));
    assert_eq!(
        explanation["mechanism"],
        t!("view.metadata_queue.mechanism", gate = &gate, mode = OPAQUE, resource = &resource, holders = 1)
    );
    assert_eq!(explanation["investigation"], t!("view.metadata_queue.investigation"));
    assert_eq!(explanation["verify"], t!("view.metadata_queue.verify"));
    let published = queue.to_string();
    for private in ["public.orders", "native-gate-client", "native-holder-client", "pending-lock-request"] {
        assert!(!published.contains(private), "metadata_queue disclosed {private}");
    }
}

#[tokio::test]
async fn analyze_capture_checks_grant_before_lookup_requires_token_on_stats_and_masks_blocking_prose_and_refs() {
    use culprit_native_collector::collector::{
        analytical::test_support::LocalCaptureFixture,
        outbox::{CaptureRoute, CompletedCaptureBudget},
    };
    use culprit_protocol::SourceShutdown;
    use culprit_workspace::OutboxCaptureReader;
    use culprit_workspace::fixture_admission::{
        cases::{JobsCase, MetadataQueueCase},
        recorded::{jobs_evidence, metadata_queue_evidence},
    };

    struct CountingOutboxReader {
        inner: OutboxCaptureReader,
        analyze_calls: AtomicUsize,
        list_calls: AtomicUsize,
    }
    impl LocalCaptureReader for CountingOutboxReader {
        fn timeout(&self) -> Duration {
            self.inner.timeout()
        }
        fn analyze<'a>(&'a self, request: LocalCaptureRequest<'a>) -> LocalCaptureTask<'a> {
            self.analyze_calls.fetch_add(1, Ordering::SeqCst);
            self.inner.analyze(request)
        }
        fn list_scoped_observation_ids<'a>(
            &'a self,
            scope: culprit_workspace::AuthorizedLocalCaptureScope,
        ) -> culprit_workspace::LocalCaptureIdsTask<'a> {
            self.list_calls.fetch_add(1, Ordering::SeqCst);
            self.inner.list_scoped_observation_ids(scope)
        }
    }

    // 1. Grant check runs BEFORE touching the reader/outbox: an absent observation_id with an unprojected
    //    analysis (`session_census`) on Stats returns localized PermissionDenied with 0 reader invocations (no oracle).
    let mut host = Host::new();
    let counter_reader = Arc::new(RefusedReader(AtomicUsize::new(0)));
    host.server = host.server.clone().with_local_captures(counter_reader.clone());
    host.server.ws.set_agent_access("local-evidence", AgentAccess::Stats).unwrap();
    let absent_unprojected = json!({
        "connection": "local-evidence",
        "observation_id": "f".repeat(32),
        "analysis": "session_census",
    });
    let denied = culprit_model::i18n::scope_async(
        "en",
        host.server.handle("fixture", LOCAL_CAPTURE_TOOL, absent_unprojected.as_object().unwrap().clone()),
    )
    .await;
    assert_eq!(denied.is_error, Some(true), "{}", body(&denied));
    assert_eq!(body(&denied)["error"]["code"], "permission_denied", "{}", body(&denied));
    let expected_en = culprit_model::i18n::scope("en", || culprit_model::t!("engine.agent.capture_requires_query"));
    assert_eq!(body(&denied)["error"]["message"], expected_en);
    let denied_fr = culprit_model::i18n::scope_async(
        "fr",
        host.server.handle("fixture", LOCAL_CAPTURE_TOOL, absent_unprojected.as_object().unwrap().clone()),
    )
    .await;
    assert_eq!(denied_fr.is_error, Some(true), "{}", body(&denied_fr));
    assert_eq!(body(&denied_fr)["error"]["code"], "permission_denied", "{}", body(&denied_fr));
    let expected_fr = culprit_model::i18n::scope("fr", || culprit_model::t!("engine.agent.capture_requires_query"));
    assert_ne!(expected_fr, expected_en);
    // Tool handling establishes English before the handler runs, so a French caller scope does not change the reply.
    assert_eq!(body(&denied_fr)["error"]["message"], expected_en);
    assert_eq!(
        counter_reader.0.load(Ordering::SeqCst),
        0,
        "unprojected analysis on Stats must be refused before invoking LocalCaptureReader"
    );

    // 2. On Stats, raw observation_id and malformed non-token input are refused with NotFound BEFORE any reader call
    //    and match absent-token NotFound verbatim, while the keyed ObservationId token succeeds, masks blocking and
    //    non-empty metadata_queue prose/explanations, and keys references.
    let (source, rows) = metadata_queue_evidence(MetadataQueueCase::Observed);
    let mut host =
        Host::with_saved_connection(culprit_portable_roster::engine_ids::POSTGRES, "postgres://reader@localhost/shop");
    host.server.ws.set_agent_access("local-evidence", AgentAccess::Stats).unwrap();
    let admitted = host.server.ws.agent_read("local-evidence").unwrap();
    let saved = admitted.local_capture_route();
    let route = CaptureRoute { id: saved.id, generation: saved.generation };
    let masker = admitted.identity_masker().unwrap();
    let blocking_fixture = LocalCaptureFixture::with_shutdown_on(source, rows, SourceShutdown::Quiescent, route).await;
    drop(admitted);
    let counting_reader = Arc::new(CountingOutboxReader {
        inner: OutboxCaptureReader::delivery(
            blocking_fixture.outbox.as_ref().unwrap().delivery(),
            CompletedCaptureBudget::default(),
            Arc::new(culprit_portable_roster::builtin_roster()),
        )
        .unwrap(),
        analyze_calls: AtomicUsize::new(0),
        list_calls: AtomicUsize::new(0),
    });
    host.server = host.server.clone().with_local_captures(counting_reader.clone());
    let raw_id = blocking_fixture.manifest.capture.observation_id.clone();
    let valid_token = masker.mask(culprit_model::SensitiveKind::ObservationId, &raw_id);
    let absent_token = masker.mask(culprit_model::SensitiveKind::ObservationId, "absent-capture-id");

    let call_blocking = |id: &str| {
        let server = host.server.clone();
        let args = json!({
            "connection": "local-evidence",
            "observation_id": id,
            "analysis": "blocking",
        })
        .as_object()
        .unwrap()
        .clone();
        async move { server.handle("fixture", LOCAL_CAPTURE_TOOL, args).await }
    };

    let raw_reply = call_blocking(&raw_id).await;
    assert_eq!(
        (counting_reader.list_calls.load(Ordering::SeqCst), counting_reader.analyze_calls.load(Ordering::SeqCst)),
        (0, 0),
        "raw non-token observation_id must be refused before any LocalCaptureReader call"
    );
    let malformed_reply = call_blocking("not-a-valid-token").await;
    assert_eq!(
        (counting_reader.list_calls.load(Ordering::SeqCst), counting_reader.analyze_calls.load(Ordering::SeqCst)),
        (0, 0),
        "malformed non-token observation_id must be refused before any LocalCaptureReader call"
    );
    let absent_reply = call_blocking(&absent_token).await;
    assert_eq!(
        counting_reader.analyze_calls.load(Ordering::SeqCst),
        0,
        "absent observation token must not invoke LocalCaptureReader::analyze"
    );
    assert_eq!(raw_reply.is_error, Some(true), "raw observation_id must be refused on Stats: {}", body(&raw_reply));
    assert_eq!(body(&raw_reply)["error"]["code"], "not_found", "{}", body(&raw_reply));
    assert_eq!(
        serde_json::to_value(&raw_reply).unwrap(),
        serde_json::to_value(&malformed_reply).unwrap(),
        "raw observation_id and malformed id must produce identical NotFound replies on Stats"
    );
    assert_eq!(
        serde_json::to_value(&raw_reply).unwrap(),
        serde_json::to_value(&absent_reply).unwrap(),
        "raw observation_id and absent token must produce identical NotFound replies on Stats"
    );

    let token_reply = call_blocking(&valid_token).await;
    assert_ne!(
        token_reply.is_error,
        Some(true),
        "keyed observation token must succeed on Stats: {}",
        body(&token_reply)
    );
    assert_eq!(counting_reader.analyze_calls.load(Ordering::SeqCst), 1);
    let payload = body(&token_reply);
    assert_stats_blocking_prose(&payload["blocking"], &masker);
    // References under Stats must be keyed tokens (`redacted-...`), never bare unkeyed SHA-256 hex digests.
    for ptr in ["/original/reference", "/followup/reference"] {
        let reference = payload.pointer(ptr).and_then(Value::as_str).unwrap_or_default();
        assert!(
            reference.starts_with("redacted-"),
            "{ptr} must use keyed IdentityMasker token on Stats, got `{reference}`"
        );
    }
    let chains = payload["blocking"]["chains"].as_array().expect("blocking.chains array");
    assert!(!chains.is_empty(), "MetadataQueueCase::Observed must populate blocking.chains");
    for chain in chains {
        let reference = chain["reference"].as_str().unwrap_or_default();
        assert!(
            reference.starts_with("redacted-"),
            "blocking chain reference must use keyed IdentityMasker token on Stats, got `{reference}`"
        );
    }

    // 3. Snapshot entry_reference uses keyed IdentityMasker tokens on Stats and unkeyed SHA-256 hex on Query.
    let (jobs_source, jobs_rows) = jobs_evidence(JobsCase::Failed);
    let jobs_admitted = host.server.ws.agent_read("local-evidence").unwrap();
    let jobs_saved = jobs_admitted.local_capture_route();
    let jobs_route = CaptureRoute { id: jobs_saved.id, generation: jobs_saved.generation };
    let jobs_fixture =
        LocalCaptureFixture::with_shutdown_on(jobs_source, jobs_rows, SourceShutdown::Quiescent, jobs_route).await;
    drop(jobs_admitted);
    host.server = host.server.clone().with_local_captures(Arc::new(
        OutboxCaptureReader::delivery(
            jobs_fixture.outbox.as_ref().unwrap().delivery(),
            CompletedCaptureBudget::default(),
            Arc::new(culprit_portable_roster::builtin_roster()),
        )
        .unwrap(),
    ));
    let jobs_raw_id = jobs_fixture.manifest.capture.observation_id.clone();
    let jobs_token = masker.mask(culprit_model::SensitiveKind::ObservationId, &jobs_raw_id);
    let jobs_stats_args = json!({
        "connection": "local-evidence",
        "observation_id": jobs_token,
        "analysis": "jobs",
    });
    let jobs_stats =
        host.server.handle("fixture", LOCAL_CAPTURE_TOOL, jobs_stats_args.as_object().unwrap().clone()).await;
    assert_ne!(jobs_stats.is_error, Some(true), "jobs capture on Stats failed: {}", body(&jobs_stats));
    let stats_entries = body(&jobs_stats)["jobs"]["entries"].as_array().expect("jobs.entries array").clone();
    assert!(!stats_entries.is_empty(), "JobsCase::Failed must populate jobs.entries");
    for entry in &stats_entries {
        let reference = entry["reference"].as_str().unwrap_or_default();
        assert!(
            reference.starts_with("redacted-"),
            "jobs entry_reference must use keyed IdentityMasker token on Stats, got `{reference}`"
        );
    }
    host.server.ws.set_agent_access("local-evidence", AgentAccess::Query).unwrap();
    // A grant change issues a new capture generation, so Query reads an original sealed on that generation.
    let (jobs_source, jobs_rows) = jobs_evidence(JobsCase::Failed);
    let jobs_admitted = host.server.ws.agent_read("local-evidence").unwrap();
    let jobs_saved = jobs_admitted.local_capture_route();
    let jobs_route = CaptureRoute { id: jobs_saved.id, generation: jobs_saved.generation };
    let jobs_fixture =
        LocalCaptureFixture::with_shutdown_on(jobs_source, jobs_rows, SourceShutdown::Quiescent, jobs_route).await;
    drop(jobs_admitted);
    host.server = host.server.clone().with_local_captures(Arc::new(
        OutboxCaptureReader::delivery(
            jobs_fixture.outbox.as_ref().unwrap().delivery(),
            CompletedCaptureBudget::default(),
            Arc::new(culprit_portable_roster::builtin_roster()),
        )
        .unwrap(),
    ));
    let jobs_query_args = json!({
        "connection": "local-evidence",
        "observation_id": jobs_fixture.manifest.capture.observation_id,
        "analysis": "jobs",
    });
    let jobs_query =
        host.server.handle("fixture", LOCAL_CAPTURE_TOOL, jobs_query_args.as_object().unwrap().clone()).await;
    assert_ne!(jobs_query.is_error, Some(true), "jobs capture on Query failed: {}", body(&jobs_query));
    let query_entries = body(&jobs_query)["jobs"]["entries"].as_array().expect("jobs.entries array").clone();
    assert_eq!(query_entries.len(), stats_entries.len());
    let query_ref = query_entries[0]["reference"].as_str().unwrap_or_default();
    assert!(!query_ref.starts_with("redacted-"), "Query entry_reference should remain unmasked digest: {query_ref}");
    assert_ne!(query_ref, stats_entries[0]["reference"].as_str().unwrap_or_default());
}

#[tokio::test]
async fn analyze_capture_on_stats_with_uninitialized_outbox_returns_same_not_found_for_raw_and_absent_token() {
    use culprit_native_collector::collector::outbox::CompletedCaptureBudget;
    use culprit_workspace::OutboxCaptureReader;

    let mut host = Host::new();
    let uninitialized_dir = host.directory.join("never-initialized-outbox");
    host.server = host.server.clone().with_local_captures(Arc::new(
        OutboxCaptureReader::directory(
            uninitialized_dir,
            CompletedCaptureBudget::default(),
            Arc::new(culprit_portable_roster::builtin_roster()),
        )
        .unwrap(),
    ));
    host.server.ws.set_agent_access("local-evidence", AgentAccess::Stats).unwrap();

    let raw_args = json!({
        "connection": "local-evidence",
        "observation_id": "missing",
        "analysis": "jobs",
    });
    let absent_token_args = json!({
        "connection": "local-evidence",
        "observation_id": format!("redacted-{}", "0".repeat(64)),
        "analysis": "jobs",
    });
    let raw_reply = host.server.handle("fixture", LOCAL_CAPTURE_TOOL, raw_args.as_object().unwrap().clone()).await;
    let token_reply =
        host.server.handle("fixture", LOCAL_CAPTURE_TOOL, absent_token_args.as_object().unwrap().clone()).await;
    assert_eq!(raw_reply.is_error, Some(true), "{}", body(&raw_reply));
    assert_eq!(token_reply.is_error, Some(true), "{}", body(&token_reply));
    assert_eq!(body(&raw_reply)["error"]["code"], "not_found");
    assert_eq!(
        body(&token_reply),
        body(&raw_reply),
        "absent valid-shaped token on uninitialized outbox must match raw-id NotFound reply"
    );
}

#[tokio::test]
async fn analyze_capture_enforces_roster_admission_and_captured_engine_equality() {
    use culprit_native_collector::collector::analytical::test_support::{LocalCaptureFixture, SourceAcquisitionCase};
    use culprit_native_collector::collector::outbox::CompletedCaptureBudget;
    use culprit_workspace::{LocalCaptureRoute, LocalCapturedAnalysis, OutboxCaptureReader};
    use std::sync::Mutex;

    // 1. Saved connection whose engine (MSSQL) is excluded from the host's roster must be refused
    // before invoking the local capture reader.
    let dir = std::env::temp_dir().join(format!(
        "culprit-mcp-local-capture-roster-{}-{}",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
    ));
    let secrets = Arc::new(culprit_workspace::secrets::Memory::default());
    let ws_full =
        Workspace::create_in(&dir, Arc::new(culprit_portable_roster::builtin_roster()), secrets.clone()).unwrap();
    ws_full
        .connections()
        .add(NewConnection {
            name: "mssql-conn".into(),
            input: "Server=localhost,14333;Database=fixture".into(),
            engine: Some(culprit_portable_roster::engine_ids::MSSQL),
            auth: Some(AuthKind::PASSWORD),
            ..Default::default()
        })
        .unwrap();
    ws_full.set_agent_access("mssql-conn", AgentAccess::Query).unwrap();
    drop(ws_full);

    let pg_only =
        Arc::new(culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap());
    let ws_pg = Arc::new(Workspace::open_in(&dir, pg_only).with_secrets(secrets).unwrap());
    let calls = Arc::new(AtomicUsize::new(0));
    struct CountingReader(Arc<AtomicUsize>);
    impl LocalCaptureReader for CountingReader {
        fn timeout(&self) -> Duration {
            Duration::from_secs(1)
        }
        fn analyze<'a>(&'a self, _: LocalCaptureRequest<'a>) -> LocalCaptureTask<'a> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Err(DeliveryProblem::Integrity.error()) })
        }
    }
    let server_pg =
        CulpritMcp::new(ws_pg, crate::Options::default()).with_local_captures(Arc::new(CountingReader(calls.clone())));
    let args = json!({
        "connection": "mssql-conn",
        "observation_id": "a".repeat(32),
        "analysis": "source_overhead",
    });
    let reply = server_pg.handle("fixture", LOCAL_CAPTURE_TOOL, args.as_object().unwrap().clone()).await;
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(
        reply.is_error,
        Some(true),
        "analyze_capture must refuse connection whose engine is excluded from roster: {}",
        body(&reply)
    );
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "reader must not be invoked when saved connection engine is unadmitted"
    );

    // 2. Saved connection is POSTGRES (full roster), custom LocalCaptureReader returns an MSSQL
    // capture -> analyze_capture must refuse engine mismatch.
    let fixture = LocalCaptureFixture::source_acquisition(SourceAcquisitionCase::Complete).await;
    let outbox_reader = OutboxCaptureReader::delivery(
        fixture.outbox.as_ref().unwrap().delivery(),
        CompletedCaptureBudget::default(),
        Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .unwrap();
    struct ForeignEngineReader(Arc<Mutex<Option<LocalCapturedAnalysis>>>);
    impl ForeignEngineReader {
        fn reply(&self) -> LocalCaptureTask<'_> {
            let value = self.0.lock().unwrap().take();
            Box::pin(async move { value.ok_or_else(|| DeliveryProblem::Integrity.error()) })
        }
    }
    impl LocalCaptureReader for ForeignEngineReader {
        fn timeout(&self) -> Duration {
            Duration::from_secs(1)
        }
        fn analyze<'a>(&'a self, _: LocalCaptureRequest<'a>) -> LocalCaptureTask<'a> {
            self.reply()
        }
    }
    struct Unchecked(ForeignEngineReader);
    impl LocalCaptureReader for Unchecked {
        fn timeout(&self) -> Duration {
            self.0.timeout()
        }
        fn analyze<'a>(&'a self, _: LocalCaptureRequest<'a>) -> LocalCaptureTask<'a> {
            panic!("this reader only accepts authorized requests")
        }
        fn analyze_authorized<'a>(
            &'a self,
            _: culprit_workspace::AuthorizedLocalCaptureRequest<'a>,
        ) -> LocalCaptureTask<'a> {
            self.0.reply()
        }
    }

    let mut host = Host::with_saved_connection(
        culprit_portable_roster::engine_ids::POSTGRES,
        "postgres://reader@localhost:5432/fixture",
    );
    host.server.ws.set_agent_access("local-evidence", AgentAccess::Query).unwrap();
    let args = json!({
        "connection": "local-evidence",
        "observation_id": fixture.manifest.capture.observation_id,
        "analysis": "source_overhead",
    });
    for override_authorization in [false, true] {
        let guard = culprit_model::limits::OperationGuard::new(outbox_reader.timeout()).unwrap();
        let mssql_analysis = outbox_reader
            .analyze(LocalCaptureRequest {
                route: Some(LocalCaptureRoute {
                    id: "local-evidence",
                    generation: culprit_native_collector::collector::analytical::test_support::FIXTURE_ROUTE_GENERATION,
                }),
                connection: "local-evidence",
                observation_id: &fixture.manifest.capture.observation_id,
                analysis: LocalCaptureAnalysisKind::SourceOverhead,
                operation: guard.handle(),
            })
            .await
            .unwrap();

        let payload = Arc::new(Mutex::new(Some(mssql_analysis)));
        let reader = ForeignEngineReader(payload.clone());
        let reader: Arc<dyn LocalCaptureReader> =
            if override_authorization { Arc::new(Unchecked(reader)) } else { Arc::new(reader) };
        host.server = host.server.clone().with_local_captures(reader);
        let reply = host.server.handle("fixture", LOCAL_CAPTURE_TOOL, args.as_object().unwrap().clone()).await;
        assert_eq!(
            reply.is_error,
            Some(true),
            "analyze_capture must refuse MSSQL capture returned for a POSTGRES connection: {}",
            body(&reply)
        );
        assert!(payload.lock().unwrap().is_none(), "must reject the returned capture");
    }
}

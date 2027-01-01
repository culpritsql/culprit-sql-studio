use culprit_model::Secret;
use culprit_portable_roster::engine_ids;
use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use culprit_core::LiveState;
use culprit_model::{
    AuthKind, Environment, ServerInfo,
    error::{Error, ErrorCode, Result},
    interactive::{ExplainMode, ResultSet},
    snapshot_options::SnapshotOptions,
};
use culprit_portable_roster::BuiltinPlan as Plan;
use culprit_workspace::{
    EventsRequest, NewConnection, Provider, ProviderReads, ServerStatement, Workspace,
    secrets::{Memory, SecretStore},
    store::Store,
};

fn home(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("culprit-services-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

#[cfg(all(feature = "postgres", feature = "yugabyte"))]
#[tokio::test]
#[ignore = "requires dev/yugabyte and CULPRIT_YSQL_TEST_PORT"]
async fn live_native_workspace_session_progress_and_cancel() {
    use culprit_model::SessionAction;
    use culprit_pgwire_host::{INTERACTIVE, query_one};
    use culprit_protocol::connection::ConnectionSpec;
    let dir = home("native-session-routing");
    let port: u16 = std::env::var("CULPRIT_YSQL_TEST_PORT").expect("set CULPRIT_YSQL_TEST_PORT").parse().unwrap();
    let mut spec = ConnectionSpec {
        engine: Some(engine_ids::YUGABYTE),
        host: "127.0.0.1".into(),
        port: Some(port),
        user: Some("yugabyte".into()),
        database: Some("culprit_yugabyte".into()),
        environment: Environment::Local,
        ..Default::default()
    };
    spec.options.insert("sslmode".into(), "disable".into());
    let wrong = culprit_postgres_provider::PostgresProvider::new(&ConnectionSpec {
        engine: Some(engine_ids::POSTGRES),
        ..spec.copy_with_credentials()
    })
    .unwrap()
    .probe()
    .await
    .unwrap_err();
    assert_eq!(wrong.code, ErrorCode::InvalidInput);
    assert!(wrong.hint.as_deref().unwrap().contains("--engine yugabyte"));
    let roster = culprit_portable_roster::builtin_subset(&[engine_ids::YUGABYTE]).unwrap();
    let owner = roster.require(&engine_ids::YUGABYTE).unwrap();
    let connector = culprit_yugabyte_provider::native_test_connector(&spec, owner).unwrap();
    let session = connector.connect_settled(INTERACTIVE).await.unwrap();
    session.client().batch_execute("SET application_name='culprit_native_workspace_test'").await.unwrap();
    let row = query_one(
        session.client(),
        "SELECT pg_backend_pid()::text AS pid,
        to_char(backend_start AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS started
        FROM pg_stat_activity WHERE pid=pg_backend_pid()",
    )
    .await
    .unwrap()
    .unwrap();
    let mut reader = culprit_pgwire_host::BorrowedQuery(session.client());
    let probe = culprit_yugabyte_knowledge::reads::probe::read_from(&mut reader).await.unwrap();
    let original_id = format!("{}/{}/{}", probe.node.unwrap(), row.string("pid"), row.string("started"));
    let (node, pid, generation) = culprit_yugabyte_portable::session_target(&original_id).unwrap();
    let id = owner.spec().live_session_id(&format!("{node}/{pid}"), &generation);
    let ws = Workspace::create_in(&dir, Arc::new(roster), Arc::new(Memory::default())).unwrap();
    ws.connections()
        .add(NewConnection {
            name: "native-session-test".into(),
            input: format!("yugabyte://yugabyte@127.0.0.1:{port}/culprit_yugabyte?sslmode=disable").into(),
            environment: Environment::Local,
            auth: Some(AuthKind::NONE),
            ..Default::default()
        })
        .unwrap();
    let sleeping = tokio::spawn(async move {
        let stopped = session.client().batch_execute("SELECT pg_sleep(10)").await;
        session.close(()).await.unwrap();
        stopped
    });
    let observed = async {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
        let progress = loop {
            let progress = ws
                .execution()
                .query_progress(&ws.connections().select("native-session-test").unwrap(), &id, false)
                .await?;
            if progress.running == Some(true) || tokio::time::Instant::now() >= deadline {
                break progress;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        };
        let original = ws
            .execution()
            .live(&ws.connections().select("native-session-test").unwrap())
            .await?
            .view()
            .action_request_in(&id, SessionAction::Cancel, crate::fixture_admission::fixture_roster())?;
        assert_eq!(
            ws.execution()
                .interrupt_session(&ws.connections().select("native-session-test").unwrap(), &original)
                .await?,
            culprit_protocol::SessionActionOutcome::SignalSent
        );
        Ok::<_, Error>(progress)
    }
    .await;
    // Await the bounded owned workload even on refusal; never mint an ID-only cleanup action or retry an uncertain signal.
    let stopped = sleeping.await.unwrap();
    drop(ws);
    let _ = std::fs::remove_dir_all(dir);
    let progress = observed.unwrap();
    assert_eq!(progress.session, id);
    assert_eq!(progress.engine, engine_ids::YUGABYTE);
    assert!(progress.running == Some(true) && progress.statement.as_deref().is_some_and(|s| s.contains("pg_sleep")));
    assert!(
        stopped.is_err_and(|e| e.code().is_some_and(|code| code.code() == "57014")),
        "only the verified test backend should be canceled"
    );
}

#[derive(Clone)]
struct ParserProvider {
    types: Vec<String>,
    reject_read: bool,
    calls: Arc<Mutex<Vec<(String, usize)>>>,
    period_population: Arc<Mutex<Option<Option<culprit_model::identity::NativeIdentity>>>>,
}

#[async_trait]
impl culprit_workspace::ScanSource for ParserProvider {
    fn engine(&self) -> culprit_model::Engine {
        culprit_portable_roster::builtin_roster().require(&(engine_ids::MSSQL)).unwrap()
    }
    fn source_shutdown(&self) -> culprit_protocol::SourceShutdown {
        culprit_protocol::SourceShutdown::Quiescent
    }
    async fn probe(&self) -> Result<ServerInfo> {
        Err(Error::invalid("not used by these operations"))
    }
    async fn acquire(&self, _: &str, _: &SnapshotOptions) -> Result<culprit_core::SnapshotAcquisition> {
        Err(Error::invalid("not used"))
    }
}

#[async_trait]
impl ProviderReads for ParserProvider {
    async fn period_stats(
        &self,
        baseline: &culprit_model::changes::Period,
        recent: &culprit_model::changes::Period,
        population: Option<&culprit_model::identity::NativeIdentity>,
    ) -> Result<Option<culprit_model::changes::PeriodData>> {
        self.calls.lock().unwrap().push((format!("periods:{population:?}"), 0));
        Ok(Some(culprit_model::changes::PeriodData {
            source: culprit_model::workload::TimelineSource::IntervalHistory,
            population: self.period_population.lock().unwrap().clone().unwrap_or_else(|| population.cloned()),
            baseline: baseline.clone(),
            recent: recent.clone(),
            baseline_total: Default::default(),
            recent_total: Default::default(),
            baseline_coverage: 1.0,
            recent_coverage: Some(1.0),
            recorded_until: None,
            queries: Vec::new(),
            notes: Vec::new(),
            unavailable: None,
            periods_from_scans: None,
        }))
    }
    async fn recorded_changes_in(
        &self,
        _: &str,
        _engine: culprit_model::engine_access::EngineAccess,
    ) -> Result<Vec<culprit_core::ChangeEvent>> {
        Err(Error::new(ErrorCode::AuthFailed, "test authentication failure"))
    }
}

#[async_trait]
impl culprit_workspace::QuerySession for ParserProvider {
    async fn live(&self) -> Result<LiveState> {
        Ok(crate::session_actions::support::live(engine_ids::MSSQL, "123"))
    }
    async fn explain(&self, sql: &str, _: ExplainMode) -> Result<Plan> {
        self.calls.lock().unwrap().push((format!("explain: {sql}"), 0));
        Err(Error::invalid("a refused measurement must never reach this method"))
    }
    async fn run(&self, sql: &str, limit: usize) -> Result<ResultSet> {
        self.calls.lock().unwrap().push((sql.into(), limit));
        if self.reject_read {
            return Err(Error::new(ErrorCode::AuthFailed, "test authentication failure"));
        }
        Ok(ResultSet { columns: Vec::new(), rows: Vec::new(), truncated: false, elapsed_ms: 0.0, messages: Vec::new() })
    }
}

#[async_trait]
impl Provider for ParserProvider {
    async fn statement_types(&self, _: &str) -> Result<Option<Vec<ServerStatement>>> {
        Ok(Some(
            self.types
                .iter()
                .map(|label| {
                    ServerStatement::for_engine(
                        crate::fixture_admission::fixture_engine(engine_ids::MSSQL),
                        label.clone(),
                    )
                })
                .collect(),
        ))
    }
    fn session_actions(&self) -> Vec<culprit_model::SessionAction> {
        vec![culprit_model::SessionAction::Terminate]
    }
    async fn interrupt_session(
        &self,
        _: &culprit_protocol::SessionActionTarget,
        _: culprit_model::SessionAction,
    ) -> Result<culprit_protocol::SessionActionOutcome> {
        Err(Error::new(ErrorCode::AuthFailed, "test authentication failure"))
    }
}

fn workspace(tag: &str, types: &[&str], reject_read: bool) -> (Workspace, ParserProvider, PathBuf) {
    workspace_with_secrets(tag, types, reject_read, Arc::new(Memory::default()))
}

fn workspace_with_secrets(
    tag: &str,
    types: &[&str],
    reject_read: bool,
    secrets: Arc<dyn SecretStore>,
) -> (Workspace, ParserProvider, PathBuf) {
    let dir = home(tag);
    let provider = ParserProvider {
        types: types.iter().map(|s| (*s).into()).collect(),
        reject_read,
        calls: Arc::new(Mutex::new(Vec::new())),
        period_population: Arc::new(Mutex::new(None)),
    };
    let replay = provider.clone();
    let ws = Workspace::create_in(&dir, Arc::new(culprit_portable_roster::builtin_roster()), secrets)
        .unwrap()
        .with_provider(
            engine_ids::MSSQL,
            culprit_workspace::ProviderRegistration::new(
                engine_ids::MSSQL,
                Arc::new(move |_, _context| Ok(Box::new(replay.clone()) as Box<dyn Provider>)),
                culprit_workspace::ProviderConstructionPolicy::DeferredNativeWork,
                Vec::new(),
            )
            .unwrap(),
        )
        .unwrap();
    (ws, provider, dir)
}

#[tokio::test]
async fn period_comparisons_preserve_exact_source_population_and_reject_substitutes() {
    use culprit_model::{error_detail::CollectionStop, identity::NativeIdentity};
    use culprit_workspace::changes::ChangeRequest;
    let (ws, provider, dir) = workspace("period-population", &["SELECT"], false);
    add(&ws, "shop", None);
    let request =
        ChangeRequest { workload_population: Some(NativeIdentity::new("7")), cloud: Some(false), ..Default::default() };
    let result = ws.timeline().changes(&ws.connections().select("shop").unwrap(), &request).await.unwrap();
    assert_eq!(result.population, request.workload_population);
    assert_eq!(provider.calls.lock().unwrap().len(), 1);
    for actual in [None, Some(NativeIdentity::new("1")), Some(NativeIdentity::new(""))] {
        *provider.period_population.lock().unwrap() = Some(actual);
        let error = ws.timeline().changes(&ws.connections().select("shop").unwrap(), &request).await.unwrap_err();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn invalid_period_population_is_rejected_before_connection_or_provider_work() {
    use culprit_model::identity::NativeIdentity;
    use culprit_workspace::changes::ChangeRequest;
    let (ws, provider, dir) = workspace("invalid-period-population", &["SELECT"], false);
    add(&ws, "shop", None);
    let request =
        ChangeRequest { workload_population: Some(NativeIdentity::new("bad\nidentity")), ..Default::default() };
    assert_eq!(
        ws.timeline().changes(&ws.connections().select("shop").unwrap(), &request).await.unwrap_err().code,
        ErrorCode::InvalidInput
    );
    assert!(provider.calls.lock().unwrap().is_empty());
    let _ = std::fs::remove_dir_all(dir);
}

fn add(ws: &Workspace, name: &str, password: Option<&str>) {
    ws.connections()
        .add(NewConnection {
            name: name.into(),
            input: "mssql://reader@service.invalid:1433/shop".into(),
            environment: Environment::Production,
            auth: Some(AuthKind::PASSWORD),
            password: password.map(Into::into),
            ..Default::default()
        })
        .unwrap();
}

#[tokio::test]
async fn server_parser_refusal_never_reaches_a_read_or_measured_execution() {
    for (tag, types, explain_error) in [
        ("several-statements", vec!["SELECT", "UPDATE"], ErrorCode::InvalidInput),
        ("write-shaped-read", vec!["SELECT INTO"], ErrorCode::PermissionDenied),
    ] {
        let (ws, provider, dir) = workspace(tag, &types, false);
        add(&ws, "shop", None);
        assert_eq!(
            ws.execution().run_read("shop", "SELECT id FROM orders", 10).await.unwrap_err().code,
            ErrorCode::PermissionDenied
        );
        assert_eq!(
            ws.execution()
                .explain(&ws.connections().select("shop").unwrap(), "SELECT id FROM orders", ExplainMode::Analyze)
                .await
                .unwrap_err()
                .code,
            explain_error
        );
        assert!(provider.calls.lock().unwrap().is_empty());
        std::fs::remove_dir_all(dir).unwrap();
    }
}

#[tokio::test]
async fn a_confirmed_server_read_on_production_passes_single_statement_and_limit_to_provider() {
    let (ws, provider, dir) = workspace("read-transaction", &["SELECT"], false);
    add(&ws, "shop", None);
    ws.execution().run("shop", "SELECT id FROM orders", 17, false).await.unwrap();
    let calls = provider.calls.lock().unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].1, 17);
    assert_eq!(calls[0].0, "SELECT id FROM orders");
    drop(calls);
    std::fs::remove_dir_all(dir).unwrap();
}

#[derive(Default)]
struct ObservedSecrets {
    values: Memory,
    forgotten: Mutex<Vec<String>>,
}

impl SecretStore for ObservedSecrets {
    fn get(&self, name: &str) -> Result<Option<Secret>> {
        self.values.get(name)
    }
    fn set(&self, name: &str, value: &Secret) -> Result<()> {
        self.values.set(name, value)
    }
    fn delete(&self, name: &str) -> Result<()> {
        self.values.delete(name)
    }
    fn forget(&self, name: &str) {
        self.forgotten.lock().unwrap().push(name.into());
    }
}

#[tokio::test]
async fn an_execution_authentication_failure_forgets_only_that_connections_cached_secret() {
    let secrets = Arc::new(ObservedSecrets::default());
    let (ws, _, dir) = workspace_with_secrets("rejected-secret", &["SELECT"], true, secrets.clone());
    add(&ws, "first", Some("first-test-secret"));
    add(&ws, "second", Some("second-test-secret"));
    let store = Store::new(ws.paths());
    let first_account = store.get("first").unwrap().password_account.unwrap();
    let second_account = store.get("second").unwrap().password_account.unwrap();
    assert_eq!(ws.execution().run_read("first", "SELECT 1", 1).await.unwrap_err().code, ErrorCode::AuthFailed);
    assert_eq!(*secrets.forgotten.lock().unwrap(), vec![first_account.clone()]);
    // Invalidating an in-process cache must not delete either backing credential.
    assert!(secrets.get(&first_account).unwrap().is_some());
    assert!(secrets.get(&second_account).unwrap().is_some());
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn session_and_optional_event_authentication_failures_invalidate_only_the_rejected_cache() {
    for events in [false, true] {
        let secrets = Arc::new(ObservedSecrets::default());
        let tag = if events { "event-secret" } else { "session-secret" };
        let (ws, _, dir) = workspace_with_secrets(tag, &["SELECT"], false, secrets.clone());
        ws.connections()
            .add(NewConnection {
                name: "first".into(),
                input: "mssql://reader@service.invalid:1433/shop".into(),
                environment: Environment::Development,
                auth: Some(AuthKind::PASSWORD),
                password: Some("first-test-secret".into()),
                ..Default::default()
            })
            .unwrap();
        add(&ws, "second", Some("second-test-secret"));
        let store = Store::new(ws.paths());
        let first_account = store.get("first").unwrap().password_account.unwrap();
        let second_account = store.get("second").unwrap().password_account.unwrap();
        if events {
            let out = ws
                .timeline()
                .changes(
                    &ws.connections().select("first").unwrap(),
                    &culprit_workspace::changes::ChangeRequest { cloud: Some(false), ..Default::default() },
                )
                .await
                .unwrap();
            assert!(out.notes.iter().any(|n| n.contains("Database change events were unavailable")));
            assert!(out.notes.iter().all(|note| !note.contains("test authentication failure")));
        } else {
            let request = ws
                .execution()
                .live(&ws.connections().select("first").unwrap())
                .await
                .unwrap()
                .view()
                .action_request_in(
                    "123",
                    culprit_model::SessionAction::Terminate,
                    crate::fixture_admission::fixture_roster(),
                )
                .unwrap();
            assert_eq!(
                ws.execution()
                    .interrupt_session(&ws.connections().select("first").unwrap(), &request)
                    .await
                    .unwrap_err()
                    .code,
                ErrorCode::AuthFailed
            );
        }
        assert_eq!(*secrets.forgotten.lock().unwrap(), vec![first_account.clone()]);
        assert!(secrets.get(&first_account).unwrap().is_some());
        assert!(secrets.get(&second_account).unwrap().is_some());
        std::fs::remove_dir_all(dir).unwrap();
    }
}

#[cfg(any(feature = "mssql", feature = "mysql", feature = "postgres"))]
#[test]
fn failed_auxiliary_sessions_leave_checks_unassessed_even_without_a_capability_lock() {
    use culprit_core::{SnapshotDraft as Snapshot, coverage::CoverageExt as _};

    #[cfg(feature = "mysql")]
    const SIGNAL_READS: [culprit_model::Source; 11] = {
        use culprit_mysql_knowledge::reads::sources::*;
        [
            QUERY_ERRORS,
            HISTOGRAMS,
            TRIGGERS,
            PARTITIONS,
            FILE_LATENCY,
            CONNECTIONS,
            SERVER_VARIABLES,
            REPLICATION,
            REDO_PRESSURE,
            CLUSTER_HEALTH,
            SEQUENCE_CAPACITY,
        ]
    };
    let groups = [
        #[cfg(feature = "postgres")]
        (include_str!("../../../fixtures/postgres-demo.json"), culprit_postgres_provider::sources::MISC, "config"),
        #[cfg(feature = "mysql")]
        (include_str!("../../../fixtures/mysql-demo.json"), &SIGNAL_READS, "config"),
        #[cfg(feature = "mysql")]
        (include_str!("../../../fixtures/mysql-demo.json"), culprit_mysql_provider::sources::MISC, "config"),
        #[cfg(feature = "mssql")]
        (
            include_str!("../../../fixtures/mssql-demo.json"),
            std::slice::from_ref(&culprit_mssql_provider::sources::SETTINGS),
            "config",
        ),
        #[cfg(feature = "mssql")]
        (
            include_str!("../../../fixtures/mssql-demo.json"),
            std::slice::from_ref(&culprit_mssql_provider::sources::CONSTRAINTS),
            "untrusted-constraint",
        ),
    ];
    for (fixture, sources, check) in groups {
        let mut snapshot: Snapshot = serde_json::from_str(fixture).unwrap();
        // The session that would have read them was lost: none of its sources was recorded before it failed.
        snapshot.sources.retain(|o| !sources.iter().any(|s| culprit_model::coverage::same_source(&o.source, s.name)));
        let mut coverage = culprit_model::coverage::Coverage::default();
        coverage.sources_failed(sources, &Error::internal("auxiliary session was lost"));
        coverage.append_to(&mut snapshot);
        for source in sources {
            assert_eq!(
                snapshot.source_outcome(source.name).unwrap().state,
                culprit_model::coverage::SourceState::Unavailable
            );
        }
        let engine = snapshot.server.engine.clone();
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine)).unwrap();
        let owner = roster.require(&engine).unwrap();
        let report = culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap();
        assert!(report.check_absence_problem(check).is_some(), "{check} cannot claim a clean result");
    }
}

#[tokio::test]
async fn event_services_keep_identical_aliases_in_separate_workspace_stores() {
    let (a, _, dir_a) = workspace("events-a", &["SELECT"], false);
    let (b, _, dir_b) = workspace("events-b", &["SELECT"], false);
    add(&a, "shop", None);
    add(&b, "shop", None);
    let at_a = (chrono::Utc::now() - chrono::Duration::minutes(2)).to_rfc3339();
    let at_b = (chrono::Utc::now() - chrono::Duration::minutes(1)).to_rfc3339();
    let mark_a =
        a.timeline().mark(&a.connections().select("shop").unwrap(), "Deployment A", Some(&at_a), "test").unwrap();
    let mark_b =
        b.timeline().mark(&b.connections().select("shop").unwrap(), "Deployment B", Some(&at_b), "test").unwrap();
    let request = EventsRequest { cloud: Some(false), ..Default::default() };
    let events_a = a.timeline().events(&a.connections().select("shop").unwrap(), &request).await.unwrap().events;
    let events_b = b.timeline().events(&b.connections().select("shop").unwrap(), &request).await.unwrap().events;
    assert!(events_a.iter().any(|e| e.id == mark_a.event().id));
    assert!(!events_a.iter().any(|e| e.id == mark_b.event().id));
    assert!(events_b.iter().any(|e| e.id == mark_b.event().id));
    assert!(!events_b.iter().any(|e| e.id == mark_a.event().id));
    std::fs::remove_dir_all(dir_a).unwrap();
    std::fs::remove_dir_all(dir_b).unwrap();
}

#[test]
fn an_installed_provider_lists_the_sources_its_engine_declares() {
    use culprit_core::{SnapshotOptIn, source_id};
    use culprit_model::coverage::Source;
    for (key, id) in source_id::exported_catalog() {
        assert!(source_id::ALL.contains(id), "UI source {key} has no declared ID {id}");
    }
    let roster = culprit_portable_roster::builtin_roster();
    for owner in roster.engines() {
        let engine = owner.id();
        let sources = culprit_workspace::registry::sources(engine.clone());
        let declared = culprit_core::own_policies(&owner.id()).sources;
        if sources.is_empty() {
            assert!(
                matches!(culprit_workspace::registry::registration(engine.clone()), Err(error) if error.code == ErrorCode::Unsupported),
                "{engine:?} has a registered provider without source declarations"
            );
        } else {
            assert_eq!(sources, declared.described, "{engine:?}");
        }
        for opt_in in SnapshotOptIn::declared() {
            assert!(source_id::ALL.contains(opt_in.fallback_source()), "{opt_in:?}");
            for id in opt_in.sources_of(&owner.id()) {
                assert!(
                    declared.described.iter().any(|source| source.name == *id)
                        || [Source::SHARED_RESOURCE_DETAILS.name, Source::CURRENT_REQUEST_MEMORY.name].contains(id),
                    "{engine:?} lists an opt-in source it does not declare: {id}"
                );
            }
        }
    }
}

#[test]
fn generated_ui_source_maps_only_contain_canonical_ids() {
    let generated = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../app/src/gen");
    let mut maps = std::collections::BTreeSet::new();
    for entry in std::fs::read_dir(generated).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name().into_string().unwrap();
        if name == "source-ids.json" || name.ends_with("-sources.json") {
            let sources: std::collections::BTreeMap<String, String> =
                serde_json::from_slice(&std::fs::read(entry.path()).unwrap()).unwrap();
            assert!(!sources.is_empty(), "{name} has no sources");
            for (key, id) in sources {
                assert!(culprit_core::source_id::ALL.contains(id.as_str()), "{name}: {key} has no declared ID {id}");
            }
            maps.insert(name);
        }
    }
    for expected in ["source-ids.json", "clickhouse-observation-sources.json"] {
        assert!(maps.contains(expected), "missing generated UI source map {expected}");
    }
}

#[test]
fn each_provider_source_has_its_own_description() {
    let roster = culprit_portable_roster::builtin_roster();
    for owner in roster.engines() {
        let engine = owner.id();
        let mut descriptions = std::collections::BTreeSet::new();
        for source in culprit_workspace::registry::sources(engine.clone()) {
            let description = source.description();
            assert!(descriptions.insert(description.clone()), "{engine:?} reuses {description:?} for {}", source.name);
        }
    }
}

#[tokio::test]
async fn cloud_posture_success_and_failure_publish_registered_scan_outcomes() {
    use crate::plugin::{CloudPostureStub, Replay};
    use culprit_model::{coverage::SourceState, posture::POSTURE_SOURCE};
    for (fail, state) in [(false, SourceState::Collected), (true, SourceState::Unavailable)] {
        let home = tempfile::tempdir().unwrap();
        let replay = culprit_workspace::ProviderRegistration::new(
            engine_ids::POSTGRES,
            Arc::new(|_, _| Ok(Box::new(Replay))),
            culprit_workspace::ProviderConstructionPolicy::DeferredNativeWork,
            vec![],
        )
        .unwrap();
        let ws = Workspace::create_in(
            home.path().join("workspace"),
            std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
            Arc::new(Memory::default()),
        )
        .unwrap()
        .with_provider(engine_ids::POSTGRES, replay)
        .unwrap()
        .with_posture_provider(Arc::new(CloudPostureStub { fail }));
        ws.connections()
            .add(NewConnection {
                name: "cloud".into(),
                input: "postgres://reader@orders.posture.invalid/demo".into(),
                auth: Some(AuthKind::NONE),
                ..Default::default()
            })
            .unwrap();
        let report = crate::observed::run(
            &ws,
            culprit_protocol::provider_observation::ProviderReadKind::Scan,
            async |operation| ws.scan("cloud", &SnapshotOptions::default(), operation).await,
        )
        .await
        .unwrap();
        let snapshot = &report.snapshot;
        let outcome = snapshot.source_outcome(POSTURE_SOURCE).unwrap();
        assert_eq!(outcome.state, state);
        if fail {
            crate::plugin::assert_private_posture_diagnostic_absent(snapshot);
            assert!(outcome.reason.as_ref().and_then(culprit_model::LocalizedText::source).is_some());
        } else {
            assert!(outcome.reason.is_none());
        }
        for outcome in &snapshot.sources {
            let id = outcome.source.as_str();
            assert!(
                culprit_core::source_id::ALL.contains(&id)
                    || culprit_workspace::registry::sources(snapshot.server.engine.clone())
                        .iter()
                        .any(|source| source.name == id),
                "unregistered scan outcome: {id}"
            );
        }
    }
}

#[cfg(feature = "mssql")]
#[test]
fn sql_server_lists_the_native_cpu_sources() {
    let sources = culprit_workspace::registry::sources(engine_ids::MSSQL);
    for source in [culprit_mssql_provider::sources::CPU_POOLS, culprit_mssql_provider::sources::CPU_HISTORY] {
        assert!(sources.contains(&source), "missing {}", source.name);
    }
}

#[cfg(feature = "mysql")]
#[test]
fn mysql_lists_the_native_galera_source() {
    assert!(culprit_workspace::registry::sources(engine_ids::MYSQL).contains(&culprit_mysql_provider::sources::GALERA));
}

#[cfg(feature = "mssql")]
#[test]
fn sql_server_lists_the_native_replication_families() {
    let sources = culprit_workspace::registry::sources(engine_ids::MSSQL);
    for id in ["availability-group-state", "geo-replication-links"] {
        assert!(sources.iter().any(|source| source.name == id), "missing SQL Server listing for {id}");
    }
}

#[cfg(feature = "mssql")]
#[test]
fn native_request_memory_and_the_unsupported_request_share_an_id_but_describe_their_own_reads() {
    let unsupported = culprit_model::coverage::Source::CURRENT_REQUEST_MEMORY;
    let native = culprit_workspace::registry::sources(engine_ids::MSSQL)
        .iter()
        .find(|source| source.name == unsupported.name)
        .expect("SQL Server lists its native request memory read");
    assert_eq!(native.reads, culprit_model::key!("provider.mssql.source.current_request_memory"));
    assert_eq!(unsupported.reads, culprit_model::key!("provider.request_memory.details"));
}

#[cfg(feature = "clickhouse")]
#[test]
fn denied_clickhouse_table_statistics_name_the_native_table() {
    let mut coverage = culprit_model::coverage::Coverage::default();
    let tables = culprit_clickhouse_provider::sources::ALL.iter().find(|source| source.name == "tables").unwrap();
    coverage.source_failed(tables, &Error::new(ErrorCode::PermissionDenied, "denied"));
    let (_, missing, _) = coverage.finish();
    let [lock] = missing.as_slice() else { panic!("expected one locked capability") };
    assert_eq!(lock.capability, culprit_model::Capability::TableStats);
    assert_eq!(
        lock.reason.text(),
        "Reading table statistics (system.tables) in full needs SHOW TABLES, which this login lacks."
    );
}

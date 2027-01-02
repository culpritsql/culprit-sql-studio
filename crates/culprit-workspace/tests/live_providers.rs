//! Real collection against a disposable database owned by dev/smoke-providers.py.
use culprit_core::{SnapshotDraft as Snapshot, SnapshotOptIn};
use culprit_model::{
    AuthKind, EngineId, Environment, LocalizedText, coverage::SourceState, snapshot_options::SnapshotOptions,
};
#[cfg(feature = "sqlite")]
use culprit_portable_roster::engine_ids;
use culprit_protocol::connection::ConnectionSpec;
use culprit_protocol::provider_observation::ProviderReadKind;
use culprit_workspace::{NewConnection, Workspace};
use std::time::Duration;

const COLLECTION_BUDGET: Duration = Duration::from_secs(120);

fn configured(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} is required; run python3 dev/smoke-providers.py"))
}

fn connection() -> ConnectionSpec {
    let engine: EngineId =
        serde_json::from_value(serde_json::json!(configured("CULPRIT_SMOKE_ENGINE"))).expect("supported smoke engine");
    let mut spec = ConnectionSpec {
        engine: Some(engine.clone()),
        host: "127.0.0.1".into(),
        port: Some(configured("CULPRIT_SMOKE_PORT").parse().expect("disposable loopback port")),
        database: Some(configured("CULPRIT_SMOKE_DATABASE")),
        user: Some(configured("CULPRIT_SMOKE_USER")),
        password: Some(configured("CULPRIT_SMOKE_PASSWORD").into()),
        environment: Environment::Local,
        ..Default::default()
    };
    // The runner owns loopback-only servers with disposable development certificates.
    match engine.as_str() {
        "postgres" | "yugabyte" | "clickhouse" => {
            spec.options.insert("sslmode".into(), "disable".into());
        }
        "mysql" => {
            spec.options.insert("sslmode".into(), "disabled".into());
        }
        "mssql" => {
            spec.options.insert("encrypt".into(), "false".into());
            spec.options.insert("trustServerCertificate".into(), "true".into());
        }
        _ => panic!("this engine does not use a container in the fixture"),
    }
    spec
}

fn expected_opt_in_sources(engine: &EngineId, opt_in: &SnapshotOptIn) -> &'static [&'static str] {
    use culprit_core::source_id::{CURRENT_REQUEST_MEMORY, NATIVE_FAILURES, SHARED_RESOURCE_DETAILS};
    use culprit_mssql::{
        agent_jobs::{
            CONTEXT as MSSQL_AGENT_CONTEXT_SOURCE, HISTORY as MSSQL_AGENT_HISTORY_SOURCE,
            JOBS as MSSQL_AGENT_JOBS_SOURCE, STEPS as MSSQL_AGENT_STEPS_SOURCE,
        },
        read_sources::{
            activity::{PAGE_WAIT_TARGETS, TASK_SPACE},
            resources::{MEMORY_CLERKS, MEMORY_FAILURES, SCHEDULERS},
        },
        resources::instance::INSTANCE_RESOURCES_SOURCE,
    };
    use culprit_mysql_knowledge::{jobs::SOURCE as MYSQL_SCHEDULED_EVENTS_SOURCE, reads::sources::SESSION_MEMORY};
    use culprit_postgres_knowledge::scan::SHARED_MEMORY_ALLOCATIONS;
    use culprit_postgres_knowledge::timescale::jobs::evidence::{
        TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE, TIMESCALE_JOB_RUNS_SOURCE, TIMESCALE_JOBS_SOURCE,
    };
    match (engine.as_str(), opt_in) {
        ("mssql", SnapshotOptIn::SharedResources) => &[MEMORY_CLERKS.id, SCHEDULERS.id, INSTANCE_RESOURCES_SOURCE],
        ("postgres", SnapshotOptIn::SharedResources) => &[SHARED_MEMORY_ALLOCATIONS],
        ("mysql" | "yugabyte" | "sqlite", SnapshotOptIn::SharedResources) => &[SHARED_RESOURCE_DETAILS],
        ("mssql" | "postgres" | "mysql" | "yugabyte" | "sqlite", SnapshotOptIn::RequestMemory) => {
            &[CURRENT_REQUEST_MEMORY]
        }
        ("mysql", SnapshotOptIn::Own(source)) if source == SESSION_MEMORY.name => &[SESSION_MEMORY.name],
        ("mssql", SnapshotOptIn::Own(source)) if source == PAGE_WAIT_TARGETS.id => &[PAGE_WAIT_TARGETS.id],
        ("mssql", SnapshotOptIn::Own(source)) if source == TASK_SPACE.id => &[TASK_SPACE.id],
        ("mssql", SnapshotOptIn::Own(source)) if source == MEMORY_FAILURES.id => &[MEMORY_FAILURES.id],
        ("mssql", SnapshotOptIn::NativeFailures) => &[
            NATIVE_FAILURES,
            MSSQL_AGENT_JOBS_SOURCE,
            MSSQL_AGENT_STEPS_SOURCE,
            MSSQL_AGENT_HISTORY_SOURCE,
            MSSQL_AGENT_CONTEXT_SOURCE,
        ],
        ("postgres", SnapshotOptIn::NativeFailures) => {
            &[TIMESCALE_JOBS_SOURCE, TIMESCALE_JOB_RUNS_SOURCE, TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE]
        }
        ("mysql", SnapshotOptIn::NativeFailures) => &[NATIVE_FAILURES, MYSQL_SCHEDULED_EVENTS_SOURCE],
        _ => &[],
    }
}

fn opt_in_request_cases() -> Vec<(SnapshotOptIn, SnapshotOptions)> {
    SnapshotOptIn::declared()
        .into_iter()
        .map(|opt_in| {
            let mut options = SnapshotOptions::default();
            match &opt_in {
                SnapshotOptIn::RequestMemory => options.collect_request_memory = true,
                SnapshotOptIn::NativeFailures => options.collect_native_failures = true,
                SnapshotOptIn::SharedResources => options.collect_shared_resources = true,
                SnapshotOptIn::Own(source) => {
                    options.optional_sources.insert(source.clone());
                }
            }
            (opt_in, options)
        })
        .collect()
}

fn assert_requested_outcomes(
    baseline: &Snapshot,
    snapshot: &Snapshot,
    requested: &[SnapshotOptIn],
    collector_sources: &std::collections::BTreeSet<&str>,
) {
    let engine = baseline.server.engine.clone();
    assert_eq!(snapshot.server.engine, engine);
    let generic_reason = LocalizedText::new(culprit_model::message!("provider.optional_source.unreported"));
    let mut collector_outcomes = Vec::new();
    let mut fallbacks = Vec::new();
    for outcome in &snapshot.sources {
        let source = outcome.source.as_str();
        if outcome.reason.as_ref() == Some(&generic_reason) {
            assert_eq!(outcome.state, SourceState::Unavailable);
            assert_eq!(
                snapshot.notes.iter().filter(|note| note.collector == source && note.message == generic_reason).count(),
                1
            );
            fallbacks.push(source);
        } else if baseline
            .source_outcome(source)
            .is_none_or(|original| collector_sources.contains(source) && original != outcome)
        {
            collector_outcomes.push(source);
        }
    }
    let mut expected_outcomes = Vec::new();
    let mut expected_fallbacks = Vec::new();
    for opt_in in requested {
        let sources = expected_opt_in_sources(&engine, opt_in);
        assert_eq!(opt_in.sources_of(&engine), sources, "{engine:?} {opt_in:?}");
        if sources.is_empty() {
            expected_fallbacks.push(opt_in.fallback_source());
        } else {
            expected_outcomes.extend_from_slice(sources);
        }
    }
    collector_outcomes.sort_unstable();
    fallbacks.sort_unstable();
    expected_outcomes.sort_unstable();
    expected_fallbacks.sort_unstable();
    assert_eq!(collector_outcomes, expected_outcomes, "{engine:?} {requested:?} collector");
    assert_eq!(fallbacks, expected_fallbacks, "{engine:?} {requested:?} backstop");
}

#[test]
fn clickhouse_live_comparison_rejects_an_unlisted_opt_in_outcome_beside_the_fallback() {
    let baseline: Snapshot = serde_json::from_str(include_str!("../../../fixtures/clickhouse-demo.json")).unwrap();
    let mut snapshot = baseline.clone();
    // An ordinary source's visibility can vary between otherwise equivalent scans.
    snapshot.sources[0].state = SourceState::Unavailable;
    let opt_in = SnapshotOptIn::SharedResources;
    let source = opt_in.fallback_source();
    let reason = culprit_model::message!("provider.optional_source.unreported");
    snapshot.sources.push(culprit_model::coverage::SourceOutcome {
        source: culprit_model::SourceId::parse(source).expect("a valid source identifier"),
        state: SourceState::Unavailable,
        reason: Some(LocalizedText::new(reason.clone())),
    });
    snapshot.notes.push(culprit_model::CollectorNote::recorded(source, reason));
    let known = Default::default();
    assert_requested_outcomes(&baseline, &snapshot, std::slice::from_ref(&opt_in), &known);

    snapshot.sources.push(culprit_model::coverage::SourceOutcome {
        source: culprit_model::SourceId::parse("fixture-new-shared-detail").expect("a valid source identifier"),
        state: SourceState::Empty,
        reason: None,
    });
    assert!(
        std::panic::catch_unwind(|| {
            assert_requested_outcomes(&baseline, &snapshot, std::slice::from_ref(&opt_in), &known)
        })
        .is_err()
    );
}

async fn scan_opt_ins(workspace: &Workspace, mut options: SnapshotOptions) -> Box<Snapshot> {
    options.plans = 0;
    let requested = SnapshotOptIn::requested(&options).collect::<Vec<_>>();
    let report = tokio::time::timeout(
        COLLECTION_BUDGET,
        crate::observed::run(workspace, ProviderReadKind::Scan, async |operation| {
            workspace.scan("opt-ins", &options, operation).await
        }),
    )
    .await
    .unwrap_or_else(|_| panic!("disposable scan for {requested:?} exceeded its budget"))
    .unwrap_or_else(|error| panic!("disposable scan for {requested:?} failed: {error:?}"));
    Box::new(report.snapshot)
}

async fn assert_collector_opt_ins(workspace: &Workspace, engine: EngineId) {
    let baseline = scan_opt_ins(workspace, SnapshotOptions::default()).await;
    assert_eq!(baseline.server.engine, engine);
    let declared = SnapshotOptIn::declared();
    let cases = opt_in_request_cases();
    assert_eq!(cases.iter().map(|(opt_in, _)| opt_in).collect::<Vec<_>>(), declared.iter().collect::<Vec<_>>());
    let collector_sources =
        declared.iter().flat_map(|opt_in| expected_opt_in_sources(&engine, opt_in).iter().copied()).collect();
    for (opt_in, options) in cases {
        let snapshot = scan_opt_ins(workspace, options).await;
        assert_requested_outcomes(&baseline, &snapshot, std::slice::from_ref(&opt_in), &collector_sources);
    }
    let mut all = SnapshotOptions {
        collect_request_memory: true,
        collect_native_failures: true,
        collect_shared_resources: true,
        ..Default::default()
    };
    for opt_in in &declared {
        if let SnapshotOptIn::Own(source) = opt_in {
            all.optional_sources.insert(source.clone());
        }
    }
    let snapshot = scan_opt_ins(workspace, all).await;
    assert_requested_outcomes(&baseline, &snapshot, &declared, &collector_sources);
}

#[tokio::test]
#[ignore = "requires an owned loopback server and CULPRIT_SMOKE_* fixture settings"]
async fn live_registered_provider_accounts_for_each_opt_in_from_collector_outcomes() {
    let spec = connection();
    let engine = spec.engine.clone().unwrap();
    let root = tempfile::tempdir().unwrap();
    let workspace = Workspace::create_in(
        root.path().join("workspace"),
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
        std::sync::Arc::new(culprit_workspace::secrets::Memory::default()),
    )
    .unwrap();
    let query = spec.options.iter().map(|(key, value)| format!("{key}={value}")).collect::<Vec<_>>().join("&");
    workspace
        .connections()
        .add(NewConnection {
            name: "opt-ins".into(),
            input: format!("{}://127.0.0.1:{}?{query}", culprit_model::wire_name(&engine), spec.port.unwrap()).into(),
            database: spec.database,
            user: spec.user,
            password: spec.password,
            auth: Some(AuthKind::PASSWORD),
            environment: Environment::Local,
            ..Default::default()
        })
        .unwrap();
    assert_collector_opt_ins(&workspace, engine).await;
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn sqlite_scans_account_for_each_opt_in_from_collector_outcomes() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("shop.sqlite");
    let db = rusqlite::Connection::open(&path).unwrap();
    db.execute_batch("CREATE TABLE orders (id INTEGER PRIMARY KEY)").unwrap();
    drop(db);
    let workspace = Workspace::create_in(
        root.path().join("workspace"),
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
        std::sync::Arc::new(culprit_workspace::secrets::Memory::default()),
    )
    .unwrap();
    workspace
        .connections()
        .add(NewConnection {
            name: "opt-ins".into(),
            input: format!("sqlite://{}", path.display()).into(),
            auth: Some(AuthKind::NONE),
            ..Default::default()
        })
        .unwrap();
    assert_collector_opt_ins(&workspace, engine_ids::SQLITE).await;
}

/// Each row that a finding rests on names the scan that read it, and a statement that it saw says when. The rest is the
/// same for two scans of one file.
#[cfg(feature = "sqlite")]
fn without_own_scan(mut value: serde_json::Value, scan: &Snapshot) -> serde_json::Value {
    fn walk(value: &mut serde_json::Value, scan: &Snapshot) -> usize {
        match value {
            serde_json::Value::Object(fields) => {
                let named = fields.remove("observation_id").inspect(|own| assert_eq!(*own, scan.id));
                fields.remove("batch_id");
                if fields.get("kind").is_some_and(|kind| kind == "look") {
                    assert_eq!(fields.remove("at").expect("a look has a time"), scan.taken_at);
                }
                usize::from(named.is_some()) + fields.values_mut().map(|field| walk(field, scan)).sum::<usize>()
            }
            serde_json::Value::Array(items) => items.iter_mut().map(|item| walk(item, scan)).sum(),
            _ => 0,
        }
    }
    assert!(walk(&mut value, scan) > 0, "no finding names its scan");
    value
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn sqlite_scan_and_replay_preserve_the_saved_report() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("shop.sqlite");
    let db = rusqlite::Connection::open(&path).unwrap();
    db.execute_batch(
        "CREATE TABLE orders (id INTEGER PRIMARY KEY);
         CREATE TABLE order_items (id INTEGER PRIMARY KEY, order_id INTEGER REFERENCES orders(id));",
    )
    .unwrap();
    let log = root.path().join("shop.jsonl");
    std::fs::write(&log, "{\"sql\":\"SELECT * FROM orders\",\"ms\":12}\n").unwrap();
    drop(db);
    let roster = std::sync::Arc::new(culprit_portable_roster::builtin_roster());
    let live_witness = std::sync::Arc::new(AnalysisWitness { roster: roster.clone(), calls: Default::default() });
    let posture = std::sync::Arc::new(PostureWitness::default());
    let ws_dir = root.path().join("workspace");
    let store = std::sync::Arc::new(culprit_workspace::secrets::Memory::default());
    let workspace = Workspace::create_in(&ws_dir, roster.clone(), store.clone())
        .unwrap()
        .with_check(live_witness.clone())
        .with_posture_provider(posture.clone());
    workspace
        .connections()
        .add(NewConnection {
            name: "opt-ins".into(),
            input: format!("sqlite://{}", path.display()).into(),
            auth: Some(AuthKind::NONE),
            ..Default::default()
        })
        .unwrap();

    let options = SnapshotOptions { plans: 1, ..SnapshotOptions::default() };
    let report = tokio::time::timeout(
        COLLECTION_BUDGET,
        crate::observed::run(&workspace, ProviderReadKind::Scan, async |operation| {
            workspace.scan("opt-ins", &options, operation).await
        }),
    )
    .await
    .expect("disposable scan met its budget")
    .expect("SQLite scan and acquisition finalization succeeded");
    assert_eq!(live_witness.calls.load(std::sync::atomic::Ordering::Relaxed), 1);
    assert_eq!(posture.calls.load(std::sync::atomic::Ordering::Relaxed), 1);
    assert_eq!(report.snapshot.server.engine, engine_ids::SQLITE);
    assert!(report.snapshot.tables.iter().any(|table| table.name == "orders"));
    assert_eq!(report.snapshot.foreign_keys.len(), 1);
    assert_eq!(report.summary.foreign_key_indexes[0].indexed, Some(false));
    let query = &report.snapshot.queries()[0];
    assert_eq!(report.snapshot.queries().len(), 1);
    assert_eq!(query.text, "SELECT * FROM orders");
    assert!(query.plan.as_ref().and_then(|plan| plan.view.as_ref()).is_some());
    assert!(report.provenance.collection.is_some());
    let file = workspace.reports().directory("opt-ins").unwrap().join(format!("{}.json", report.snapshot.id));
    let bytes = std::fs::read(&file).unwrap();
    let stored = culprit_workspace::reports::load(&file).unwrap();
    assert_eq!(stored.snapshot.id, report.snapshot.id);
    drop(workspace);
    let reopen = |roster| Workspace::open_in(&ws_dir, roster).with_secrets(store.clone()).unwrap();
    let replay = reopen(roster);
    let analyzed = replay.reports().analyze_file(&file).unwrap();
    let selected = replay.reports().at("opt-ins", &report.snapshot.id).unwrap();
    assert_eq!(analyzed.snapshot.id, report.snapshot.id);
    assert_eq!(analyzed.snapshot.server.engine, engine_ids::SQLITE);
    assert_eq!(serde_json::to_value(&analyzed.findings).unwrap(), serde_json::to_value(&report.findings).unwrap());

    assert_eq!(serde_json::to_value(&analyzed).unwrap(), serde_json::to_value(&selected).unwrap());

    let allowed = std::sync::Arc::new(culprit_portable_roster::builtin_subset(&[engine_ids::SQLITE]).unwrap());
    let witness = std::sync::Arc::new(AnalysisWitness { roster: allowed.clone(), calls: Default::default() });
    let sqlite_root = tempfile::tempdir().unwrap();
    let sqlite_workspace = Workspace::create_in(
        sqlite_root.path().join("workspace"),
        allowed.clone(),
        std::sync::Arc::new(culprit_workspace::secrets::Memory::default()),
    )
    .unwrap()
    .with_check(witness.clone());
    sqlite_workspace
        .connections()
        .add(NewConnection {
            name: "opt-ins".into(),
            input: format!("sqlite://{}", path.display()).into(),
            auth: Some(AuthKind::NONE),
            ..Default::default()
        })
        .unwrap();
    let sqlite_report = crate::observed::run(&sqlite_workspace, ProviderReadKind::Scan, async |operation| {
        sqlite_workspace.scan("opt-ins", &options, operation).await
    })
    .await
    .unwrap();
    let projections = |r: &culprit_core::Report| {
        serde_json::json!({
            "server_engine": r.snapshot.server.engine,
            "queries": r.snapshot.queries(),
            "foreign_key_indexes": r.summary.foreign_key_indexes,
            "findings": without_own_scan(serde_json::to_value(&r.findings).unwrap(), &r.snapshot)
        })
    };
    assert_eq!(projections(&report), projections(&sqlite_report));
    assert_eq!(witness.calls.load(std::sync::atomic::Ordering::Relaxed), 1);
    let never_open = culprit_workspace::ProviderRegistration::new(
        engine_ids::SQLITE,
        std::sync::Arc::new(|_, _| panic!("the saved-report reader must never open a driver")),
        culprit_workspace::ProviderConstructionPolicy::DeferredNativeWork,
        vec![],
    )
    .unwrap();
    let scoped_replay =
        reopen(allowed).with_provider(engine_ids::SQLITE, never_open.clone()).unwrap().with_check(witness.clone());
    assert_eq!(scoped_replay.reports().analyze_file(&file).unwrap().snapshot.id, report.snapshot.id);
    assert_eq!(scoped_replay.reports().at("opt-ins", &report.snapshot.id).unwrap().snapshot.id, report.snapshot.id);
    assert_eq!(witness.calls.load(std::sync::atomic::Ordering::Relaxed), 3);

    let excluded = std::sync::Arc::new(culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES]).unwrap());
    let excluded_register = reopen(excluded.clone())
        .with_provider(engine_ids::SQLITE, never_open)
        .err()
        .expect("with_provider must refuse an engine excluded from the workspace roster");
    let excluded_replay = reopen(excluded).with_posture_provider(posture.clone());
    let unknown = excluded_replay.roster().require(&engine_ids::SQLITE).unwrap_err();
    assert_eq!(unknown.hint.as_deref(), Some("sqlite"));
    assert_eq!(
        (excluded_register.code, excluded_register.message, excluded_register.hint),
        (unknown.code, unknown.message.clone(), unknown.hint.clone())
    );
    for result in
        [excluded_replay.reports().analyze_file(&file), excluded_replay.reports().at("opt-ins", &report.snapshot.id)]
    {
        let error = result.unwrap_err();
        assert_eq!(
            (error.code, error.message, error.hint.clone()),
            (unknown.code, unknown.message.clone(), unknown.hint.clone())
        );
    }
    let scan_error = crate::observed::run(&excluded_replay, ProviderReadKind::Scan, async |operation| {
        excluded_replay.scan("opt-ins", &options, operation).await
    })
    .await
    .unwrap_err();
    assert_eq!((scan_error.code, scan_error.message, scan_error.hint), (unknown.code, unknown.message, unknown.hint));
    assert_eq!(posture.calls.load(std::sync::atomic::Ordering::Relaxed), 1);

    assert_eq!(std::fs::read(&file).unwrap(), bytes);
}

#[cfg(feature = "sqlite")]
#[derive(Default)]
struct PostureWitness {
    calls: std::sync::atomic::AtomicUsize,
}

#[cfg(feature = "sqlite")]
#[async_trait::async_trait]
impl culprit_cloud::PostureProvider for PostureWitness {
    fn name(&self) -> &str {
        "scan-posture-witness"
    }

    fn recognizes(&self, connection: &culprit_cloud::CloudConnection) -> bool {
        assert_eq!(connection.engine_tag, "sqlite");
        assert!(connection.host_policy.entra_suffixes.is_empty());
        assert!(connection.host_policy.azure.is_none());
        self.calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        false
    }

    async fn read_posture(
        &self,
        _: &culprit_cloud::CloudConnection,
    ) -> culprit_model::error::Result<culprit_cloud::CloudPosture> {
        panic!("this endpoint has no cloud posture")
    }
}

#[cfg(feature = "sqlite")]
struct AnalysisWitness {
    roster: std::sync::Arc<culprit_model::Roster>,
    calls: std::sync::atomic::AtomicUsize,
}

#[cfg(feature = "sqlite")]
impl culprit_core::Check for AnalysisWitness {
    fn responsible(&self) -> culprit_protocol::derived_diagnosis::responsibility::Responsibility {
        culprit_protocol::derived_diagnosis::responsibility::Responsibility::ItsSubject
    }

    fn info_in(&self, engines: culprit_model::CheckEngines<'_>) -> culprit_model::finding::CheckInfo {
        let culprit_model::CheckEngines::Admitted(roster) = engines;
        assert!(std::ptr::eq(roster, self.roster.as_ref()));
        culprit_model::finding::CheckInfo {
            id: culprit_model::CheckId::parse("replay-witness").expect("declared check ID"),
            title: "Replay witness".into(),
            category: culprit_model::finding::Category::Queries,
            engines: engines.ids(),
            requires: vec![],
            description: "Witness for resolved replay".into(),
        }
    }

    fn run_in(
        &self,
        snapshot: &Snapshot,
        engine: culprit_model::engine_access::EngineAccess,
        plans: culprit_model::engine_access::CheckPlans<'_>,
    ) -> Vec<culprit_core::Finding> {
        let engine = engine.resolved();
        let expected = self.roster.resolve(&engine_ids::SQLITE).unwrap();
        assert_eq!(snapshot.server.engine, engine.id());
        assert!(std::ptr::eq(engine.spec(), expected.spec()));
        let plan = snapshot.queries()[0].plan.as_ref().expect("the scan captured a query plan");
        let view = plans.plan_view(plan).unwrap().expect("admitted analysis supplied a bound plan view");
        assert_eq!(view.id(), expected.id());
        assert!(std::ptr::eq(view.policy().grammar(), expected.grammar()));
        self.calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Vec::new()
    }
}

#[cfg(all(feature = "sqlite", not(feature = "postgres")))]
#[tokio::test]
async fn scan_admits_an_engine_without_a_driver_as_a_distinct_refusal() {
    let root = tempfile::tempdir().unwrap();
    let roster = std::sync::Arc::new(culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES]).unwrap());
    let workspace = Workspace::open_in(root.path(), roster);
    // This build refuses to add such a connection, but another build can have saved it.
    let saved =
        "[connections.no-driver]\nengine = 'postgres'\nhost = '127.0.0.1'\nenvironment = 'local'\nauth = 'none'\n";
    std::fs::write(workspace.paths().connections_file(), saved).unwrap();
    assert!(matches!(
        workspace.resolve_driver(&engine_ids::POSTGRES),
        Err(culprit_workspace::registry::DriverAdmissionError::Refused(
            culprit_model::EngineRefusal::DriverNotInstalled { id }
        )) if id == engine_ids::POSTGRES
    ));
    let options = SnapshotOptions::default();
    let error = crate::observed::run(&workspace, ProviderReadKind::Scan, async |operation| {
        workspace.scan("no-driver", &options, operation).await
    })
    .await
    .unwrap_err();
    assert_eq!(error.code, culprit_model::error::ErrorCode::Unsupported);
}

fn degraded_from(baseline: &Snapshot, restricted: &Snapshot) -> bool {
    restricted.server.missing.iter().any(|missing| baseline.server.has(missing.capability))
        || restricted.sources.iter().any(|source| {
            matches!(source.state, SourceState::Partial | SourceState::Unavailable)
                && baseline.sources.iter().any(|before| {
                    before.source == source.source
                        && matches!(before.state, SourceState::Collected | SourceState::Empty)
                })
        })
}

#[tokio::test]
#[ignore = "requires the owned disposable database from dev/smoke-providers.py"]
async fn live_registered_provider_collects_and_degrades_without_changing_data() {
    let mut spec = connection();
    let engine = spec.engine.clone().unwrap();
    let provider = culprit_workspace::registry::provider(&spec).unwrap();
    let schema = configured("CULPRIT_SMOKE_SCHEMA");
    let table =
        crate::fixture_admission::fixture_engine(&engine).spec().dialect().qualified(&[&schema, "smoke_rows"]).unwrap();
    let rows_sql = format!("SELECT id, value FROM {table} ORDER BY id");
    let before = provider.run(&rows_sql, 101).await.unwrap();
    assert_eq!(before.rows.len(), 100);
    let options = SnapshotOptions { plans: 0, ..Default::default() };
    let roster = culprit_portable_roster::builtin_roster();
    let baseline = tokio::time::timeout(COLLECTION_BUDGET, provider.acquire("provider-smoke", &options))
        .await
        .expect("collection must finish within its smoke budget")
        .and_then(|input| input.compose(provider.engine(), &roster))
        .unwrap();
    assert_eq!(baseline.server.engine, engine);
    assert!(baseline.tables.iter().any(|table| table.name == "smoke_rows"), "the real catalog was not read");
    let workload = baseline.workload.as_ref().expect("the seeded workload must be collected");
    assert!(workload.total_executions > 0.0 && !workload.queries.is_empty());
    assert!(
        workload.queries.iter().any(|query| query.text.contains("smoke_rows")),
        "the seeded statement was not collected"
    );
    assert_eq!(provider.run(&rows_sql, 101).await.unwrap().rows, before.rows, "collection changed the fixture data");

    spec.user = Some(configured("CULPRIT_SMOKE_LIMITED_USER"));
    spec.password = Some(configured("CULPRIT_SMOKE_LIMITED_PASSWORD").into());
    let limited = culprit_workspace::registry::provider(&spec).unwrap();
    let restricted = tokio::time::timeout(COLLECTION_BUDGET, limited.acquire("restricted-smoke", &options))
        .await
        .expect("restricted collection must finish within its smoke budget")
        .and_then(|input| input.compose(limited.engine(), &roster))
        .unwrap();
    assert_eq!(restricted.server.engine, engine);
    assert!(restricted.tables.iter().any(|table| table.name == "smoke_rows"));
    assert!(degraded_from(&baseline, &restricted), "missing privileges must become explicit coverage gaps");
    assert_eq!(limited.run(&rows_sql, 101).await.unwrap().rows, before.rows);
}

/// Native data crosses the real journal, restart, replay and destination-independent analytical projection.
#[cfg(feature = "collector")]
#[tokio::test]
#[ignore = "requires an owned loopback fixture from dev/smoke-providers.py"]
async fn native_telemetry_survives_outbox_restart_and_analytical_projection() {
    telemetry_roundtrip(connection(), true).await;
}

#[cfg(all(feature = "collector", feature = "sqlite"))]
#[tokio::test]
async fn sqlite_telemetry_survives_outbox_restart_and_analytical_projection() {
    let root = tempfile::TempDir::with_prefix("culprit-file-pipeline-").unwrap();
    let path = root.path().join("fixture.sqlite");
    let spec = ConnectionSpec {
        engine: Some(engine_ids::SQLITE),
        database: Some(path.to_string_lossy().into_owned()),
        ..Default::default()
    };
    // The file is created through the fixture connection, never by the read-only provider.
    let conn = rusqlite::Connection::open(&path).unwrap();
    conn.execute_batch("CREATE TABLE items(id INTEGER PRIMARY KEY, name TEXT); CREATE INDEX ix_name ON items(name); INSERT INTO items VALUES(1,'private-value'); ANALYZE;").unwrap();
    drop(conn);
    telemetry_roundtrip(spec, false).await;
}

#[cfg(feature = "collector")]
async fn telemetry_roundtrip(spec: ConnectionSpec, activity: bool) {
    use culprit_core::evidence::Envelope;
    use culprit_core::telemetry::*;
    use culprit_evidence::analytical::catalog::LogicalCatalog;
    use culprit_evidence::analytical::projection;
    use culprit_evidence::delivery::contract::Contract;
    use culprit_model::AuthKind;
    use culprit_native_collector::collector::outbox::Outbox;
    use culprit_protocol::{
        CollectionBudget, CollectionStatus, CollectionSubject, TelemetryStream, collector_fleet::ActivityPolicy,
    };
    use culprit_workspace::{NewConnection, Workspace};
    use std::sync::Arc;
    use tokio_util::sync::CancellationToken;

    let engine = spec.engine.clone().unwrap();
    let input = match engine.as_str() {
        "sqlite" => format!("sqlite://{}", spec.database.as_ref().unwrap()),
        _ => format!("{}://reader@fixture.invalid/sample", serde_json::to_value(&engine).unwrap().as_str().unwrap()),
    };
    let root = tempfile::TempDir::with_prefix("culprit-native-pipeline-").unwrap();
    let workspace = Workspace::create_in(
        root.path().join("workspace"),
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
        std::sync::Arc::new(culprit_workspace::secrets::Memory::default()),
    )
    .unwrap()
    .with_provider(
        engine.clone(),
        culprit_workspace::ProviderRegistration::new(
            engine.clone(),
            Arc::new(move |_, _context| culprit_workspace::registry::provider(&spec)),
            culprit_workspace::ProviderConstructionPolicy::DeferredNativeWork,
            Vec::new(),
        )
        .unwrap(),
    )
    .unwrap();
    workspace
        .connections()
        .add(NewConnection {
            name: "native".into(),
            input: input.into(),
            auth: Some(AuthKind::NONE),
            ..Default::default()
        })
        .unwrap();
    let path = root.path().join("outbox");
    let mut outbox = Outbox::create(workspace.shared_roster(), &path, Default::default()).unwrap();
    let catalog = LogicalCatalog::new().unwrap();
    let contract =
        Contract::new("owned-test".into(), "shard-0".into(), "projection:fixture".into(), catalog.digest().into())
            .unwrap();
    let mut projected = 0;
    let mut selections: Vec<_> =
        [SnapshotDataset::Operational, SnapshotDataset::Settings, SnapshotDataset::Tables, SnapshotDataset::Columns]
            .into_iter()
            .map(CollectionSelection::plain_snapshot)
            .collect();
    if activity {
        selections.extend([
            CollectionSelection::plain_snapshot(SnapshotDataset::StatementCounters),
            CollectionSelection::plain_snapshot(SnapshotDataset::StatementDefinitions),
            CollectionSelection::plain_activity(),
        ]);
    }
    // The statement that brings the texts may take one second, and that includes our work between two pages. The server can
    // have more than a hundred of them, so with two to a page a busy machine needed more.
    let texts = CollectionSelection::plain_snapshot(SnapshotDataset::StatementDefinitions);
    for (number, selection) in selections.into_iter().enumerate() {
        let page_rows = if selection == texts { 20 } else { 2 };
        let request = CollectionRequest {
            subject: culprit_protocol::CollectionSubject::Database,
            selection: selection.clone(),
            budget: CollectionBudget { page_rows, max_snapshot_rows: 10000, max_pages: 1000, ..Default::default() },
        };
        let manifest = workspace
            .collect_into_outbox(
                &workspace.connections().select("native").unwrap(),
                request,
                &mut outbox,
                &CancellationToken::new(),
            )
            .await
            .unwrap();
        assert_eq!(manifest.status, CollectionStatus::Complete, "{selection:?}: {manifest:?}");
        if selection == texts {
            let of_texts = manifest.files.iter().filter(|file| file.stream == TelemetryStream::ObjectDefinitions);
            let pages: u32 = of_texts.map(|file| file.pages).sum();
            assert!(pages > 1, "one page doesn't show that the next one goes on behind it: {:?}", manifest.files);
        }
        drop(outbox);
        outbox = Outbox::open(workspace.shared_roster(), &path).unwrap();
        if matches!(selection, CollectionSelection::Activity { focus: None, .. }) {
            use culprit_native_collector::collector::diagnostics::{DiagnosticPolicies, drain_pending};
            assert_eq!(manifest.files.len(), 1);
            assert_eq!(manifest.files[0].stream, TelemetryStream::ActivityObservations);
            let policies =
                DiagnosticPolicies::for_activity("native", CollectionSubject::Database, ActivityPolicy::default())
                    .unwrap();
            drain_pending(&mut outbox, &policies, &CancellationToken::new(), None).await.unwrap();
            let page = outbox.diagnostic_checkpoints(DIAGNOSTIC_CONTROLLER_VERSION, None, 128).await.unwrap();
            assert!(page.next_cursor.is_none());
            assert_eq!(page.checkpoints.len(), 1);
            let checkpoint = &page.checkpoints[0];
            assert_eq!(checkpoint.target, manifest.description.as_ref().unwrap().target);
            assert_eq!(checkpoint.input.capture, manifest.capture);
            assert!(checkpoint.episodes.iter().all(|episode| episode.first.capture == manifest.capture));
        }
        let replay_dir = root.path().join(format!("replay-{number}"));
        let replay = Outbox::replay(
            std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
            &path,
            &manifest.capture.observation_id,
            &replay_dir,
        )
        .await
        .unwrap();
        assert_eq!(replay.capture, manifest.capture);
        let prepared =
            outbox.delivery().prepare(&manifest.capture.observation_id, contract.clone(), vec![]).await.unwrap();
        for file in &manifest.files {
            let schema = catalog.get(file.stream).unwrap();
            let envelope = Envelope::new(prepared.manifest(), &file.batch_id).unwrap();
            let bytes = std::fs::read(replay_dir.join(&file.file)).unwrap();
            for (index, line) in bytes.split(|byte| *byte == b'\n').filter(|line| !line.is_empty()).enumerate() {
                let row: ExportedRecord = serde_json::from_slice(line).unwrap();
                let input = envelope.input(index + 1, &row).unwrap();
                let values = schema.project(&input).unwrap();
                let encoded: serde_json::Value = serde_json::from_slice(&schema.encode(&values).unwrap()).unwrap();
                let returned: Vec<_> = schema.columns().iter().map(|column| encoded[&column.name].clone()).collect();
                let normalized = schema
                    .columns()
                    .iter()
                    .zip(&returned)
                    .map(|(column, value)| column.kind.returned(value, column.nullable).unwrap())
                    .collect::<Vec<_>>();
                assert_eq!(projection::digest(&normalized).unwrap(), projection::digest(&values).unwrap());
                assert_eq!(encoded["Engine"], serde_json::to_value(&engine).unwrap());
                projected += 1;
            }
        }
    }
    assert!(projected > 10, "the native fixture must project actual rows, not only empty streams");
}

#[tokio::test]
#[ignore = "requires an owned disposable database from dev/smoke-providers.py"]
async fn live_measured_plan_reports_confirmed_protection_without_changing_data() {
    use culprit_model::{interactive::ExplainMode, plan::facts::ExecutionProtection};
    let spec = connection();
    let engine = spec.engine.clone().unwrap();
    let provider = culprit_workspace::registry::provider(&spec).unwrap();
    let table = crate::fixture_admission::fixture_engine(&engine)
        .spec()
        .dialect()
        .qualified(&[&configured("CULPRIT_SMOKE_SCHEMA"), "smoke_rows"])
        .unwrap();
    let sql = format!("SELECT id, value FROM {table} WHERE id = 42");
    let before = provider.run(&sql, 2).await.unwrap();
    if !crate::fixture_admission::fixture_engine(&engine).spec().abilities().measures_runs {
        assert!(provider.explain(&sql, ExplainMode::Analyze).await.is_err());
        return;
    }
    let measured = provider.explain(&sql, ExplainMode::Analyze).await.unwrap();
    let protection = match engine.as_str() {
        "mssql" | "postgres" | "yugabyte" => ExecutionProtection::RolledBackTransaction,
        "mysql" => ExecutionProtection::ReadOnlyTransaction,
        _ => unreachable!("checked measured execution capability"),
    };
    assert_eq!(measured.facts().execution_protection, Some(protection));
    assert_eq!(provider.run(&sql, 2).await.unwrap().rows, before.rows);
}

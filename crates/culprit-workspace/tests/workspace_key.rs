//! What depends on the workspace's key, and who may read a saved report.

use culprit_protocol::provider_observation::ProviderReadKind;
use std::sync::Arc;

use async_trait::async_trait;
use culprit_core::{LiveState, SnapshotDraft as Snapshot};
use culprit_model::resources::SpaceUsage;
use culprit_model::{
    AuthKind, FileKind, ServerInfo,
    error::{Error, ErrorCode, Result},
    identity::{DatabaseIdentity, DatabaseLocation},
    interactive::{ExplainMode, ResultSet},
    resources::{FileIo, FileIoContext, FileScope, Replica, ReplicaRole},
    snapshot_options::SnapshotOptions,
};
use culprit_portable_roster::{BuiltinPlan as Plan, engine_ids};
use culprit_workspace::{
    NewConnection, Provider, ProviderConstructionPolicy, ProviderReads, ProviderRegistration, Workspace,
    secrets::{Memory, SecretStore},
};

struct ReplayProvider(Snapshot);

#[async_trait]
impl culprit_workspace::ScanSource for ReplayProvider {
    fn engine(&self) -> culprit_model::Engine {
        culprit_portable_roster::builtin_roster().require(&self.0.server.engine).unwrap()
    }
    fn source_shutdown(&self) -> culprit_protocol::SourceShutdown {
        culprit_protocol::SourceShutdown::Quiescent
    }
    async fn probe(&self) -> Result<ServerInfo> {
        Ok(self.0.server.clone())
    }
    async fn acquire(&self, connection: &str, _: &SnapshotOptions) -> Result<culprit_core::SnapshotAcquisition> {
        let mut s = self.0.clone();
        s.connection = connection.into();
        culprit_core::SnapshotAcquisition::from_snapshot(s)
    }
}

impl ProviderReads for ReplayProvider {}

#[async_trait]
impl culprit_workspace::QuerySession for ReplayProvider {
    async fn explain(&self, _: &str, _: ExplainMode) -> Result<Plan> {
        Err(Error::invalid("unused"))
    }
    async fn live(&self) -> Result<LiveState> {
        Err(Error::invalid("unused"))
    }
    async fn run(&self, _: &str, _: usize) -> Result<ResultSet> {
        Err(Error::invalid("unused"))
    }
}

impl Provider for ReplayProvider {}

fn fixture_snapshot_with_canaries(same_label: &str) -> Snapshot {
    let mut s: Snapshot = serde_json::from_str(include_str!("../../../fixtures/mssql-demo.json")).unwrap();
    s.identity = Some(DatabaseIdentity {
        engine: engine_ids::MSSQL,
        database: s.server.database.clone(),
        location: DatabaseLocation::Server {
            host: "private-db-host.canary.invalid".into(),
            port: 14333,
            instance: Some(same_label.into()),
        },
        incarnation: Some(same_label.into()),
    });
    let pressure = s.pressure.get_or_insert_default();
    pressure.files = vec![FileIo {
        context: FileIoContext::STORAGE,
        name: format!("/private/vol/{same_label}/data.mdf"),
        kind: FileKind::Data,
        database: Some(s.server.database.clone()),
        reads: 5_000.0,
        read_ms: Some(250_000.0),
        read_bytes: Some(5_000.0 * 8192.0),
        writes: 0.0,
        write_ms: Some(0.0),
        write_bytes: Some(0.0),
        scope: Some(FileScope::Database),
        stats_reset: None,
        queued_read_ms: None,
        queued_write_ms: None,
        logical_size: None,
        maximum_size: None,
        write_operation: None,
    }];
    let mut replica = Replica::new(same_label, ReplicaRole::Replica);
    replica.state = Some("SYNCHRONIZED".into());
    replica.error = Some("private-replica-error-canary".into());
    pressure.replicas.push(replica);

    s.push_space(SpaceUsage {
        origin: None,
        name: format!("/private/vol/{same_label}/data.mdf"),
        kind: FileKind::Data,
        scope: FileScope::Database,
        total_bytes: 100.0 * 1024.0 * 1024.0 * 1024.0,
        used_bytes: 97.0 * 1024.0 * 1024.0 * 1024.0,
        parts: Vec::new(),
        growth_enabled: Some(false),
        limit_bytes: Some(100.0 * 1024.0 * 1024.0 * 1024.0),
        reuse_wait: None,
    });
    s
}

fn provisioned_workspace(dir: &std::path::Path, store: Arc<Memory>, snapshot: Snapshot) -> Workspace {
    let ws = Workspace::create_in(dir, Arc::new(culprit_portable_roster::builtin_roster()), store)
        .unwrap()
        .with_provider(
            engine_ids::MSSQL,
            ProviderRegistration::new(
                engine_ids::MSSQL,
                Arc::new(move |_, _| Ok(Box::new(ReplayProvider(snapshot.clone())) as Box<dyn Provider>)),
                ProviderConstructionPolicy::DeferredNativeWork,
                Vec::new(),
            )
            .unwrap(),
        )
        .unwrap();
    add(&ws, "shop");
    ws
}

fn add(ws: &Workspace, name: &str) {
    ws.connections()
        .add(NewConnection {
            name: name.into(),
            input: "mssql://reader@private-db-host.canary.invalid:14333/culprit_demo".into(),
            auth: Some(AuthKind::PASSWORD),
            ..Default::default()
        })
        .unwrap();
}

async fn scan(ws: &Workspace) -> Result<Box<culprit_core::Report>> {
    crate::observed::run(ws, ProviderReadKind::Scan, async |operation| {
        ws.scan("shop", &SnapshotOptions::default(), operation).await
    })
    .await
}

fn digest_of<'a>(name: Option<&'a str>, report: Option<&'a std::path::Path>) -> culprit_workspace::DigestOptions<'a> {
    culprit_workspace::DigestOptions { name, report, since: None, top: 5, top_queries: 5 }
}

#[test]
fn the_audit_log_tells_the_statements_of_two_connections_apart() {
    let home = tempfile::tempdir().unwrap();
    let snapshot = fixture_snapshot_with_canaries("same-label");
    let ws = provisioned_workspace(&home.path().join("workspace"), Arc::new(Memory::default()), snapshot);
    add(&ws, "staging");
    let sql = "SELECT * FROM public.orders";
    let fingerprint = |name: &str| ws.agent_read(name).unwrap().audit_sql_fingerprint(sql).unwrap();
    let original = fingerprint("shop");
    assert_ne!(original, fingerprint("staging"));
    ws.connections().rename("shop", "renamed").unwrap();
    assert_eq!(original, fingerprint("renamed"));
}

#[tokio::test]
async fn a_report_of_another_connection_is_refused_by_every_saved_reader() {
    let home = tempfile::tempdir().unwrap();
    let ws = provisioned_workspace(
        &home.path().join("workspace"),
        Arc::new(Memory::default()),
        fixture_snapshot_with_canaries("deferred"),
    );
    let saved = scan(&ws).await.unwrap();
    let path = ws.reports().directory("shop").unwrap().join(format!("{}.json", saved.snapshot.id));
    let connections = ws.connections();
    let shop = connections.select("shop").unwrap();
    let local = ws.local_saved_report_for(&shop).unwrap();
    let mut claimed = serde_json::to_value(&saved).unwrap();
    std::fs::write(&path, serde_json::to_vec(&claimed).unwrap()).unwrap();
    assert!(local.report().unwrap().is_some(), "a report without an owner is read from its folder");
    for owner in [serde_json::json!("0".repeat(64)), serde_json::Value::Null] {
        claimed["_culprit_owner"] = owner;
        std::fs::write(&path, serde_json::to_vec(&claimed).unwrap()).unwrap();
        assert!(ws.reports().latest("shop", Default::default()).is_err());
        assert!(ws.reports().digest(digest_of(Some("shop"), None)).is_err());
        assert!(local.report().is_err());
        assert!(local.select(|_| Ok(())).is_err());
    }
}

/// Nothing that Culprit shows or shares depends on the workspace's key, so losing it costs only the audit log's
/// fingerprints: a statement of an agent is refused, and everything else works.
#[tokio::test]
async fn without_the_key_only_a_statement_for_the_audit_log_is_refused() {
    let home = tempfile::tempdir().unwrap();
    let dir = home.path().join("workspace");
    let store = Arc::new(Memory::default());
    let ws = provisioned_workspace(&dir, store.clone(), fixture_snapshot_with_canaries("same-label"));
    let account = format!(
        "workspace-redaction:{}",
        culprit_model::plan::digest(dir.canonicalize().unwrap().as_os_str().as_encoded_bytes())
    );
    store.delete(&account).unwrap();

    let report = scan(&ws).await.unwrap();
    ws.reports().digest(digest_of(Some("shop"), None)).unwrap();
    let file = ws.reports().directory("shop").unwrap().join(format!("{}.json", report.snapshot.id));
    ws.reports().digest(digest_of(None, Some(&file))).unwrap();
    let agent = ws.agent_read("shop").unwrap();
    let saved = agent.report(None, None).unwrap().unwrap();
    let shared = culprit_workspace::presentation::disclosure::report(
        &culprit_workspace::resolve_report(&saved, ws.roster()).unwrap(),
    )
    .unwrap();
    let wire = serde_json::to_string(&shared).unwrap();
    assert!(!wire.contains("private-replica-error-canary"));
    for name in ["private-db-host.canary.invalid", "/private/vol/same-label/data.mdf"] {
        assert!(wire.contains(name), "the shared report hides {name}");
    }

    let error = agent.audit_statement("SELECT 1", &[]).err().unwrap();
    assert_eq!(error.code, ErrorCode::PermissionDenied);
    assert_eq!(error.message, culprit_model::t!("engine.secrets.redaction_key_unavailable"));
    assert!(store.get(&account).unwrap().is_none(), "a lost key is never replaced");
}

#[tokio::test]
async fn a_finding_is_exported_by_its_own_id() {
    use culprit_model::plan::export::{ExportFormat, ExportOptions};

    let home = tempfile::tempdir().unwrap();
    let ws = provisioned_workspace(
        &home.path().join("workspace"),
        Arc::new(Memory::default()),
        fixture_snapshot_with_canaries("export-private-label"),
    );
    let scan = scan(&ws).await.unwrap();
    let finding = scan.findings.iter().find(|f| f.check == "missing-index").unwrap();
    let id = finding.id.to_string();
    let (replay, selected) = ws
        .reports()
        .select_from_latest("shop", Default::default(), |view| Ok(view.finding_index_as_published(&id)))
        .unwrap()
        .unwrap();
    assert_eq!(replay.findings[selected.unwrap()].id, finding.id);
    for format in [ExportFormat::Markdown, ExportFormat::Html] {
        let options = ExportOptions::default();
        let file = ws.reports().export_finding("shop", Default::default(), &id, format, &options).unwrap();
        assert!(file.contents.contains(&id));
    }
}

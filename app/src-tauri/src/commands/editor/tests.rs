use super::*;
use culprit_core::LiveState;
use culprit_model::{
    AuthKind, Environment, ServerInfo, error::Error, interactive::ExplainMode, snapshot_options::SnapshotOptions,
};
use culprit_model::{error::Result, interactive::ResultSet};
use culprit_portable_roster::BuiltinPlan as Plan;
use culprit_workspace::{
    NewConnection, Provider, ProviderConstructionPolicy, ProviderReads, ProviderRegistration, Workspace,
};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

struct Writer(Arc<AtomicUsize>);

#[async_trait::async_trait]
impl culprit_workspace::ScanSource for Writer {
    fn engine(&self) -> culprit_model::Engine {
        culprit_portable_roster::builtin_roster().require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap()
    }
    fn source_shutdown(&self) -> culprit_protocol::SourceShutdown {
        culprit_protocol::SourceShutdown::Quiescent
    }
    async fn probe(&self) -> Result<ServerInfo> {
        Err(Error::invalid("Unexpected probe"))
    }
    async fn acquire(&self, _: &str, _: &SnapshotOptions) -> Result<culprit_core::SnapshotAcquisition> {
        Err(Error::invalid("Unexpected snapshot"))
    }
}

impl ProviderReads for Writer {}

#[async_trait::async_trait]
impl culprit_workspace::QuerySession for Writer {
    async fn explain(&self, _: &str, _: ExplainMode) -> Result<Plan> {
        Err(Error::invalid("Unexpected explain"))
    }
    async fn live(&self) -> Result<LiveState> {
        Err(Error::invalid("Unexpected live read"))
    }
    async fn run(&self, _: &str, _: usize) -> Result<ResultSet> {
        Err(Error::invalid("Unexpected read"))
    }
}

#[async_trait::async_trait]
impl Provider for Writer {
    async fn execute(&self, _: &str, _: usize) -> Result<ResultSet> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(ResultSet { columns: vec![], rows: vec![], truncated: false, elapsed_ms: 0.0, messages: vec![] })
    }
}

struct Home(std::path::PathBuf);
impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn production(host: &str) -> NewConnection {
    NewConnection {
        name: "orders".into(),
        input: format!("postgres://reader@{host}/orders").into(),
        environment: Environment::Production,
        auth: Some(AuthKind::NONE),
        ..Default::default()
    }
}

/// The connection as the window shows it.
fn shown(workspace: &Workspace) -> SavedConnectionTarget {
    serde_json::from_value(serde_json::json!({
        "name": "orders",
        "preference_scope": workspace.connections().get("orders").unwrap().preference_scope,
    }))
    .unwrap()
}

fn ask(workspace: &Workspace, statements: &[String]) -> String {
    ask_about_run(workspace, &shown(workspace), statements).unwrap().unwrap()
}

async fn approve(
    workspace: &Workspace,
    target: &SavedConnectionTarget,
    sql: &str,
    approval: &str,
) -> DesktopResult<()> {
    run_read_or_statement(workspace, target, sql, 100, Some(approval), None).await.map(|_| ())
}

fn counting(factories: &Arc<AtomicUsize>, writes: &Arc<AtomicUsize>) -> ProviderRegistration {
    let (factories, writes) = (factories.clone(), writes.clone());
    ProviderRegistration::new(
        culprit_portable_roster::engine_ids::POSTGRES,
        Arc::new(move |_, _| {
            factories.fetch_add(1, Ordering::SeqCst);
            Ok(Box::new(Writer(writes.clone())))
        }),
        ProviderConstructionPolicy::DeferredNativeWork,
        Vec::new(),
    )
    .unwrap()
}

#[test]
fn desktop_rejects_boolean_confirmation_payload() {
    let statement = |extra: serde_json::Value| {
        let mut payload = serde_json::json!({ "sql": "UPDATE orders SET status = 1", "limit": 100 });
        payload.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
        serde_json::from_value::<EditorStatement>(payload)
    };
    let target = serde_json::json!({ "name": "orders", "preference_scope": "shown" });
    assert!(statement(serde_json::json!({ "target": target })).is_ok());
    assert!(statement(serde_json::json!({ "target": target, "confirmed": true })).is_err());
    assert!(statement(serde_json::json!({ "name": "orders" })).is_err(), "a bare name was accepted");
    let command = include_str!("../editor.rs");
    assert!(!command.contains("ws.run("));
    assert!(!command.contains("run_with_immediate_consent"));
}

#[tokio::test]
async fn desktop_production_approval_stays_with_the_original_route() {
    let home = Home(std::env::temp_dir().join(format!("culprit-editor-approval-{}", std::process::id())));
    let factories = Arc::new(AtomicUsize::new(0));
    let writes = Arc::new(AtomicUsize::new(0));
    let workspace = Workspace::open_in(&home.0, Arc::new(culprit_portable_roster::builtin_roster()))
        .with_provider(culprit_portable_roster::engine_ids::POSTGRES, counting(&factories, &writes))
        .unwrap();
    workspace.connections().add(production("original.example.test")).unwrap();
    let sql = "UPDATE orders SET status = 1";
    let statements = [sql.to_string()];
    let unchanged = ask(&workspace, &statements);
    assert!(approve(&workspace, &shown(&workspace), sql, &unchanged).await.is_ok());
    assert_eq!(factories.load(Ordering::SeqCst), 1);
    assert_eq!(writes.load(Ordering::SeqCst), 1);

    let pending = ask(&workspace, &statements);
    workspace.connections().replace(production("replacement.example.test")).unwrap();
    let result = approve(&workspace, &shown(&workspace), sql, &pending).await;
    assert_eq!(factories.load(Ordering::SeqCst), 1, "replacement factory ran");
    assert_eq!(writes.load(Ordering::SeqCst), 1, "replacement received a write");
    let error = result.expect_err("approval for the replaced route was accepted");
    assert_eq!(tauri::ipc::InvokeError::from(error).0["code"], "permission_denied");
}

/// Every command that acts on the open connection, with the window still showing the server its name used to mean.
#[tokio::test]
async fn a_window_showing_the_former_server_never_reaches_the_one_that_took_its_name() {
    use crate::commands::{activity, localization::AppLanguage, plans, reports, timeline};
    use tauri::Manager;

    let home = Home(std::env::temp_dir().join(format!("culprit-editor-former-{}", std::process::id())));
    let factories = Arc::new(AtomicUsize::new(0));
    let writes = Arc::new(AtomicUsize::new(0));
    let workspace = Arc::new(
        Workspace::open_in(&home.0, Arc::new(culprit_portable_roster::builtin_roster()))
            .with_provider(culprit_portable_roster::engine_ids::POSTGRES, counting(&factories, &writes))
            .unwrap(),
    );
    let app = tauri::test::mock_app();
    assert!(app.manage(AppLanguage::default()));
    assert!(app.manage(workspace.clone()));
    let staging = |host| NewConnection { environment: Environment::Staging, ..production(host) };
    workspace.connections().add(staging("former.example.test")).unwrap();
    let former = shown(&workspace);
    let target =
        || SavedConnectionTarget { name: former.name.clone(), preference_scope: former.preference_scope.clone() };
    workspace.connections().replace(staging("replacement.example.test")).unwrap();

    let sql = "UPDATE orders SET status = 1".to_string();
    let run = |approval| EditorStatement { target: target(), sql: sql.clone(), limit: 1, approval, asked_for: None };
    let wire = |error: DesktopError| serde_json::to_value(tauri::ipc::InvokeError::from(error).0).unwrap();
    let plain = |error: Error| serde_json::to_value(error).unwrap();
    let (ws, lang) = (|| app.state::<Arc<Workspace>>(), || app.state::<AppLanguage>());
    let replacement = || SavedConnectionTarget::shown(&workspace, &former.name);
    let events = || culprit_workspace::EventsRequest { cloud: Some(false), ..Default::default() };
    let report_id = || "20261122T120000.000Z".to_string();
    let localized = || LocalizedWorkspace { ws: ws(), language: lang().current() };
    let refused = [
        ("live", activity::live(ws(), lang(), target(), None).await.err().map(wire)),
        ("wait sample", activity::wait_sample(ws(), lang(), target(), 1, None).await.err().map(wire)),
        ("waits", activity::waits(ws(), lang(), target(), report_id()).await.err().map(plain)),
        (
            "dashboard live",
            activity::dashboard_live(ws(), lang(), target(), report_id(), "binding".into()).await.err().map(plain),
        ),
        ("deadlocks", activity::deadlocks(ws(), lang(), target(), 1.0, None).await.err().map(wire)),
        ("progress", plans::query_progress(ws(), lang(), target(), "7".into(), false).await.err().map(plain)),
        (
            "query plan",
            plans::query_plan(ws(), lang(), target(), "q1".into(), None, report_id(), None).await.err().map(wire),
        ),
        (
            "last actual plan",
            plans::last_actual_plan(ws(), lang(), target(), "q1".into(), None, report_id(), None).await.err().map(wire),
        ),
        (
            "export query plan",
            plans::export_query_plan(
                localized(),
                target(),
                report_id(),
                "q1".into(),
                None,
                culprit_workspace::export::ExportFormat::Markdown,
                culprit_workspace::export::ExportOptions::default(),
            )
            .await
            .err()
            .map(plain),
        ),
        ("brief", reports::brief(ws(), target(), report_id(), "f1".into()).await.err().map(plain)),
        (
            "export finding",
            reports::export_finding(
                ws(),
                lang(),
                target(),
                report_id(),
                "f1".into(),
                culprit_workspace::export::ExportFormat::Markdown,
                culprit_workspace::export::ExportOptions::default(),
            )
            .await
            .err()
            .map(plain),
        ),
        ("index advice", reports::index_advice(ws(), lang(), target(), report_id()).await.err().map(plain)),
        ("dashboard", reports::dashboard(ws(), lang(), target(), report_id()).await.err().map(plain)),
        ("lint", lint_sql(ws(), lang(), target(), "DROP TABLE orders".into()).await.err().map(plain)),
        ("drift", reports::drift(ws(), lang(), target(), replacement()).await.err().map(plain)),
        ("drift the other way", reports::drift(ws(), lang(), replacement(), target()).await.err().map(plain)),
        ("changes", timeline::changes(ws(), lang(), target(), Default::default()).await.err().map(plain)),
        ("events", timeline::events(ws(), lang(), target(), events()).await.err().map(plain)),
        ("cloud", timeline::cloud(ws(), lang(), target(), events()).await.err().map(plain)),
        ("run", run_sql(ws(), lang(), run(None)).await.err().map(wire)),
        ("approved run", run_sql(ws(), lang(), run(Some("token".into()))).await.err().map(wire)),
        ("approval", prepare_run_approval(ws(), lang(), target(), vec![sql.clone()]).await.err().map(plain)),
        ("catalog", catalog(ws(), lang(), target()).await.err().map(plain)),
        (
            "explain analyze",
            plans::explain(ws(), lang(), target(), "SELECT 1".into(), ExplainMode::Analyze, None).await.err().map(wire),
        ),
        ("mark", timeline::mark(ws(), lang(), target(), "deploy".into(), None).await.err().map(plain)),
        ("unmark", timeline::unmark(ws(), lang(), target(), "deploy".into()).await.err().map(plain)),
    ];
    for (command, error) in refused {
        let error = error.unwrap_or_else(|| panic!("{command} was accepted"));
        assert_eq!(error["detail"]["collection-stopped"], "source-changed", "{command}: {error}");
    }
    assert_eq!(factories.load(Ordering::SeqCst), 0, "the replacement was contacted");
    assert_eq!(writes.load(Ordering::SeqCst), 0);
}

#[test]
fn preview_text_uses_the_admitted_engines_quoting_and_limit() {
    use culprit_model::sql::{ColumnSort, SortDirection, TablePreviewOptions};
    use culprit_portable_roster::engine_ids;
    let roster = culprit_portable_roster::builtin_roster();
    let name = "odd`\"\\]name";
    let options = TablePreviewOptions {
        schema: "dbo".into(),
        table: name.into(),
        order: Some(ColumnSort { column: name.into(), direction: SortDirection::Desc }),
        filter: Some("order_id > 1 -- note".into()),
        limit: 3,
    };
    for (engine, schema, ident, select, limit) in [
        (engine_ids::MSSQL, "[dbo]", r#"[odd`"\]]name]"#, "SELECT TOP (3)", ""),
        (engine_ids::POSTGRES, "\"dbo\"", r#""odd`""\]name""#, "SELECT", " LIMIT 3"),
        (engine_ids::YUGABYTE, "\"dbo\"", r#""odd`""\]name""#, "SELECT", " LIMIT 3"),
        (engine_ids::MYSQL, "`dbo`", r#"`odd``"\]name`"#, "SELECT", " LIMIT 3"),
        (engine_ids::SQLITE, "\"dbo\"", r#""odd`""\]name""#, "SELECT", " LIMIT 3"),
        (engine_ids::CLICKHOUSE, "`dbo`", r#"`odd\`"\\]name`"#, "SELECT", " LIMIT 3"),
    ] {
        let expected =
            format!("{select} * FROM {schema}.{ident} WHERE (\norder_id > 1 -- note\n) ORDER BY {ident} DESC{limit}");
        assert_eq!(render_preview_in(&roster, &engine, &options).unwrap(), expected, "{engine}");
    }
    let narrow = culprit_portable_roster::builtin_subset(&[engine_ids::SQLITE]).unwrap();
    let error = render_preview_in(&narrow, &engine_ids::POSTGRES, &options).unwrap_err();
    assert_eq!(error.code, culprit_model::error::ErrorCode::InvalidInput);
    assert_eq!(error.hint.as_deref(), Some("postgres"));
}

#[tokio::test]
async fn offline_lint_uses_the_saved_snapshot_owner_to_render_copyable_sql() {
    use tauri::Manager;

    let home = Home(std::env::temp_dir().join(format!("culprit-desktop-offline-lint-{}", std::process::id())));
    let workspace = Arc::new(Workspace::open_in(&home.0, Arc::new(culprit_portable_roster::builtin_roster())));
    let app = tauri::test::mock_app();
    assert!(app.manage(crate::commands::localization::AppLanguage::default()));
    assert!(app.manage(workspace.clone()));
    workspace.connections().add(production("offline.example.test")).unwrap();
    let saved = shown(&workspace);
    let lint = || {
        lint_sql(
            app.state(),
            app.state(),
            SavedConnectionTarget::shown(&workspace, &saved.name),
            "CREATE INDEX idx_orders_created ON orders (created_at);".into(),
        )
    };
    assert_eq!(lint().await.unwrap().0, serde_json::json!([]));

    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/postgres-demo.json");
    let report = culprit_workspace::reading::open_in(&path, workspace.roster()).unwrap();
    culprit_workspace::reports::save(&workspace.reports().directory(&saved.name).unwrap(), &report).unwrap();
    let findings = lint().await.unwrap().0;
    assert!(
        findings
            .as_array()
            .unwrap()
            .iter()
            .any(|finding| finding["fix"]["sql"]
                == "CREATE INDEX CONCURRENTLY idx_orders_created ON orders (created_at);")
    );
}

use super::*;
use culprit_core::LiveState;
use culprit_model::Secret;
use culprit_model::{AuthKind, SessionAction, error::ErrorCode};
use culprit_model::{
    EngineId, ServerInfo,
    error::{Error, Result},
    snapshot_options::SnapshotOptions,
};
use culprit_model::{
    Environment,
    interactive::{ExplainMode, ResultSet},
};
use culprit_portable_roster::BuiltinPlan as Plan;
#[cfg(test)]
use culprit_portable_roster::engine_ids;
use culprit_protocol::connection::ConnectionSpec;
use culprit_protocol::provider_observation::ProviderReadKind;

#[path = "../tests/session_actions/support.rs"]
mod session_action_support;

fn temp_home(tag: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("culprit-{tag}-{}-{:?}", std::process::id(), std::thread::current().id()))
}

#[test]
fn only_an_unconfigured_in_memory_workspace_can_choose_its_secret_store() {
    let dir = tempfile::tempdir().unwrap();
    let roster = Arc::new(culprit_portable_roster::builtin_roster());
    let store = || Arc::new(secrets::Memory::default());
    let home = dir.path().to_owned();
    // Exercise the same opening path as Workspace::open without touching the OS keychain.
    let opened =
        Workspace::open_existing(Paths { config: home.clone(), data: home.clone() }, store(), roster.clone()).unwrap();
    let created = Workspace::create_in(home.join("created"), roster.clone(), store()).unwrap();
    let installed = Workspace::open_in(&home, roster).with_secrets(store()).unwrap();
    for workspace in [opened, created, installed] {
        let Err(error) = workspace.with_secrets(store()) else {
            panic!("a configured secret store was replaced");
        };
        assert_eq!(error.code, ErrorCode::InvalidInput);
    }
}

#[test]
fn passwords_live_in_the_workspace_secret_store_not_the_keychain_or_the_file() {
    let home = temp_home("secrets");
    let ws = Workspace::open_in(&home, std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
    let draft: NewConnection = serde_json::from_value(serde_json::json!({
        "name": "shop", "environment": "development",
        "input": "postgres://app:embedded-password@db.example:5432/shop", "password": "s3cret"
    }))
    .unwrap();
    ws.connections().add(draft).unwrap();
    assert!(ws.connections().get("shop").unwrap().has_secret);
    let shop_id = ws.connections().id("shop").unwrap();
    let account = ws.store.get("shop").unwrap().password_account.unwrap();
    assert!(shop_id.starts_with("conn-"));
    assert!(
        ws.secrets.get(&account).unwrap().as_ref().map(Secret::expose_secret) == Some("s3cret"),
        "credential did not match the fixture"
    );
    assert!(
        ws.secrets.get("shop").unwrap().is_none(),
        "keychain entries use the committed account, independently of the alias"
    );
    let file = std::fs::read_to_string(home.join("connections.toml")).unwrap();
    assert!(!file.contains("s3cret") && !file.contains("embedded-password"));

    ws.connections().rename("shop", "shop-main").unwrap();
    assert_eq!(ws.connections().id("shop-main").unwrap(), shop_id, "renaming preserves the immutable connection ID");
    assert!(
        ws.secrets.get(&account).unwrap().as_ref().map(Secret::expose_secret) == Some("s3cret"),
        "credential did not match the fixture"
    );
    ws.connections().remove("shop-main").unwrap().report_retirement.unwrap();
    assert!(ws.secrets.get(&account).unwrap().is_none());
    let _ = std::fs::remove_dir_all(home);
}

#[tokio::test]
async fn a_connection_saved_without_a_password_never_sends_one_left_under_its_name() {
    #[derive(Debug, PartialEq)]
    enum PasswordObservation {
        Absent,
        Matched,
        Unexpected,
    }
    let home = temp_home("stale-secret");
    let sent = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = sent.clone();
    let ws = Workspace::open_in(&home, std::sync::Arc::new(culprit_portable_roster::builtin_roster()))
        .with_provider(
            engine_ids::POSTGRES,
            crate::ProviderRegistration::new(
                engine_ids::POSTGRES,
                Arc::new(move |spec: &ConnectionSpec, _context| {
                    let observation = match &spec.password {
                        None => PasswordObservation::Absent,
                        Some(password) if password.expose_secret() == "new-password" => PasswordObservation::Matched,
                        Some(_) => PasswordObservation::Unexpected,
                    };
                    seen.lock().unwrap().push(observation);
                    Ok(Box::new(Sessions(engine_ids::POSTGRES, Arc::default())) as Box<dyn Provider>)
                }),
                crate::ProviderConstructionPolicy::DeferredNativeWork,
                Vec::new(),
            )
            .unwrap(),
        )
        .unwrap();
    ws.connections()
        .add(NewConnection {
            name: "shop".into(),
            input: "postgres://app@other-server.example:5432/shop".into(),
            ..Default::default()
        })
        .unwrap();
    // A password left behind under either the alias or the ID must never be sent without a committed password account.
    let shop_id = ws.connections().id("shop").unwrap();
    ws.secrets.set("shop", &"old-server-password".into()).unwrap();
    ws.secrets.set(&shop_id, &"old-id-password".into()).unwrap();
    let _ = crate::tests::observe_provider(&ws, ProviderReadKind::Probe, async |operation| {
        ws.connections().probe(crate::ProbeRequest::Saved("shop"), operation).await
    })
    .await;
    ws.connections().set_password("shop", &"new-password".into()).unwrap();
    let _ = crate::tests::observe_provider(&ws, ProviderReadKind::Probe, async |operation| {
        ws.connections().probe(crate::ProbeRequest::Saved("shop"), operation).await
    })
    .await;
    assert_eq!(*sent.lock().unwrap(), [PasswordObservation::Absent, PasswordObservation::Matched]);
    let _ = std::fs::remove_dir_all(home);
}

fn leave_report(ws: &Workspace, name: &str, id: &str) {
    let mut report: culprit_core::Report =
        serde_json::from_str(include_str!("../../../fixtures/pg-demo.report.json")).unwrap();
    report.snapshot.id = id.into();
    report.snapshot.connection = name.into();
    crate::reports::save_for_connection(ws, name, &report).unwrap();
}

fn last_report_id(ws: &Workspace, name: &str) -> Option<String> {
    ws.connections().get(name).unwrap().last_report.map(|r| r.id)
}

#[test]
fn a_name_given_to_another_connection_never_shows_the_removed_ones_reports() {
    let home = tempfile::tempdir().unwrap();
    let ws = Workspace::open_in(home.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
    let add = |name: &str, host: &str| {
        ws.connections()
            .add(NewConnection {
                name: name.into(),
                input: format!("postgres://app@{host}:5432/shop").into(),
                auth: Some(AuthKind::NONE),
                ..Default::default()
            })
            .unwrap()
    };
    let retired = || -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(ws.paths.removed_reports_dir())
            .map(|d| d.filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().into_owned()).collect())
            .unwrap_or_default();
        names.sort();
        names
    };

    add("prod", "old-server.example");
    let old_prod_id = ws.connections().id("prod").unwrap();
    leave_report(&ws, "prod", "old-server-scan");

    // Reusing an active alias without `replace: true` is refused and leaves the existing connection & report intact.
    let duplicate_err = ws
        .connections()
        .add(NewConnection {
            name: "prod".into(),
            input: "postgres://app@accidental-overwrite.example:5432/other".into(),
            auth: Some(AuthKind::NONE),
            ..Default::default()
        })
        .unwrap_err();
    assert_eq!(duplicate_err.code, ErrorCode::InvalidInput);
    assert_eq!(ws.connections().id("prod").unwrap(), old_prod_id);
    assert_eq!(last_report_id(&ws, "prod").as_deref(), Some("old-server-scan"));

    // Explicit `replace_connection` retires the old connection's reports to `.removed/` and assigns a fresh connection ID.
    ws.connections()
        .replace(NewConnection {
            name: "prod".into(),
            input: "postgres://app@replaced-server.example:5432/shop".into(),
            auth: Some(AuthKind::NONE),
            ..Default::default()
        })
        .unwrap();
    let replaced_id = ws.connections().id("prod").unwrap();
    assert_ne!(replaced_id, old_prod_id);
    assert_eq!(last_report_id(&ws, "prod"), None, "replaced alias must never inherit previous database's report");
    let moved = retired();
    assert!(moved.len() == 1 && moved[0].starts_with("prod-"), "{moved:?}");
    let kept = ws.paths.removed_reports_dir().join(&moved[0]).join("latest.json");
    assert!(std::fs::read_to_string(kept).unwrap().contains("old-server-scan"));

    // Removing and re-adding under the same alias also assigns a fresh ID and retires the removed reports.
    leave_report(&ws, "prod", "replaced-scan");
    ws.connections().remove("prod").unwrap().report_retirement.unwrap();
    add("prod", "new-server.example");
    assert_eq!(last_report_id(&ws, "prod"), None);
    assert_eq!(retired().len(), 2);

    // Renaming into a name a removed connection used keeps the renamed connection's own ID and reports untouched.
    add("gone", "old-server.example");
    leave_report(&ws, "gone", "gone-scan");
    ws.connections().remove("gone").unwrap().report_retirement.unwrap();
    assert_eq!(retired().len(), 3);
    add("staging", "staging.example");
    let staging_id = ws.connections().id("staging").unwrap();
    let staging_dir = ws.reports().directory("staging").unwrap();
    leave_report(&ws, "staging", "staging-scan");
    ws.connections().rename("staging", "gone").unwrap();
    assert_eq!(ws.connections().id("gone").unwrap(), staging_id);
    assert_eq!(ws.reports().directory("gone").unwrap(), staging_dir, "report directory does not move on rename");
    assert_eq!(last_report_id(&ws, "gone").as_deref(), Some("staging-scan"));

    // Distinct-case aliases get distinct immutable IDs and never collide even on case-insensitive filesystems.
    add("Shop", "shop.example");
    leave_report(&ws, "Shop", "shop-scan");
    add("shop", "other.example");
    assert_ne!(ws.connections().id("Shop").unwrap(), ws.connections().id("shop").unwrap());
    assert_eq!(last_report_id(&ws, "Shop").as_deref(), Some("shop-scan"));
    assert_eq!(last_report_id(&ws, "shop"), None);
}

/// Records interrupts; supports cancelling statements only.
struct Sessions(EngineId, Arc<std::sync::Mutex<Vec<(culprit_protocol::SessionActionTarget, SessionAction)>>>);

#[async_trait::async_trait]
impl crate::ScanSource for Sessions {
    fn engine(&self) -> culprit_model::Engine {
        culprit_portable_roster::builtin_roster().require(&(self.0)).unwrap()
    }
    fn source_shutdown(&self) -> culprit_protocol::SourceShutdown {
        culprit_protocol::SourceShutdown::Quiescent
    }
    async fn probe(&self) -> Result<ServerInfo> {
        Err(Error::new(ErrorCode::Unsupported, "test double"))
    }
    async fn acquire(&self, _: &str, _: &SnapshotOptions) -> Result<culprit_core::SnapshotAcquisition> {
        Err(Error::new(ErrorCode::Unsupported, "test double"))
    }
}

#[async_trait::async_trait]
impl crate::ProviderReads for Sessions {
    async fn query_progress(&self, session: &str, _: bool) -> Result<culprit_core::QueryProgress> {
        Ok(culprit_core::QueryProgress::unobserved(session, self.0.clone(), "2026-10-24T00:00:00Z".into()))
    }
}

#[async_trait::async_trait]
impl crate::QuerySession for Sessions {
    async fn explain(&self, _: &str, _: ExplainMode) -> Result<Plan> {
        Err(Error::new(ErrorCode::Unsupported, "test double"))
    }
    async fn live(&self) -> Result<LiveState> {
        let native = match crate::fixture_admission::fixture_engine(self.0.clone()).spec().session_id_format() {
            culprit_model::SessionIdFormat::NativeId => "42",
            culprit_model::SessionIdFormat::NativeIdAndGeneration => "3d2d9e10-555b-4ae2-a683-a8402505e416/42",
        };
        let mut live = session_action_support::live(self.0.clone(), native);
        live.session_actions = self.session_actions();
        Ok(live)
    }
    async fn run(&self, _: &str, _: usize) -> Result<ResultSet> {
        Err(Error::new(ErrorCode::Unsupported, "test double"))
    }
}

#[async_trait::async_trait]
impl Provider for Sessions {
    fn session_actions(&self) -> Vec<SessionAction> {
        vec![SessionAction::Cancel]
    }
    async fn interrupt_session(
        &self,
        target: &culprit_protocol::SessionActionTarget,
        action: SessionAction,
    ) -> Result<culprit_protocol::SessionActionOutcome> {
        self.1.lock().unwrap().push((target.clone(), action));
        Ok(culprit_protocol::SessionActionOutcome::SignalSent)
    }
}

#[tokio::test]
async fn sessions_are_never_interrupted_on_production() {
    let home = temp_home("sessions");
    let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
    let recorded = calls.clone();
    let ws = Workspace::open_in(&home, std::sync::Arc::new(culprit_portable_roster::builtin_roster()))
        .with_provider(
            engine_ids::POSTGRES,
            crate::ProviderRegistration::new(
                engine_ids::POSTGRES,
                Arc::new(move |_, _context| {
                    Ok(Box::new(Sessions(engine_ids::POSTGRES, recorded.clone())) as Box<dyn Provider>)
                }),
                crate::ProviderConstructionPolicy::DeferredNativeWork,
                Vec::new(),
            )
            .unwrap(),
        )
        .unwrap();
    for (name, environment) in [("shop-dev", Environment::Development), ("shop-prod", Environment::Production)] {
        ws.connections()
            .add(NewConnection {
                name: name.into(),
                input: "postgres://app@db.example:5432/shop".into(),
                environment,
                auth: Some(AuthKind::NONE),
                ..Default::default()
            })
            .unwrap();
    }

    let prod = ws.execution().live(&ws.connections().select("shop-prod").unwrap()).await.unwrap().into_live();
    assert!(prod.session_actions.is_empty() && prod.session_actions_note.is_some());
    let e = ws
        .execution()
        .interrupt_session(
            &ws.connections().select("shop-prod").unwrap(),
            &session_action_support::unbound_request("shop-prod", SessionAction::Cancel),
        )
        .await
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::PermissionDenied);

    let dev_conn = ws.connections();
    let shop_dev = dev_conn.select("shop-dev").unwrap();
    let dev = ws.execution().live(&shop_dev).await.unwrap().into_live();
    assert_eq!(dev.session_actions, vec![SessionAction::Cancel]);
    let request =
        dev.action_request_in("42", SessionAction::Cancel, crate::fixture_admission::fixture_roster()).unwrap();
    let mut unsupported = request.clone();
    unsupported.action = SessionAction::Terminate;
    assert_eq!(
        ws.execution().interrupt_session(&shop_dev, &unsupported).await.unwrap_err().code,
        ErrorCode::Unsupported
    );
    let mut unknown = request.clone();
    unknown.target.activity.session.generation.clear();
    assert_eq!(ws.execution().interrupt_session(&shop_dev, &unknown).await.unwrap_err().code, ErrorCode::Unsupported);
    assert_eq!(
        ws.execution().interrupt_session(&shop_dev, &request).await.unwrap(),
        culprit_protocol::SessionActionOutcome::SignalSent
    );
    assert_eq!(*calls.lock().unwrap(), vec![(request.target, SessionAction::Cancel)]);
    let _ = std::fs::remove_dir_all(home);
}

#[tokio::test]
async fn native_sessions_keep_complete_identity_for_progress_and_actions() {
    let home = temp_home("native-sessions");
    let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
    let recorded = calls.clone();
    let ws = Workspace::open_in(&home, std::sync::Arc::new(culprit_portable_roster::builtin_roster()))
        .with_provider(
            engine_ids::YUGABYTE,
            crate::ProviderRegistration::new(
                engine_ids::YUGABYTE,
                Arc::new(move |_, _context| {
                    Ok(Box::new(Sessions(engine_ids::YUGABYTE, recorded.clone())) as Box<dyn Provider>)
                }),
                crate::ProviderConstructionPolicy::DeferredNativeWork,
                Vec::new(),
            )
            .unwrap(),
        )
        .unwrap();
    for (name, environment) in [("yb-dev", Environment::Development), ("yb-prod", Environment::Production)] {
        ws.connections()
            .add(NewConnection {
                name: name.into(),
                input: "yugabyte://app@db.example:5433/shop".into(),
                environment,
                auth: Some(AuthKind::NONE),
                ..Default::default()
            })
            .unwrap();
    }
    let id = "3d2d9e10-555b-4ae2-a683-a8402505e416/42/2026-10-23T21:00:00.123456Z";
    let progress = ws.execution().query_progress(&ws.connections().select("yb-dev").unwrap(), id, false).await.unwrap();
    assert_eq!(progress.session, id);
    assert_eq!(progress.engine, engine_ids::YUGABYTE);
    for malformed in ["42", "node/42/2026-10-23T21:00:00Z"] {
        assert_eq!(
            ws.execution()
                .query_progress(&ws.connections().select("yb-dev").unwrap(), malformed, false)
                .await
                .unwrap_err()
                .code,
            ErrorCode::InvalidInput
        );
    }
    let live = ws.execution().live(&ws.connections().select("yb-dev").unwrap()).await.unwrap().into_live();
    let request =
        live.action_request_in(id, SessionAction::Cancel, crate::fixture_admission::fixture_roster()).unwrap();
    let mut production = request.clone();
    production.route.connection = "yb-prod".into();
    assert_eq!(
        ws.execution()
            .interrupt_session(&ws.connections().select("yb-prod").unwrap(), &production)
            .await
            .unwrap_err()
            .code,
        ErrorCode::PermissionDenied
    );
    assert_eq!(
        ws.execution().interrupt_session(&ws.connections().select("yb-dev").unwrap(), &request).await.unwrap(),
        culprit_protocol::SessionActionOutcome::SignalSent
    );
    assert_eq!(request.target.activity.session.id, "3d2d9e10-555b-4ae2-a683-a8402505e416/42");
    assert_eq!(request.target.activity.session.generation, "2026-10-23T21:00:00.123456Z");
    assert_eq!(*calls.lock().unwrap(), vec![(request.target, SessionAction::Cancel)]);
    let _ = std::fs::remove_dir_all(home);
}

// What a person reads when a connection, a period or a pasted deadlock can't be used, word for word: these messages come
// from locales/en.json.
#[tokio::test]
async fn what_cannot_be_done_with_a_connection_says_why_in_english() {
    let home = temp_home("english");
    let ws = Workspace::open_in(&home, std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
    let said = |result: Result<ConnectionInfo>| {
        let e = result.unwrap_err();
        (e.message, e.hint)
    };
    assert_eq!(
        said(ws.connections().add(NewConnection {
            name: "x".into(),
            input: "db.example".into(),
            ..Default::default()
        })),
        (
            "Can't tell which database engine this is".into(),
            Some(
                "Choose the engine explicitly: SQL Server, PostgreSQL, YugabyteDB, \
                 MySQL, SQLite or ClickHouse (--engine in the CLI)"
                    .into()
            )
        )
    );
    let file = home.join("app.db");
    ws.connections()
        .add(NewConnection {
            name: "file".into(),
            input: file.to_string_lossy().into_owned().into(),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(
        said(ws.connections().set_password("file", &"x".into())).0,
        "'file' does not use password authentication"
    );
    ws.connections()
        .add(NewConnection {
            name: "shop".into(),
            input: "postgres://app@db.example:5432/shop".into(),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(said(ws.connections().set_password("shop", &"".into())).0, "The password is empty");
    let missing = home.join("missing.log");
    let (message, hint) = said(ws.connections().set_query_log("file", Some(&missing)));
    assert!(message.starts_with(&format!("Can't read {}: ", missing.display())), "{message}");
    assert_eq!(hint.as_deref(), Some("Give the path of the log file the application writes, e.g. log/production.log."));
    let folder = std::fs::canonicalize(&home).unwrap();
    assert_eq!(
        said(ws.connections().set_query_log("file", Some(&home))).0,
        format!("{} isn't a file", folder.display())
    );

    let candidate = ImportCandidate {
        candidate_id: None,
        alias: "shop".into(),
        source: ImportSource::Ads,
        origin: "shop".into(),
        file: "settings.json".into(),
        engine: engine_ids::POSTGRES,
        environment: Environment::Development,
        host: "db.example".into(),
        port: Some(5432),
        database: Some("shop".into()),
        user: Some("app".into()),
        auth: AuthKind::PASSWORD,
        options: Default::default(),
        options_not_imported: Vec::new(),
        unnamed_options_not_imported: 0,
        note: None,
        saved_as: None,
        review: None,
    };
    let e = ws.connections().save_imports(&[candidate]).unwrap_err();
    assert_eq!(
        (e.message.as_str(), e.hint.as_deref()),
        ("A connection named 'shop' already exists", Some("Pick another alias for it"))
    );

    let discovered = |cloud: Cloud| DiscoveredDatabase {
        alias: "yb".into(),
        cloud,
        engine: engine_ids::YUGABYTE,
        environment: Environment::Development,
        server: "yb".into(),
        host: "yb.example".into(),
        database: "yugabyte".into(),
        location: String::new(),
        subscription: String::new(),
        resource_group: String::new(),
        port: None,
        user: None,
        region: None,
        auth: AuthKind::PASSWORD,
        saved_as: None,
        review: None,
        candidate_id: None,
    };
    assert_eq!(
        said(ws.connections().add_discovered(&discovered(Cloud::Aws))).0,
        "YugabyteDB is not an Amazon RDS engine"
    );
    assert_eq!(
        said(ws.connections().add_discovered(&discovered(Cloud::Azure))).0,
        "YugabyteDB is not an Azure flexible-server engine"
    );

    let workspace = &ws;
    let refused = |input: &str| {
        let new = NewConnection {
            name: "iam".into(),
            input: input.into(),
            auth: Some(AuthKind::AWS_IAM),
            ..Default::default()
        };
        async move {
            observe_provider(workspace, ProviderReadKind::Probe, async |operation| {
                workspace.connections().probe(crate::ProbeRequest::Draft(&new), operation).await
            })
            .await
            .unwrap_err()
        }
    };
    assert_eq!(
        refused("postgres://db.example/shop").await.message,
        "AWS IAM authentication needs a database user name"
    );
    assert_eq!(
        refused("yugabyte://app@db.example/shop").await.message,
        "AWS RDS IAM authentication does not apply to YugabyteDB"
    );
    let e = refused("postgres://app@db.example/shop").await;
    assert_eq!(e.message, "Can't tell which AWS region this RDS endpoint is in");
    assert_eq!(e.hint.as_deref(), Some("Add ?region=… to the connection"));

    let variable = "CULPRIT_ENGLISH_TEST_UNSET_PASSWORD";
    ws.connections()
        .add(NewConnection {
            name: "from-env".into(),
            input: "postgres://app@db.example:5432/shop".into(),
            password_env: Some(variable.into()),
            ..Default::default()
        })
        .unwrap();
    let e = observe_provider(&ws, ProviderReadKind::Probe, async |operation| {
        ws.connections().probe(crate::ProbeRequest::Saved("from-env"), operation).await
    })
    .await
    .unwrap_err();
    assert_eq!(e.message, format!("Environment variable {variable} is not set"));
    assert_eq!(e.hint, Some(format!("Connection 'from-env' reads its password from {variable}")));

    ws.queries()
        .put(saved::SaveQuery {
            name: "q".into(),
            sql: "SELECT 1".into(),
            connection: None,
            description: None,
            previous_name: None,
        })
        .unwrap();
    let e = ws.execution().run_saved("q", None, 10, false).await.unwrap_err();
    assert_eq!(
        (e.message.as_str(), e.hint.as_deref()),
        ("'q' isn't tied to a connection", Some("Pass the connection to run it on."))
    );
    let _ = std::fs::remove_dir_all(home);
}

#[test]
fn periods_and_pasted_deadlocks_that_cannot_be_read_say_why_in_english() {
    let e = EventsRequest { start: Some("soon".into()), ..Default::default() }.range().unwrap_err();
    assert_eq!(e.message, "`start` isn't a timestamp: soon");
    assert_eq!(e.hint.as_deref(), Some("Use ISO 8601 with a time zone, e.g. 2026-10-11T14:05:00Z"));
    let backwards = EventsRequest {
        start: Some("2026-10-11T14:05:00Z".into()),
        end: Some("2026-10-10T14:05:00Z".into()),
        ..Default::default()
    };
    assert_eq!(backwards.range().unwrap_err().message, "The period is empty: its start must come before its end");

    let e = crate::plan_io::deadlocks("nothing to see", &culprit_portable_roster::builtin_roster()).unwrap_err();
    assert_eq!(e.message, "No deadlock found in that text");
    assert_eq!(
        e.hint.as_deref(),
        Some(
            "Paste a SQL Server deadlock graph (.xdl XML), the LATEST DETECTED DEADLOCK section of SHOW ENGINE INNODB \
             STATUS, or the PostgreSQL log lines from \"deadlock detected\" to STATEMENT."
        )
    );
    assert_eq!(
        crate::plan_io::deadlocks(&"x".repeat(8 * 1024 * 1024 + 1), &culprit_portable_roster::builtin_roster())
            .unwrap_err()
            .message,
        "That text is larger than 8 MB; paste one deadlock at a time"
    );
}

pub(crate) async fn observe_provider<T>(
    workspace: &crate::Workspace,
    kind: ProviderReadKind,
    start: impl std::ops::AsyncFnOnce(
        crate::ProviderOperationObservation,
    ) -> culprit_model::error::Result<crate::ProviderCall<T>>,
) -> culprit_model::error::Result<T> {
    let owner = workspace.begin_provider_read(kind)?;
    let result = start(owner.operation()?).await;
    owner.finish_call(result).into_result()
}

#[test]
fn roster_driver_admission_distinguishes_excluded_and_installed_driver() {
    use crate::registry::DriverAdmissionError;
    use culprit_model::EngineRefusal;

    let dir = tempfile::tempdir().unwrap();
    let roster = Arc::new(culprit_portable_roster::builtin_subset(&[engine_ids::SQLITE]).unwrap());
    let workspace = Workspace::open_in(dir.path(), roster.clone());
    assert!(Arc::ptr_eq(&roster, &workspace.shared_roster()));
    let excluded = workspace.resolve_driver(&engine_ids::POSTGRES).err().unwrap();
    assert!(matches!(
        excluded,
        DriverAdmissionError::Refused(EngineRefusal::UnknownEngine { tag }) if tag.as_ref() == "postgres"
    ));
    #[cfg(feature = "sqlite")]
    assert_eq!(workspace.resolve_driver(&engine_ids::SQLITE).unwrap().0.id(), engine_ids::SQLITE);
    #[cfg(not(feature = "sqlite"))]
    assert!(matches!(
        workspace.resolve_driver(&engine_ids::SQLITE).err(),
        Some(DriverAdmissionError::Refused(EngineRefusal::DriverNotInstalled { id })) if id == engine_ids::SQLITE
    ));
}

#[test]
fn scoped_connection_settings_keep_the_same_reply_and_do_not_write_for_an_excluded_owner() {
    let home = tempfile::tempdir().unwrap();
    let ws = Workspace::open_in(home.path(), Arc::new(culprit_portable_roster::builtin_roster()));
    let draft = NewConnection {
        name: "shop".into(),
        input: "postgres://reader@database.invalid/orders".into(),
        ..Default::default()
    };
    ws.connections().add(draft).unwrap();
    let settings = ConnectionSettings { environment: Environment::Development, security: None };
    let legacy = ws.connections().set_settings("shop", &settings).unwrap();
    let scoped = ws.connections().set_settings("shop", &settings).unwrap();
    assert_eq!(serde_json::to_vec(&legacy).unwrap(), serde_json::to_vec(&scoped).unwrap());
    assert_eq!(
        serde_json::to_vec(&ws.connections().list().unwrap()).unwrap(),
        serde_json::to_vec(&ws.connections().list().unwrap()).unwrap()
    );

    let excluded = Workspace::open_in(
        home.path(),
        Arc::new(culprit_portable_roster::builtin_subset(&[engine_ids::SQLITE]).unwrap()),
    );
    let other = ConnectionSettings { environment: Environment::Production, security: None };
    let error = excluded.connections().set_settings("shop", &other).unwrap_err();
    assert_eq!(error.message, "Can't tell which database engine this is");
    assert_eq!(error.hint.as_deref(), Some("postgres"));
    assert_eq!(ws.connections().get("shop").unwrap().environment, Environment::Development);
}

#[cfg(unix)]
const OPEN_PATH_SENTENCE: &str = "This workspace could not be prepared.";
#[cfg(unix)]
const GENERATION_PATH_SENTENCE: &str = "The connection generation record could not be read.";

#[cfg(unix)]
fn assert_path_free(message: &str, path: &std::path::Path, canary: &str) {
    assert!(!message.contains(canary), "{message}");
    assert!(!message.contains(&path.display().to_string()), "{message}");
    if let Ok(canonical) = path.canonicalize() {
        assert!(!message.contains(&canonical.display().to_string()), "{message}");
    }
}

/// A workspace with a symlinked reports directory must fail before changing the target.
#[cfg(unix)]
#[test]
fn open_error_omits_the_workspace_path() {
    use std::os::unix::fs::PermissionsExt;
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("CANARY_WS_PATH");
    let target = root.path().join("CANARY_WS_TARGET");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir(&target).unwrap();
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::os::unix::fs::symlink(&target, home.join("reports")).unwrap();
    let before = std::fs::metadata(&target).unwrap().permissions().mode() & 0o777;

    let opened = Workspace::open_existing(
        Paths { config: home.clone(), data: home.clone() },
        Arc::new(secrets::Memory::default()),
        Arc::new(culprit_portable_roster::builtin_roster()),
    );
    let error = match opened {
        Err(error) => error,
        Ok(_) => panic!("a symlinked reports directory was accepted"),
    };
    let after = std::fs::metadata(&target).unwrap().permissions().mode() & 0o777;
    assert_eq!(after, before, "opening must not change the directory a reports symlink points at");
    assert_path_free(&error.message, &home, "CANARY_WS_PATH");
    assert_path_free(&error.message, &target, "CANARY_WS_TARGET");
    assert_eq!(error.message, OPEN_PATH_SENTENCE);
    assert_eq!(error.code, ErrorCode::InvalidInput);
    assert_eq!(error.hint, None);
}

/// A symlink, FIFO, foreign owner, or oversized `connections.generations.json` must not put its
/// canonical path into `Error.message`.
#[cfg(unix)]
#[test]
fn generation_error_omits_the_record_path() {
    let root = tempfile::tempdir().unwrap();
    let mut cases = vec!["symlink", "fifo", "oversized"];
    if foreign_owner_is_possible() {
        cases.push("foreign");
    }
    for case in cases {
        let home = root.path().join(format!("CANARY_WS_PATH-{case}"));
        std::fs::create_dir(&home).unwrap();
        let records = home.join("connections.generations.json");
        match case {
            "symlink" => {
                let elsewhere = root.path().join(format!("elsewhere-{case}"));
                std::fs::write(&elsewhere, b"{}").unwrap();
                std::os::unix::fs::symlink(&elsewhere, &records).unwrap();
            }
            "fifo" => make_fifo(&records),
            "oversized" => {
                let file = std::fs::File::create(&records).unwrap();
                file.set_len(4 * 1024 * 1024 + 1).unwrap();
            }
            "foreign" => {
                use std::os::unix::ffi::OsStrExt;
                std::fs::write(&records, b"{}").unwrap();
                let c_path = std::ffi::CString::new(records.as_os_str().as_bytes()).unwrap();
                // SAFETY: the path is a NUL-terminated file this test created. gid -1 leaves the group unchanged.
                let rc = unsafe { libc::lchown(c_path.as_ptr(), 0, libc::gid_t::MAX) };
                assert_eq!(rc, 0, "chown");
            }
            _ => unreachable!(),
        }
        let error = list_within(&home, &records, case);
        assert_path_free(&error.message, &home, "CANARY_WS_PATH");
        assert_path_free(&error.message, &records, "CANARY_WS_PATH");
        assert_eq!(error.message, GENERATION_PATH_SENTENCE, "{case}");
        assert_eq!(error.code, ErrorCode::InvalidInput, "{case}");
        assert_eq!(error.hint, None, "{case}");
    }
}

#[cfg(unix)]
fn foreign_owner_is_possible() -> bool {
    use std::os::unix::ffi::OsStrExt;
    let probe = std::env::temp_dir().join(format!("culprit-owner-probe-{}", std::process::id()));
    let created = std::fs::File::create(&probe).is_ok();
    let changed = created && {
        let c_path = std::ffi::CString::new(probe.as_os_str().as_bytes()).unwrap();
        // SAFETY: the path is a NUL-terminated temp file this test created. gid -1 leaves the group unchanged.
        let rc = unsafe { libc::lchown(c_path.as_ptr(), 0, libc::gid_t::MAX) };
        rc == 0
    };
    let _ = std::fs::remove_file(&probe);
    changed
}

#[cfg(unix)]
fn make_fifo(path: &std::path::Path) {
    use std::os::unix::ffi::OsStrExt;
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
    // SAFETY: the path is a NUL-terminated path inside this test's temp directory.
    assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0, "mkfifo: {}", std::io::Error::last_os_error());
}

#[cfg(unix)]
fn list_within(home: &std::path::Path, records: &std::path::Path, case: &str) -> culprit_model::error::Error {
    let home = home.to_path_buf();
    let records = records.to_path_buf();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let ws = Workspace::open_in(&home, std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
        let _ = tx.send(ws.store.list());
    });
    match rx.recv_timeout(std::time::Duration::from_secs(2)) {
        Ok(result) => result.expect_err(case),
        Err(_) => {
            let _ = std::fs::OpenOptions::new().read(true).write(true).open(&records);
            panic!("store.list blocked on {case}");
        }
    }
}

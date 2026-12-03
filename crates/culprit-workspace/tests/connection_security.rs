use async_trait::async_trait;
use culprit_core::Secret;
use culprit_core::{
    AuthKind, ConnectionSecurity, Engine, Environment, Error, ErrorCode, ExplainMode, LiveState, Plan, Provider,
    Result, ResultSet, ServerInfo, Snapshot, SnapshotOptions,
};
use culprit_workspace::{
    ConnectionSettings, NewConnection, Workspace,
    secrets::{Memory, SecretStore},
    store::Store,
};
use std::{
    collections::BTreeMap,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

static NEXT: AtomicUsize = AtomicUsize::new(0);

fn home() -> PathBuf {
    std::env::temp_dir().join(format!(
        "culprit-security-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ))
}

struct Probe {
    engine: Engine,
    started: Option<Arc<tokio::sync::Notify>>,
    released: Arc<AtomicUsize>,
}
impl Drop for Probe {
    fn drop(&mut self) {
        self.released.fetch_add(1, Ordering::SeqCst);
    }
}

#[async_trait]
impl Provider for Probe {
    fn engine(&self) -> Engine {
        self.engine
    }
    async fn probe(&self) -> Result<ServerInfo> {
        if let Some(started) = &self.started {
            started.notify_one();
            std::future::pending::<()>().await;
        }
        let snapshot: Snapshot = serde_json::from_str(include_str!("../../../fixtures/postgres-demo.json")).unwrap();
        Ok(ServerInfo { engine: self.engine, ..snapshot.server })
    }
    async fn snapshot(&self, _: &str, _: &SnapshotOptions) -> Result<Snapshot> {
        Err(Error::new(ErrorCode::Unsupported, "probe only"))
    }
    async fn explain(&self, _: &str, _: ExplainMode) -> Result<Plan> {
        Err(Error::new(ErrorCode::Unsupported, "probe only"))
    }
    async fn live(&self) -> Result<LiveState> {
        Err(Error::new(ErrorCode::Unsupported, "probe only"))
    }
    async fn run(&self, _: &str, _: usize) -> Result<ResultSet> {
        Err(Error::new(ErrorCode::Unsupported, "probe only"))
    }
}

#[test]
fn raw_tls_options_survive_until_a_structured_object_replaces_them() {
    let home = tempfile::tempdir().unwrap();
    let ws = Workspace::open_in(home.path(), Arc::new(culprit_core::builtin_roster()));
    let input = "mysql://reader@db.example/orders?sslmode=DISABLED&ssl-ca=legacy-ca.pem";
    let raw =
        ws.add_connection(NewConnection { name: "raw".into(), input: input.into(), ..Default::default() }).unwrap();
    let raw = raw.security.unwrap().settings;
    assert_eq!(raw.mode.as_deref(), Some("DISABLED"));
    assert_eq!(raw.ca_certificate.as_deref(), Some("legacy-ca.pem"));

    let replaced = ws
        .add_connection(NewConnection {
            name: "structured".into(),
            input: input.into(),
            security: Some(ConnectionSecurity { mode: Some("DISABLED".into()), ..Default::default() }),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(
        replaced.security.unwrap().settings,
        ConnectionSecurity { mode: Some("DISABLED".into()), ..Default::default() }
    );
}

#[tokio::test]
async fn incompatible_structured_options_refuse_test_and_save_for_new_and_saved_connections() {
    let home = tempfile::tempdir().unwrap();
    let ws = Workspace::open_in(home.path(), Arc::new(culprit_core::builtin_roster())).with_provider(
        Engine::Mysql,
        culprit_workspace::ProviderRegistration::new(
            Arc::new(|_, _| panic!("incompatible settings must be refused before constructing a provider")),
            culprit_workspace::ProviderConstructionPolicy::DeferredNativeWork,
            Vec::new(),
        )
        .unwrap(),
    );
    let input = "mysql://reader@db.example/orders";
    ws.add_connection(NewConnection {
        name: "saved".into(),
        input: input.into(),
        auth: Some(AuthKind::None),
        ..Default::default()
    })
    .unwrap();
    let file = ws.paths().connections_file();
    let before = std::fs::read(&file).unwrap();
    let security = ConnectionSecurity {
        mode: Some("DISABLED".into()),
        ca_certificate: Some("reviewed-ca.pem".into()),
        ..Default::default()
    };
    let new = NewConnection {
        name: "draft".into(),
        input: input.into(),
        auth: Some(AuthKind::None),
        security: Some(security.clone()),
        ..Default::default()
    };
    let settings = ConnectionSettings { environment: Environment::Staging, security: Some(security) };
    let expected = serde_json::to_value(Error::invalid(culprit_core::t!(
        "core.connection_security.unsupported_certificate_options"
    )))
    .unwrap();
    let new_test = crate::observed::run(&ws, culprit_core::ProviderReadKind::Probe, async |operation| {
        ws.test_connection(&new, operation).await
    })
    .await;
    let saved_test = crate::observed::run(&ws, culprit_core::ProviderReadKind::Probe, async |operation| {
        ws.test_connection_settings("saved", &settings, operation).await
    })
    .await;
    for (command, error) in [
        ("test new", new_test.unwrap_err()),
        ("test saved", saved_test.unwrap_err()),
        ("save new", ws.add_connection(new).unwrap_err()),
        ("save settings", ws.set_connection_settings("saved", &settings).unwrap_err()),
    ] {
        assert_eq!(serde_json::to_value(error).unwrap(), expected, "{command}");
    }
    assert_eq!(std::fs::read(file).unwrap(), before);
}

#[tokio::test]
async fn absent_security_keeps_legacy_and_unknown_tls_options_in_test_and_save() {
    for mode in ["verify_identity", "future-tls-mode"] {
        let home = tempfile::tempdir().unwrap();
        let options = BTreeMap::from([
            ("SSL-MODE".into(), mode.into()),
            ("SSL-CA".into(), "legacy-ca.pem".into()),
            ("region".into(), "eu-west-1".into()),
        ]);
        let expected = options.clone();
        let ws = Workspace::open_in(home.path(), Arc::new(culprit_core::builtin_roster())).with_provider(
            Engine::Mysql,
            culprit_workspace::ProviderRegistration::new(
                Arc::new(move |spec, _| {
                    assert_eq!(spec.options, expected);
                    assert_eq!(spec.environment, Environment::Staging);
                    Ok(Box::new(Probe {
                        engine: Engine::Mysql,
                        started: None,
                        released: Arc::new(AtomicUsize::new(0)),
                    }))
                }),
                culprit_workspace::ProviderConstructionPolicy::DeferredNativeWork,
                Vec::new(),
            )
            .unwrap(),
        );
        ws.add_connection(NewConnection {
            name: "saved".into(),
            input: "mysql://reader@db.example/orders".into(),
            auth: Some(AuthKind::None),
            environment: Environment::Production,
            ..Default::default()
        })
        .unwrap();
        Store::new(ws.paths()).update("saved", |stored| stored.options = options).unwrap();
        let file = ws.paths().connections_file();
        let before = std::fs::read_to_string(&file).unwrap();
        let settings: ConnectionSettings =
            serde_json::from_value(serde_json::json!({ "environment": "staging" })).unwrap();
        assert!(settings.security.is_none());
        crate::observed::run(&ws, culprit_core::ProviderReadKind::Probe, async |operation| {
            ws.test_connection_settings("saved", &settings, operation).await
        })
        .await
        .unwrap();
        assert_eq!(std::fs::read(&file).unwrap(), before.as_bytes());
        let saved = ws.set_connection_settings("saved", &settings).unwrap();
        assert_eq!(saved.environment, Environment::Staging);
        assert_eq!(
            std::fs::read(file).unwrap(),
            before.replacen("environment = \"production\"", "environment = \"staging\"", 1).as_bytes(),
            "{mode}"
        );
    }
}

#[test]
fn every_provider_can_edit_security_without_replacing_saved_credentials_or_reports() {
    for engine in Engine::ALL {
        let home = home();
        let secrets = Arc::new(Memory::default());
        let ws = Workspace::open_in(&home, std::sync::Arc::new(culprit_core::builtin_roster()))
            .with_secrets(secrets.clone());
        let original = ws
            .add_connection(NewConnection {
                name: "saved".into(),
                input: if engine.has_server() {
                    "db.example:3306/orders".into()
                } else {
                    home.join("orders.db").to_string_lossy().into_owned().into()
                },
                engine: Some(engine),
                user: Some("reader".into()),
                password: engine.has_server().then(|| "test-secret".into()),
                environment: Environment::Production,
                ..Default::default()
            })
            .unwrap();
        let reports = ws.connection_reports_dir("saved");
        std::fs::create_dir_all(&reports).unwrap();
        std::fs::write(reports.join("retained"), "saved history").unwrap();
        let mode = engine
            .spec()
            .connection_security()
            .map(|facts| facts.modes.iter().find(|mode| mode.allows_plaintext).unwrap().value.clone());
        let settings = ConnectionSettings {
            environment: Environment::Staging,
            security: Some(ConnectionSecurity { mode, ..Default::default() }),
        };
        let updated = ws.set_connection_settings("saved", &settings).unwrap();
        assert_eq!(updated.environment, Environment::Staging);
        assert_eq!(
            (updated.host, updated.port, updated.database, updated.user, updated.auth, updated.ssh),
            (original.host, original.port, original.database, original.user, original.auth, original.ssh)
        );
        let saved_id = ws.connection_id("saved").unwrap();
        assert_eq!(
            secrets.get(&saved_id).unwrap().as_ref().map(Secret::expose_secret),
            engine.has_server().then_some("test-secret")
        );
        assert_eq!(std::fs::read_to_string(reports.join("retained")).unwrap(), "saved history");
        assert_eq!(
            ws.connection("saved").unwrap().security.map(|info| info.settings),
            settings.security.filter(|_| engine.has_server())
        );
        drop(ws);
        std::fs::remove_dir_all(home).unwrap();
    }
}

#[tokio::test]
async fn draft_tests_use_saved_secrets_and_never_persist_even_when_the_provider_fails() {
    let home = home();
    let ws = Workspace::open_in(&home, std::sync::Arc::new(culprit_core::builtin_roster()))
        .with_secrets(Arc::new(Memory::default()))
        .with_provider(
            Engine::Mysql,
            culprit_workspace::ProviderRegistration::new(
                Arc::new(|spec, _context| {
                    assert_eq!(spec.password.as_ref().map(Secret::expose_secret), Some("saved-secret"));
                    assert_eq!(spec.option("ssl-mode"), Some("DISABLED"));
                    Err(Error::new(ErrorCode::ConnectionFailed, "test connection refused"))
                }),
                culprit_workspace::ProviderConstructionPolicy::DeferredNativeWork,
                Vec::new(),
            )
            .unwrap(),
        );
    ws.add_connection(NewConnection {
        name: "imported".into(),
        input: "mariadb://reader@db.example/orders?sslmode=VERIFY_IDENTITY".into(),
        password: Some("saved-secret".into()),
        ..Default::default()
    })
    .unwrap();
    let before = std::fs::read(ws.paths().connections_file()).unwrap();
    let settings = ConnectionSettings {
        environment: Environment::Local,
        security: Some(ConnectionSecurity { mode: Some("DISABLED".into()), ..Default::default() }),
    };
    let error = crate::observed::run(&ws, culprit_core::ProviderReadKind::Probe, async |operation| {
        ws.test_connection_settings("imported", &settings, operation).await
    })
    .await
    .unwrap_err();
    assert_eq!(error.code, ErrorCode::ConnectionFailed);
    assert_eq!(std::fs::read(ws.paths().connections_file()).unwrap(), before);
    assert!(ws.connection("imported").unwrap().has_secret);
    drop(ws);
    std::fs::remove_dir_all(home).unwrap();
}

#[tokio::test]
async fn new_connections_test_and_save_the_same_explicit_override() {
    let home = home();
    let released = Arc::new(AtomicUsize::new(0));
    let observed = released.clone();
    let ws = Workspace::open_in(&home, std::sync::Arc::new(culprit_core::builtin_roster()))
        .with_secrets(Arc::new(Memory::default()))
        .with_provider(
            Engine::Postgres,
            culprit_workspace::ProviderRegistration::new(
                Arc::new(move |spec, _context| {
                    assert_eq!(spec.option("sslmode"), Some("disable"));
                    assert_eq!(spec.password.as_ref().map(Secret::expose_secret), Some("draft-secret"));
                    Ok(Box::new(Probe { engine: Engine::Postgres, started: None, released: observed.clone() }))
                }),
                culprit_workspace::ProviderConstructionPolicy::DeferredNativeWork,
                Vec::new(),
            )
            .unwrap(),
        );
    let new = NewConnection {
        name: "new".into(),
        input: "postgres://reader@db.example/orders?sslmode=verify-full".into(),
        password: Some("draft-secret".into()),
        security: Some(ConnectionSecurity { mode: Some("disable".into()), ..Default::default() }),
        ..Default::default()
    };
    crate::observed::run(&ws, culprit_core::ProviderReadKind::Probe, async |operation| {
        ws.test_connection(&new, operation).await
    })
    .await
    .unwrap();
    assert!(ws.connections().unwrap().is_empty());
    let saved = ws.add_connection(new).unwrap();
    assert_eq!(saved.security.unwrap().settings.mode.as_deref(), Some("disable"));
    crate::observed::run(&ws, culprit_core::ProviderReadKind::Probe, async |operation| {
        ws.probe("new", operation).await
    })
    .await
    .unwrap();
    assert_eq!(released.load(Ordering::SeqCst), 2);
    drop(ws);
    std::fs::remove_dir_all(home).unwrap();
}

#[tokio::test]
async fn cancellation_releases_the_draft_provider_without_saving() {
    let home = home();
    let started = Arc::new(tokio::sync::Notify::new());
    let released = Arc::new(AtomicUsize::new(0));
    let signal = started.clone();
    let drops = released.clone();
    let ws = Arc::new(
        Workspace::open_in(&home, std::sync::Arc::new(culprit_core::builtin_roster()))
            .with_secrets(Arc::new(Memory::default()))
            .with_provider(
                Engine::Postgres,
                culprit_workspace::ProviderRegistration::new(
                    Arc::new(move |_, _context| {
                        Ok(Box::new(Probe {
                            engine: Engine::Postgres,
                            started: Some(signal.clone()),
                            released: drops.clone(),
                        }))
                    }),
                    culprit_workspace::ProviderConstructionPolicy::DeferredNativeWork,
                    Vec::new(),
                )
                .unwrap(),
            ),
    );
    ws.add_connection(NewConnection {
        name: "saved".into(),
        input: "postgres://reader@db.example/orders".into(),
        auth: Some(AuthKind::None),
        ..Default::default()
    })
    .unwrap();
    let before = std::fs::read(ws.paths().connections_file()).unwrap();
    let task_ws = ws.clone();
    let task = tokio::spawn(async move {
        crate::observed::run(&task_ws, culprit_core::ProviderReadKind::Probe, async |operation| {
            task_ws
                .test_connection_settings(
                    "saved",
                    &ConnectionSettings {
                        environment: Environment::Local,
                        security: Some(ConnectionSecurity { mode: Some("disable".into()), ..Default::default() }),
                    },
                    operation,
                )
                .await
        })
        .await
    });
    tokio::time::timeout(std::time::Duration::from_secs(2), started.notified()).await.unwrap();
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert_eq!(released.load(Ordering::SeqCst), 1);
    assert_eq!(std::fs::read(ws.paths().connections_file()).unwrap(), before);
    drop(ws);
    std::fs::remove_dir_all(home).unwrap();
}

#[test]
fn rejected_security_changes_leave_all_saved_metadata_untouched() {
    let home = home();
    let ws = Workspace::open_in(&home, std::sync::Arc::new(culprit_core::builtin_roster()));
    ws.add_connection(NewConnection {
        name: "cloud".into(),
        input: "mysql://reader@service.mysql.database.azure.com/orders".into(),
        auth: Some(AuthKind::Entra),
        ..Default::default()
    })
    .unwrap();
    let before = std::fs::read(ws.paths().connections_file()).unwrap();
    assert!(
        ws.set_connection_settings(
            "cloud",
            &ConnectionSettings {
                environment: Environment::Local,
                security: Some(ConnectionSecurity { mode: Some("DISABLED".into()), ..Default::default() })
            }
        )
        .is_err()
    );
    assert_eq!(std::fs::read(ws.paths().connections_file()).unwrap(), before);
    drop(ws);
    std::fs::remove_dir_all(home).unwrap();
}

#[tokio::test]
async fn postgres_family_system_ca_refuses_weak_settings_and_raw_routes() {
    for scheme in ["postgres", "yugabyte"] {
        let home = tempfile::tempdir().unwrap();
        let ws = Workspace::open_in(home.path(), Arc::new(culprit_core::builtin_roster()));
        let input = format!("{scheme}://reader@db.example/orders");
        let raw = format!("{input}?sslmode=require&sslrootcert=system");
        let legacy = || NewConnection { name: "legacy".into(), input: raw.as_str().into(), ..Default::default() };
        ws.add_connection(legacy()).unwrap();
        let before = std::fs::read(ws.paths().connections_file()).unwrap();

        let security = ConnectionSecurity {
            mode: Some("require".into()),
            ca_certificate: Some("system".into()),
            ..Default::default()
        };
        let settings = ConnectionSettings { environment: Environment::Staging, security: Some(security) };
        let error = ws.set_connection_settings("legacy", &settings).unwrap_err();
        assert_unsupported_certificates(error);

        let error = ws.provider_for(&legacy()).await.err().expect("raw input must fail at the connector");
        assert_unsupported_certificates(error);
        let error = ws.provider("legacy").await.err().expect("the stored row must fail at the connector");
        assert_unsupported_certificates(error);
        assert_eq!(std::fs::read(ws.paths().connections_file()).unwrap(), before);
    }
}

#[tokio::test]
async fn sql_server_ca_and_trust_override_are_refused_in_settings_and_at_open() {
    let home = tempfile::tempdir().unwrap();
    let ws = Workspace::open_in(home.path(), Arc::new(culprit_core::builtin_roster()));
    let legacy = || {
        NewConnection {
        name: "legacy".into(),
        input: "Server=db.example;Database=orders;User ID=reader;Encrypt=true;TrustServerCertificate=true;TrustServerCertificateCA=/test/ca.pem".into(),
        ..Default::default()
    }
    };
    ws.add_connection(legacy()).unwrap();
    let before = std::fs::read(ws.paths().connections_file()).unwrap();
    let settings = ConnectionSettings {
        environment: Environment::Staging,
        security: Some(ConnectionSecurity {
            mode: Some("true".into()),
            ca_certificate: Some("/test/ca.pem".into()),
            trust_server_certificate: true,
            ..Default::default()
        }),
    };
    assert_unsupported_certificates(ws.set_connection_settings("legacy", &settings).unwrap_err());
    let error = ws.provider_for(&legacy()).await.err().expect("raw input must fail at the connector");
    assert_unsupported_certificates(error);
    let error = ws.provider("legacy").await.err().expect("the stored row must fail at the connector");
    assert_unsupported_certificates(error);
    assert_eq!(std::fs::read(ws.paths().connections_file()).unwrap(), before);
}

fn assert_unsupported_certificates(error: Error) {
    assert_eq!(error.code, ErrorCode::InvalidInput);
    assert_eq!(error.message, culprit_core::t!("core.connection_security.unsupported_certificate_options"));
}

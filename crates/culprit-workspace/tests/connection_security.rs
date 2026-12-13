use async_trait::async_trait;
use culprit_core::{ConnectionSecurity, LiveState, Provider, SnapshotDraft as Snapshot};
use culprit_model::Secret;
use culprit_model::{
    AuthKind, EngineId, Environment, ServerInfo,
    error::{Error, ErrorCode, Result},
    interactive::{ExplainMode, ResultSet},
    snapshot_options::SnapshotOptions,
};
use culprit_portable_roster::BuiltinPlan as Plan;
use culprit_portable_roster::engine_ids;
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
    engine: EngineId,
    started: Option<Arc<tokio::sync::Notify>>,
    released: Arc<AtomicUsize>,
}
impl Drop for Probe {
    fn drop(&mut self) {
        self.released.fetch_add(1, Ordering::SeqCst);
    }
}

#[async_trait]
impl culprit_core::ProviderReads for Probe {
    fn engine(&self) -> culprit_model::ResolvedEngine {
        culprit_portable_roster::builtin_roster().require(&(self.engine)).unwrap()
    }
    async fn probe(&self) -> Result<ServerInfo> {
        if let Some(started) = &self.started {
            started.notify_one();
            std::future::pending::<()>().await;
        }
        let snapshot: Snapshot = serde_json::from_str(include_str!("../../../fixtures/postgres-demo.json")).unwrap();
        Ok(ServerInfo { engine: self.engine.clone(), ..snapshot.server })
    }
    async fn acquire(&self, _: &str, _: &SnapshotOptions) -> Result<culprit_core::SnapshotAcquisition> {
        Err(Error::new(ErrorCode::Unsupported, "probe only"))
    }
}

#[async_trait]
impl Provider for Probe {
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

async fn probe_draft(workspace: &Workspace, draft: &NewConnection) -> Result<ServerInfo> {
    crate::observed::run(workspace, culprit_core::ProviderReadKind::Probe, async |operation| {
        workspace.connections().probe(culprit_workspace::ProbeRequest::Draft(draft), operation).await
    })
    .await
}

async fn probe_saved(workspace: &Workspace, name: &str) -> Result<ServerInfo> {
    crate::observed::run(workspace, culprit_core::ProviderReadKind::Probe, async |operation| {
        workspace.connections().probe(culprit_workspace::ProbeRequest::Saved(name), operation).await
    })
    .await
}

#[test]
fn structured_security_replaces_raw_options_before_validation() {
    let home = tempfile::tempdir().unwrap();
    let ws = Workspace::open_in(home.path(), Arc::new(culprit_portable_roster::builtin_roster()));
    let input = "mysql://reader@db.example/orders?sslmode=DISABLED&ssl-ca=legacy-ca.pem";
    let raw = ws
        .connections()
        .add(NewConnection { name: "raw".into(), input: input.into(), ..Default::default() })
        .unwrap_err();
    assert_unsupported_certificates(raw);
    assert!(ws.connections().list().unwrap().is_empty());

    let replaced = ws
        .connections()
        .add(NewConnection {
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
    let ws = Workspace::open_in(home.path(), Arc::new(culprit_portable_roster::builtin_roster()))
        .with_provider(
            engine_ids::MYSQL,
            culprit_workspace::ProviderRegistration::new(
                engine_ids::MYSQL,
                Arc::new(|_, _| panic!("incompatible settings must be refused before constructing a provider")),
                culprit_workspace::ProviderConstructionPolicy::DeferredNativeWork,
                Vec::new(),
            )
            .unwrap(),
        )
        .unwrap();
    let input = "mysql://reader@db.example/orders";
    ws.connections()
        .add(NewConnection {
            name: "saved".into(),
            input: input.into(),
            auth: Some(AuthKind::NONE),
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
        auth: Some(AuthKind::NONE),
        security: Some(security.clone()),
        ..Default::default()
    };
    let settings = ConnectionSettings { environment: Environment::Staging, security: Some(security) };
    let expected = serde_json::to_value(
        Error::invalid(culprit_model::t!("core.connection_security.unsupported_certificate_options"))
            .with_hint("Remove ssl-ca, or choose a TLS mode that uses a CA certificate."),
    )
    .unwrap();
    let new_test = crate::observed::run(&ws, culprit_core::ProviderReadKind::Probe, async |operation| {
        ws.connections().probe(culprit_workspace::ProbeRequest::Draft(&new), operation).await
    })
    .await;
    let saved_test = crate::observed::run(&ws, culprit_core::ProviderReadKind::Probe, async |operation| {
        ws.connections()
            .probe(culprit_workspace::ProbeRequest::Settings { name: "saved", settings: &settings }, operation)
            .await
    })
    .await;
    for (command, error) in [
        ("test new", new_test.unwrap_err()),
        ("test saved", saved_test.unwrap_err()),
        ("save new", ws.connections().add(new).unwrap_err()),
        ("save settings", ws.connections().set_settings("saved", &settings).unwrap_err()),
    ] {
        assert_eq!(serde_json::to_value(error).unwrap(), expected, "{command}");
    }
    assert_eq!(std::fs::read(file).unwrap(), before);
}

#[tokio::test]
async fn absent_security_preserves_valid_legacy_tls_and_refuses_invalid_modes_before_test_or_save() {
    for (mode, supported) in [("verify_identity", true), ("", false), ("   ", false), ("private-mode-4751", false)] {
        let home = tempfile::tempdir().unwrap();
        let mut options = BTreeMap::from([("SSL-MODE".into(), mode.into()), ("region".into(), "eu-west-1".into())]);
        if supported {
            options.insert("SSL-CA".into(), "legacy-ca.pem".into());
        }
        let expected = options.clone();
        let ws = Workspace::open_in(home.path(), Arc::new(culprit_portable_roster::builtin_roster()))
            .with_provider(
                engine_ids::MYSQL,
                culprit_workspace::ProviderRegistration::new(
                    engine_ids::MYSQL,
                    Arc::new(move |spec, _| {
                        assert!(supported, "invalid saved TLS mode reached the provider");
                        assert_eq!(spec.options, expected);
                        assert_eq!(spec.environment, Environment::Staging);
                        Ok(Box::new(Probe {
                            engine: engine_ids::MYSQL,
                            started: None,
                            released: Arc::new(AtomicUsize::new(0)),
                        }))
                    }),
                    culprit_workspace::ProviderConstructionPolicy::DeferredNativeWork,
                    Vec::new(),
                )
                .unwrap(),
            )
            .unwrap();
        ws.connections()
            .add(NewConnection {
                name: "saved".into(),
                input: "mysql://reader@db.example/orders".into(),
                auth: Some(AuthKind::NONE),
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
        let tested = crate::observed::run(&ws, culprit_core::ProviderReadKind::Probe, async |operation| {
            ws.connections()
                .probe(culprit_workspace::ProbeRequest::Settings { name: "saved", settings: &settings }, operation)
                .await
        })
        .await;
        assert_eq!(std::fs::read(&file).unwrap(), before.as_bytes());
        let saved = ws.connections().set_settings("saved", &settings);
        if !supported {
            let security =
                crate::fixture_admission::fixture_engine(engine_ids::MYSQL).spec().connection_security().unwrap();
            let refusal = culprit_protocol::connection::unknown_raw_mode(&security, "ssl-mode");
            for error in [tested.unwrap_err(), saved.unwrap_err()] {
                assert_eq!(error.code, ErrorCode::InvalidInput);
                assert_eq!(serde_json::to_value(error).unwrap(), serde_json::to_value(&refusal).unwrap());
            }
            assert_eq!(std::fs::read(&file).unwrap(), before.as_bytes());
            continue;
        }
        tested.unwrap();
        assert_eq!(saved.unwrap().environment, Environment::Staging);
        assert_eq!(
            std::fs::read(file).unwrap(),
            before.replacen("environment = \"production\"", "environment = \"staging\"", 1).as_bytes(),
            "{mode}"
        );
    }
}

#[test]
fn every_provider_can_edit_security_without_replacing_saved_credentials_or_reports() {
    let roster = culprit_portable_roster::builtin_roster();
    for owner in roster.engines() {
        let engine = owner.id();
        let has_server = owner.spec().abilities().sessions;
        let home = home();
        let secrets = Arc::new(Memory::default());
        let ws = Workspace::open_in(
            &home,
            Arc::new(culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine)).unwrap()),
        )
        .with_secrets(secrets.clone())
        .unwrap();
        let original = ws
            .connections()
            .add(NewConnection {
                name: "saved".into(),
                input: if has_server {
                    "db.example:3306/orders".into()
                } else {
                    home.join("orders.db").to_string_lossy().into_owned().into()
                },
                engine: Some(engine),
                user: Some("reader".into()),
                password: has_server.then(|| "test-secret".into()),
                environment: Environment::Production,
                ..Default::default()
            })
            .unwrap();
        let reports = ws.reports().directory("saved").unwrap();
        std::fs::create_dir_all(&reports).unwrap();
        std::fs::write(reports.join("retained"), "saved history").unwrap();
        let mode = owner
            .spec()
            .connection_security()
            .map(|facts| facts.modes.iter().find(|mode| mode.allows_plaintext).unwrap().value.clone());
        let settings = ConnectionSettings {
            environment: Environment::Staging,
            security: Some(ConnectionSecurity { mode, ..Default::default() }),
        };
        let store = Store::new(ws.paths());
        let original_account = store.get("saved").unwrap().password_account;
        let updated = ws.connections().set_settings("saved", &settings).unwrap();
        assert_eq!(updated.environment, Environment::Staging);
        assert_eq!(
            (updated.host, updated.port, updated.database, updated.user, updated.auth, updated.ssh),
            (original.host, original.port, original.database, original.user, original.auth, original.ssh)
        );
        let saved_account = store.get("saved").unwrap().password_account;
        assert_eq!(saved_account, original_account);
        let password = saved_account.as_deref().and_then(|account| secrets.get(account).unwrap());
        assert!(password.as_ref().map(Secret::expose_secret) == has_server.then_some("test-secret"));
        assert_eq!(std::fs::read_to_string(reports.join("retained")).unwrap(), "saved history");
        assert_eq!(
            ws.connections().get("saved").unwrap().security.map(|info| info.settings),
            settings.security.filter(|_| has_server)
        );
        drop(ws);
        std::fs::remove_dir_all(home).unwrap();
    }
}

#[tokio::test]
async fn draft_tests_use_saved_secrets_and_never_persist_even_when_the_provider_fails() {
    let home = home();
    let ws = Workspace::open_in(&home, std::sync::Arc::new(culprit_portable_roster::builtin_roster()))
        .with_secrets(Arc::new(Memory::default()))
        .unwrap()
        .with_provider(
            engine_ids::MYSQL,
            culprit_workspace::ProviderRegistration::new(
                engine_ids::MYSQL,
                Arc::new(|spec, _context| {
                    assert_eq!(spec.password.as_ref().map(Secret::expose_secret), Some("saved-secret"));
                    assert_eq!(spec.option("ssl-mode"), Some("DISABLED"));
                    Err(Error::new(ErrorCode::ConnectionFailed, "test connection refused"))
                }),
                culprit_workspace::ProviderConstructionPolicy::DeferredNativeWork,
                Vec::new(),
            )
            .unwrap(),
        )
        .unwrap();
    ws.connections()
        .add(NewConnection {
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
        ws.connections()
            .probe(culprit_workspace::ProbeRequest::Settings { name: "imported", settings: &settings }, operation)
            .await
    })
    .await
    .unwrap_err();
    assert_eq!(error.code, ErrorCode::ConnectionFailed);
    assert_eq!(std::fs::read(ws.paths().connections_file()).unwrap(), before);
    assert!(ws.connections().get("imported").unwrap().has_secret);
    drop(ws);
    std::fs::remove_dir_all(home).unwrap();
}

#[tokio::test]
async fn new_connections_test_and_save_the_same_explicit_override() {
    let home = home();
    let released = Arc::new(AtomicUsize::new(0));
    let observed = released.clone();
    let ws = Workspace::open_in(&home, std::sync::Arc::new(culprit_portable_roster::builtin_roster()))
        .with_secrets(Arc::new(Memory::default()))
        .unwrap()
        .with_provider(
            engine_ids::POSTGRES,
            culprit_workspace::ProviderRegistration::new(
                engine_ids::POSTGRES,
                Arc::new(move |spec, _context| {
                    assert_eq!(spec.option("sslmode"), Some("disable"));
                    assert_eq!(spec.password.as_ref().map(Secret::expose_secret), Some("draft-secret"));
                    Ok(Box::new(Probe { engine: engine_ids::POSTGRES, started: None, released: observed.clone() }))
                }),
                culprit_workspace::ProviderConstructionPolicy::DeferredNativeWork,
                Vec::new(),
            )
            .unwrap(),
        )
        .unwrap();
    let new = NewConnection {
        name: "new".into(),
        input: "postgres://reader@db.example/orders?sslmode=verify-full".into(),
        password: Some("draft-secret".into()),
        security: Some(ConnectionSecurity { mode: Some("disable".into()), ..Default::default() }),
        ..Default::default()
    };
    crate::observed::run(&ws, culprit_core::ProviderReadKind::Probe, async |operation| {
        ws.connections().probe(culprit_workspace::ProbeRequest::Draft(&new), operation).await
    })
    .await
    .unwrap();
    assert!(ws.connections().list().unwrap().is_empty());
    let saved = ws.connections().add(new).unwrap();
    assert_eq!(saved.security.unwrap().settings.mode.as_deref(), Some("disable"));
    crate::observed::run(&ws, culprit_core::ProviderReadKind::Probe, async |operation| {
        ws.connections().probe(culprit_workspace::ProbeRequest::Saved("new"), operation).await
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
        Workspace::open_in(&home, std::sync::Arc::new(culprit_portable_roster::builtin_roster()))
            .with_secrets(Arc::new(Memory::default()))
            .unwrap()
            .with_provider(
                engine_ids::POSTGRES,
                culprit_workspace::ProviderRegistration::new(
                    engine_ids::POSTGRES,
                    Arc::new(move |_, _context| {
                        Ok(Box::new(Probe {
                            engine: engine_ids::POSTGRES,
                            started: Some(signal.clone()),
                            released: drops.clone(),
                        }))
                    }),
                    culprit_workspace::ProviderConstructionPolicy::DeferredNativeWork,
                    Vec::new(),
                )
                .unwrap(),
            )
            .unwrap(),
    );
    ws.connections()
        .add(NewConnection {
            name: "saved".into(),
            input: "postgres://reader@db.example/orders".into(),
            auth: Some(AuthKind::NONE),
            ..Default::default()
        })
        .unwrap();
    let before = std::fs::read(ws.paths().connections_file()).unwrap();
    let task_ws = ws.clone();
    let task = tokio::spawn(async move {
        crate::observed::run(&task_ws, culprit_core::ProviderReadKind::Probe, async |operation| {
            task_ws
                .connections()
                .probe(
                    culprit_workspace::ProbeRequest::Settings {
                        name: "saved",
                        settings: &ConnectionSettings {
                            environment: Environment::Local,
                            security: Some(ConnectionSecurity { mode: Some("disable".into()), ..Default::default() }),
                        },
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
    let ws = Workspace::open_in(&home, std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
    ws.connections()
        .add(NewConnection {
            name: "cloud".into(),
            input: "mysql://reader@service.mysql.database.azure.com/orders".into(),
            auth: Some(AuthKind::ENTRA),
            ..Default::default()
        })
        .unwrap();
    let before = std::fs::read(ws.paths().connections_file()).unwrap();
    assert!(
        ws.connections()
            .set_settings(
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
        let ws = Workspace::open_in(home.path(), Arc::new(culprit_portable_roster::builtin_roster()));
        let input = format!("{scheme}://reader@db.example/orders");
        let raw = format!("{input}?sslmode=require&sslrootcert=system");
        let legacy = || NewConnection { name: "legacy".into(), input: raw.as_str().into(), ..Default::default() };
        seed_legacy_tls(&ws, &input, &legacy());
        let before = std::fs::read(ws.paths().connections_file()).unwrap();

        let security = ConnectionSecurity {
            mode: Some("require".into()),
            ca_certificate: Some("system".into()),
            ..Default::default()
        };
        let settings = ConnectionSettings { environment: Environment::Staging, security: Some(security) };
        let error = ws.connections().set_settings("legacy", &settings).unwrap_err();
        assert_unsupported_certificates(error);

        let error = probe_draft(&ws, &legacy()).await.expect_err("raw input must fail before opening a provider");
        assert_unsupported_certificates(error);
        let error = probe_saved(&ws, "legacy").await.expect_err("the stored row must fail before opening a provider");
        assert_unsupported_certificates(error);
        assert_eq!(std::fs::read(ws.paths().connections_file()).unwrap(), before);
    }
}

#[tokio::test]
async fn sql_server_ca_and_trust_override_are_refused_in_settings_and_at_open() {
    let home = tempfile::tempdir().unwrap();
    let ws = Workspace::open_in(home.path(), Arc::new(culprit_portable_roster::builtin_roster()));
    let legacy = || {
        NewConnection {
        name: "legacy".into(),
        input: "Server=db.example;Database=orders;User ID=reader;Encrypt=true;TrustServerCertificate=true;TrustServerCertificateCA=/test/ca.pem".into(),
        ..Default::default()
    }
    };
    seed_legacy_tls(&ws, "mssql://reader@db.example/orders", &legacy());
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
    assert_unsupported_certificates(ws.connections().set_settings("legacy", &settings).unwrap_err());
    let error = probe_draft(&ws, &legacy()).await.expect_err("raw input must fail before opening a provider");
    assert_unsupported_certificates(error);
    let error = probe_saved(&ws, "legacy").await.expect_err("the stored row must fail before opening a provider");
    assert_unsupported_certificates(error);
    assert_eq!(std::fs::read(ws.paths().connections_file()).unwrap(), before);
}

fn seed_legacy_tls(ws: &Workspace, valid_input: &str, legacy: &NewConnection) {
    ws.connections()
        .add(NewConnection { name: legacy.name.clone(), input: valid_input.into(), ..Default::default() })
        .unwrap();
    let options =
        culprit_workspace::connstr::parse_with_roster(legacy.input.expose_secret(), ws.roster()).unwrap().options;
    Store::new(ws.paths()).update(&legacy.name, |stored| stored.options = options).unwrap();
}

fn assert_unsupported_certificates(error: Error) {
    assert_eq!(error.code, ErrorCode::InvalidInput);
    assert_eq!(error.message, culprit_model::t!("core.connection_security.unsupported_certificate_options"));
}

#[tokio::test]
async fn raw_postgres_prefer_with_ca_is_refused_by_parse_test_and_add() {
    assert_raw_tls_refusal(
        engine_ids::POSTGRES,
        "postgres://reader:password@orders.example.test/orders?sslmode=prefer&sslrootcert=/tmp/orders-ca.pem",
    )
    .await;
}

#[tokio::test]
async fn raw_sql_server_strict_with_trust_override_is_refused_by_parse_test_and_add() {
    assert_raw_tls_refusal(
        engine_ids::MSSQL,
        "mssql://reader:password@db.example/orders?encrypt=strict&trustServerCertificate=true",
    )
    .await;
}

async fn assert_raw_tls_refusal(engine: EngineId, input: &str) {
    let home = tempfile::tempdir().unwrap();
    let constructions = Arc::new(AtomicUsize::new(0));
    let observed = constructions.clone();
    let probe_engine = engine.clone();
    let ws = Workspace::open_in(home.path(), Arc::new(culprit_portable_roster::builtin_roster()))
        .with_secrets(Arc::new(Memory::default()))
        .unwrap()
        .with_provider(
            engine.clone(),
            culprit_workspace::ProviderRegistration::new(
                engine.clone(),
                Arc::new(move |_, _| {
                    observed.fetch_add(1, Ordering::SeqCst);
                    Ok(Box::new(Probe {
                        engine: probe_engine.clone(),
                        started: None,
                        released: Arc::new(AtomicUsize::new(0)),
                    }))
                }),
                culprit_workspace::ProviderConstructionPolicy::DeferredNativeWork,
                Vec::new(),
            )
            .unwrap(),
        )
        .unwrap();
    let new = NewConnection { name: "draft".into(), input: input.into(), ..Default::default() };
    let parsed = ws.connections().parse(input, None, false);
    let parsed_with_ssh = ws.connections().parse(input, None, true);
    let probed = crate::observed::run(&ws, culprit_core::ProviderReadKind::Probe, async |operation| {
        ws.connections().probe(culprit_workspace::ProbeRequest::Draft(&new), operation).await
    })
    .await;
    let saved = ws.connections().add(new);
    let outcomes = [parsed.err(), parsed_with_ssh.err(), probed.err(), saved.err()];
    assert!(
        outcomes.iter().all(Option::is_some),
        "{engine:?}: expected Parse, Parse with SSH, Test, and Add to refuse, got {outcomes:?}",
    );
    for error in outcomes.into_iter().flatten() {
        assert_unsupported_certificates(error);
    }
    assert_eq!(constructions.load(Ordering::SeqCst), 0);
    assert!(ws.connections().list().unwrap().is_empty());
}

#[test]
fn public_raw_save_refuses_the_system_ca_without_identity_verification() {
    let home = tempfile::tempdir().unwrap();
    let ws = Workspace::open_in(home.path(), Arc::new(culprit_portable_roster::builtin_roster()));
    let result = ws.connections().add(NewConnection {
        name: "draft".into(),
        input: "postgres://reader@orders.example.test/orders?sslmode=require&sslrootcert=system".into(),
        ..Default::default()
    });
    let error = result.expect_err("public raw save accepted Require with the system selector");
    assert_unsupported_certificates(error);
    assert!(ws.connections().list().unwrap().is_empty());
}

#[tokio::test]
async fn saved_settings_with_no_object_refuse_incompatible_certificates_without_a_write() {
    let home = tempfile::tempdir().unwrap();
    let ws = Workspace::open_in(home.path(), Arc::new(culprit_portable_roster::builtin_roster()))
        .with_provider(
            engine_ids::POSTGRES,
            culprit_workspace::ProviderRegistration::new(
                engine_ids::POSTGRES,
                Arc::new(|_, _| Err(Error::new(ErrorCode::ConnectionFailed, "unexpected provider construction"))),
                culprit_workspace::ProviderConstructionPolicy::DeferredNativeWork,
                Vec::new(),
            )
            .unwrap(),
        )
        .unwrap();
    ws.connections()
        .add(NewConnection {
            name: "legacy".into(),
            input: "postgres://reader@orders.example.test/orders".into(),
            ..Default::default()
        })
        .unwrap();
    Store::new(ws.paths())
        .update("legacy", |stored| {
            stored.options.insert("sslmode".into(), "prefer".into());
            stored.options.insert("sslrootcert".into(), "/tmp/orders-ca.pem".into());
        })
        .unwrap();
    let file = ws.paths().connections_file();
    let before = std::fs::read(&file).unwrap();
    let settings = ConnectionSettings { environment: Environment::Production, security: None };
    let tested = crate::observed::run(&ws, culprit_core::ProviderReadKind::Probe, async |operation| {
        ws.connections()
            .probe(culprit_workspace::ProbeRequest::Settings { name: "legacy", settings: &settings }, operation)
            .await
    })
    .await;
    let saved = ws.connections().set_settings("legacy", &settings);
    assert!(saved.is_err(), "saved settings accepted legacy Prefer with a CA");
    assert_unsupported_certificates(saved.unwrap_err());
    assert_unsupported_certificates(tested.unwrap_err());
    assert_eq!(std::fs::read(file).unwrap(), before);
}

#[cfg(feature = "mssql")]
#[tokio::test]
async fn stored_sql_server_strict_with_trust_override_fails_at_connector() {
    let home = tempfile::tempdir().unwrap();
    let ws = Workspace::open_in(home.path(), Arc::new(culprit_portable_roster::builtin_roster()));
    ws.connections()
        .add(NewConnection {
            name: "legacy".into(),
            input: "mssql://reader@db.example/orders?encrypt=strict".into(),
            ..Default::default()
        })
        .unwrap();
    Store::new(ws.paths())
        .update("legacy", |stored| {
            stored.options.insert("trustServerCertificate".into(), "true".into());
        })
        .unwrap();
    let persisted = Store::new(ws.paths()).get("legacy").unwrap();
    let opened = culprit_mssql_provider::MssqlProvider::new(&persisted.spec());
    let error = opened.err().expect("native provider accepted a legacy Strict route with certificate bypass");
    assert_unsupported_certificates(error);
    assert_unsupported_certificates(probe_saved(&ws, "legacy").await.err().unwrap());
}

#[tokio::test]
async fn supported_raw_tls_options_parse_save_and_reach_the_connector() {
    let home = tempfile::tempdir().unwrap();
    let mut ws = Workspace::open_in(home.path(), Arc::new(culprit_portable_roster::builtin_roster()));
    for id in [engine_ids::POSTGRES, engine_ids::MSSQL] {
        ws = ws
            .with_provider(
                id.clone(),
                culprit_workspace::ProviderRegistration::new(
                    id,
                    Arc::new(|spec, _| {
                        // Validate the real connector's configuration before returning a local probe result.
                        let connector = culprit_workspace::registry::provider(spec)?;
                        Ok(Box::new(Probe {
                            engine: connector.engine().id(),
                            started: None,
                            released: Arc::new(AtomicUsize::new(0)),
                        }))
                    }),
                    culprit_workspace::ProviderConstructionPolicy::DeferredNativeWork,
                    Vec::new(),
                )
                .unwrap(),
            )
            .unwrap();
    }
    let ca = concat!(env!("CARGO_MANIFEST_DIR"), "/../authentication/culprit-auth-aws/certs/rds-global-bundle.pem");
    for (name, input, mode, trust_override, ca) in [
        (
            "chain",
            format!("postgres://reader@orders.example.test/orders?sslmode=require&sslrootcert={ca}"),
            "require",
            false,
            Some(ca),
        ),
        (
            "mandatory",
            "mssql://reader@db.example/orders?encrypt=true&trustServerCertificate=true".into(),
            "true",
            true,
            None,
        ),
        ("strict", "mssql://reader@db.example/orders?encrypt=strict".into(), "strict", false, None),
    ] {
        let parsed = ws.connections().parse(&input, None, false).unwrap().security.unwrap();
        assert_eq!(parsed.effective_mode, mode);
        assert_eq!(parsed.settings.trust_server_certificate, trust_override);
        assert_eq!(parsed.settings.ca_certificate.as_deref(), ca);
        let new = NewConnection { name: name.into(), input: input.as_str().into(), ..Default::default() };
        assert!(probe_draft(&ws, &new).await.is_ok(), "{name}");
        let saved = ws.connections().add(new).unwrap().security.unwrap();
        assert_eq!(saved, parsed);
        assert!(probe_saved(&ws, name).await.is_ok(), "{name}");
    }
}

#[cfg(feature = "mssql")]
#[tokio::test]
async fn legacy_sql_server_tls_spellings_parse_test_save_and_reopen_with_the_override() {
    let home = tempfile::tempdir().unwrap();
    let ws = Workspace::open_in(home.path(), Arc::new(culprit_portable_roster::builtin_roster()))
        .with_provider(
            engine_ids::MSSQL,
            culprit_workspace::ProviderRegistration::new(
                engine_ids::MSSQL,
                Arc::new(|spec, _| {
                    culprit_mssql_provider::MssqlProvider::new(spec)?;
                    Ok(Box::new(Probe {
                        engine: engine_ids::MSSQL,
                        started: None,
                        released: Arc::new(AtomicUsize::new(0)),
                    }))
                }),
                culprit_workspace::ProviderConstructionPolicy::DeferredNativeWork,
                Vec::new(),
            )
            .unwrap(),
        )
        .unwrap();
    for (spelling, canonical) in [("yes", "true"), ("1", "true"), ("no", "false"), ("0", "false")] {
        let input = format!("mssql://reader@db.example/orders?encrypt={spelling}&trustServerCertificate=true");
        let draft = NewConnection { name: spelling.into(), input: input.as_str().into(), ..Default::default() };
        let parsed = ws.connections().parse(&input, None, false);
        let tested = crate::observed::run(&ws, culprit_core::ProviderReadKind::Probe, async |operation| {
            ws.connections().probe(culprit_workspace::ProbeRequest::Draft(&draft), operation).await
        })
        .await;
        let saved = ws.connections().add(draft);
        assert!(
            parsed.is_ok() && tested.is_ok() && saved.is_ok(),
            "{spelling}: Parse={:?}, Test={:?}, Add={:?}",
            parsed.as_ref().err(),
            tested.as_ref().err(),
            saved.as_ref().err(),
        );
        let policy = parsed.unwrap().security.unwrap();
        assert_eq!(policy.effective_mode, canonical);
        assert!(policy.settings.trust_server_certificate);
        assert_eq!(saved.unwrap().security.unwrap(), policy);
        let stored = Store::new(ws.paths()).get(spelling).unwrap();
        assert_eq!(stored.options.get("encrypt").map(String::as_str), Some(spelling));
        assert!(probe_saved(&ws, spelling).await.is_ok());
    }
}

#[test]
fn raw_and_structured_certificate_refusals_name_the_option_in_english() {
    culprit_model::i18n::scope("en", || {
        let home = tempfile::tempdir().unwrap();
        let ws = Workspace::open_in(home.path(), Arc::new(culprit_portable_roster::builtin_roster()));
        let mut hints = Vec::new();
        let mut expected = Vec::new();
        for (input, raw, mode, ca, trust, hint) in [
            (
                "postgres://reader@db.example/orders",
                "sslmode=prefer&sslrootcert=/certs/orders.pem",
                "prefer",
                Some("/certs/orders.pem"),
                false,
                "Remove sslrootcert, or choose a TLS mode that uses a CA certificate.",
            ),
            (
                "mssql://reader@db.example/orders",
                "encrypt=strict&trustServerCertificate=true",
                "strict",
                None,
                true,
                "Turn off trustServerCertificate to use Strict encryption.",
            ),
            (
                "mssql://reader@db.example/orders",
                "encrypt=true&trustServerCertificateCA=/certs/orders.pem&trustServerCertificate=true",
                "true",
                Some("/certs/orders.pem"),
                true,
                "Turn off trustServerCertificate to use a CA certificate.",
            ),
            (
                "postgres://reader@db.example/orders",
                "sslmode=require&sslrootcert=system",
                "require",
                Some("system"),
                false,
                "sslrootcert=system needs a TLS mode that verifies the server's identity.",
            ),
        ] {
            let raw_input = format!("{input}?{raw}");
            let raw = ws.connections().parse(&raw_input, None, false).unwrap_err();
            let structured = ws
                .connections()
                .add(NewConnection {
                    name: "draft".into(),
                    input: input.into(),
                    security: Some(ConnectionSecurity {
                        mode: Some(mode.into()),
                        ca_certificate: ca.map(str::to_owned),
                        trust_server_certificate: trust,
                        ..Default::default()
                    }),
                    ..Default::default()
                })
                .unwrap_err();
            for error in [raw, structured] {
                assert_eq!(error.code, ErrorCode::InvalidInput);
                assert_eq!(error.message, "These certificate settings are not supported by the selected TLS mode.");
                hints.push(error.hint);
                expected.push(Some(hint.to_owned()));
            }
        }
        assert_eq!(hints, expected);
        assert!(ws.connections().list().unwrap().is_empty());
    });
}

#[tokio::test]
async fn misspelled_sql_server_mode_is_refused_before_test_or_save_with_or_without_override() {
    let home = tempfile::tempdir().unwrap();
    let constructions = Arc::new(AtomicUsize::new(0));
    let observed = constructions.clone();
    let ws = Workspace::open_in(home.path(), Arc::new(culprit_portable_roster::builtin_roster()))
        .with_provider(
            engine_ids::MSSQL,
            culprit_workspace::ProviderRegistration::new(
                engine_ids::MSSQL,
                Arc::new(move |_, _| {
                    observed.fetch_add(1, Ordering::SeqCst);
                    Ok(Box::new(Probe {
                        engine: engine_ids::MSSQL,
                        started: None,
                        released: Arc::new(AtomicUsize::new(0)),
                    }))
                }),
                culprit_workspace::ProviderConstructionPolicy::DeferredNativeWork,
                Vec::new(),
            )
            .unwrap(),
        )
        .unwrap();
    let mut outcomes = Vec::new();
    for (name, suffix) in [("plain", ""), ("override", "&trustServerCertificate=true")] {
        let input = format!("mssql://reader@db.example/orders?encrypt=st_rict{suffix}");
        let draft = NewConnection { name: name.into(), input: input.as_str().into(), ..Default::default() };
        outcomes.push(ws.connections().parse(&input, None, false).err());
        outcomes.push(ws.connections().parse(&input, None, true).err());
        outcomes.push(
            crate::observed::run(&ws, culprit_core::ProviderReadKind::Probe, async |operation| {
                ws.connections().probe(culprit_workspace::ProbeRequest::Draft(&draft), operation).await
            })
            .await
            .err(),
        );
        outcomes.push(ws.connections().add(draft).err());
    }
    assert!(
        outcomes.iter().all(Option::is_some),
        "Parse, SSH Parse, Test and Add accepted a misspelled mode: {outcomes:?}"
    );
    for error in outcomes.into_iter().flatten() {
        assert_unknown_raw_tls(error, "encrypt", "false, true, strict");
    }
    assert_eq!(constructions.load(Ordering::SeqCst), 0);
    assert!(ws.connections().list().unwrap().is_empty());
}

#[test]
fn unknown_network_tls_modes_are_refused_at_parse() {
    let home = tempfile::tempdir().unwrap();
    let ws = Workspace::open_in(home.path(), Arc::new(culprit_portable_roster::builtin_roster()));
    let cases = [
        ("postgres", "disable, prefer, require, verify-ca, verify-full"),
        ("yugabyte", "disable, prefer, require, verify-ca, verify-full"),
        ("mysql", "DISABLED, PREFERRED, REQUIRED, VERIFY_CA, VERIFY_IDENTITY"),
        ("clickhouse", "verify-full, disable"),
    ];
    let outcomes: Vec<_> = cases
        .into_iter()
        .map(|(scheme, modes)| {
            let input = format!("{scheme}://reader@db.example/orders?sslmode=private-test-value");
            (scheme, modes, ws.connections().parse(&input, None, false))
        })
        .collect();
    let accepted: Vec<_> = outcomes.iter().filter_map(|(engine, _, result)| result.is_ok().then_some(engine)).collect();
    assert!(accepted.is_empty(), "Parse projected unlisted TLS values for {accepted:?}");
    for (_, modes, result) in outcomes {
        assert_unknown_raw_tls(result.unwrap_err(), "sslmode", modes);
    }
}

#[cfg(feature = "mssql")]
#[tokio::test]
async fn unlisted_mode_in_a_legacy_sql_server_row_is_refused_at_open_and_settings() {
    let home = tempfile::tempdir().unwrap();
    let ws = Workspace::open_in(home.path(), Arc::new(culprit_portable_roster::builtin_roster()));
    ws.connections()
        .add(NewConnection {
            name: "legacy".into(),
            input: "mssql://reader@db.example/orders?encrypt=strict".into(),
            ..Default::default()
        })
        .unwrap();
    let store = Store::new(ws.paths());
    store
        .update("legacy", |stored| {
            stored.options.insert("encrypt".into(), "st_rict".into());
            stored.options.insert("trustServerCertificate".into(), "true".into());
        })
        .unwrap();
    let spec = store.get("legacy").unwrap().spec();
    let file = ws.paths().connections_file();
    let before = std::fs::read(&file).unwrap();
    let opened = culprit_mssql_provider::MssqlProvider::new(&spec);
    let native_error = opened.err().expect("native provider accepted an unlisted mode on a reloaded row");
    assert_unknown_raw_tls(native_error, "encrypt", "false, true, strict");
    let settings = ConnectionSettings { environment: Environment::Production, security: None };
    let tested = crate::observed::run(&ws, culprit_core::ProviderReadKind::Probe, async |operation| {
        ws.connections()
            .probe(culprit_workspace::ProbeRequest::Settings { name: "legacy", settings: &settings }, operation)
            .await
    })
    .await;
    assert_unknown_raw_tls(tested.unwrap_err(), "encrypt", "false, true, strict");
    assert_unknown_raw_tls(
        ws.connections().set_settings("legacy", &settings).unwrap_err(),
        "encrypt",
        "false, true, strict",
    );
    assert_unknown_raw_tls(probe_saved(&ws, "legacy").await.err().unwrap(), "encrypt", "false, true, strict");
    assert_eq!(std::fs::read(file).unwrap(), before);
}

fn assert_unknown_raw_tls(error: Error, option: &str, modes: &str) {
    assert_eq!(error.code, ErrorCode::InvalidInput);
    assert_eq!(error.message, format!("The TLS mode in {option} is not one this engine supports."));
    assert_eq!(error.hint, Some(format!("Use one of: {modes}.")));
}
#[test]
fn scoped_import_preserves_file_preview_and_refuses_a_required_excluded_save() {
    use culprit_workspace::ImportSource;

    let home = tempfile::tempdir().unwrap();
    let source = home.path().join("settings.json");
    std::fs::write(
        &source,
        r#"{"datasource.connections":[
            {"providerName":"PGSQL","options":{"server":"orders.example","sslmode":"verify-full"}},
            {"providerName":"MYSQL","options":{"server":"shop.example","sslMode":"VERIFY_IDENTITY"}}
        ]}"#,
    )
    .unwrap();
    let full = Workspace::open_in(home.path(), Arc::new(culprit_portable_roster::builtin_roster()));
    let candidates = full.connections().scan_import_file(&source, Some(ImportSource::Ads)).unwrap().candidates;
    assert_eq!(candidates.len(), 2);
    let postgres = candidates.iter().find(|row| row.engine == engine_ids::POSTGRES).unwrap();
    let mysql = candidates.iter().find(|row| row.engine == engine_ids::MYSQL).unwrap();
    assert_eq!(postgres.host, "orders.example");
    assert_eq!(mysql.host, "shop.example");

    let excluded = Workspace::open_in(
        home.path(),
        Arc::new(culprit_portable_roster::builtin_subset(&[engine_ids::MYSQL]).unwrap()),
    );
    let optional = excluded.connections().scan_import_file(&source, Some(ImportSource::Ads)).unwrap().candidates;
    assert_eq!(serde_json::to_vec(&optional).unwrap(), serde_json::to_vec(&[mysql]).unwrap());
    let refused = excluded.connections().save_imports(&candidates).unwrap_err();
    assert_eq!(refused.message, "Can't tell which database engine this is");
    assert_eq!(refused.hint.as_deref(), Some("postgres"));
    assert!(full.connections().list().unwrap().is_empty());
}

struct CountingSecrets {
    inner: Memory,
    reads: Arc<AtomicUsize>,
}

impl SecretStore for CountingSecrets {
    fn get(&self, account: &str) -> Result<Option<Secret>> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        self.inner.get(account)
    }
    fn set(&self, account: &str, secret: &Secret) -> Result<()> {
        self.inner.set(account, secret)
    }
    fn delete(&self, account: &str) -> Result<()> {
        self.inner.delete(account)
    }
}

struct CountingTokens {
    kind: AuthKind,
    calls: Arc<AtomicUsize>,
}

#[async_trait]
impl culprit_auth::DatabaseTokenProvider for CountingTokens {
    fn auth_kind(&self) -> AuthKind {
        self.kind.clone()
    }
    async fn database_token(
        &self,
        _: culprit_auth::DatabaseTokenRequest<'_>,
    ) -> Result<culprit_auth::DatabaseCredential> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Err(Error::internal("token provider must not be called before driver admission"))
    }
}

struct CountingAuth {
    kind: AuthKind,
    calls: Arc<AtomicUsize>,
}

#[async_trait]
impl culprit_auth::DatabaseAuthentication for CountingAuth {
    fn auth_kind(&self) -> AuthKind {
        self.kind.clone()
    }
    async fn credential(
        &self,
        _: culprit_auth::AuthenticationInput<'_>,
        _: &dyn SecretStore,
    ) -> Result<culprit_auth::DatabaseCredential> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Err(Error::internal("authentication provider must not be called before driver admission"))
    }
}

fn assert_refusal_redacts_connection(error: &Error) {
    let encoded = serde_json::to_string(error).unwrap();
    for canary in
        ["canary-db-host.invalid", "canary_secret_user", "canary-pw-secret", "canary-bastion.invalid", "postgres://"]
    {
        assert!(!encoded.contains(canary), "refusal leaked {canary}: {encoded}");
    }
}

#[tokio::test]
async fn excluded_engine_refuses_metadata_and_connection_paths_before_secrets_or_tokens() {
    let dir = tempfile::tempdir().unwrap();
    let full = Workspace::open_in(dir.path(), Arc::new(culprit_portable_roster::builtin_roster()))
        .with_secrets(Arc::new(Memory::default()))
        .unwrap();
    full.connections()
        .add(NewConnection {
            name: "pg-password".into(),
            input: "postgres://canary_secret_user:canary-pw-secret@canary-db-host.invalid:5432/orders".into(),
            auth: Some(AuthKind::PASSWORD),
            ..Default::default()
        })
        .unwrap();
    full.connections()
        .add(NewConnection {
            name: "pg-entra".into(),
            input: "postgres://canary_secret_user@canary-db-host.invalid:5432/orders".into(),
            auth: Some(AuthKind::ENTRA),
            ..Default::default()
        })
        .unwrap();

    let secret_reads = Arc::new(AtomicUsize::new(0));
    let token_calls = Arc::new(AtomicUsize::new(0));
    let auth_calls = Arc::new(AtomicUsize::new(0));
    let restricted = Workspace::open_in(
        dir.path(),
        Arc::new(culprit_portable_roster::builtin_subset(&[engine_ids::SQLITE]).unwrap()),
    )
    .with_secrets(Arc::new(CountingSecrets { inner: Memory::default(), reads: secret_reads.clone() }))
    .unwrap()
    .with_database_tokens(Arc::new(CountingTokens { kind: AuthKind::ENTRA, calls: token_calls.clone() }))
    .unwrap()
    .with_authentication_provider(Arc::new(CountingAuth {
        kind: AuthKind::parse("test-token").unwrap(),
        calls: auth_calls.clone(),
    }))
    .unwrap();

    for name in ["pg-password", "pg-entra"] {
        let recipes_err = restricted.connections().telemetry_recipes(name).unwrap_err();
        assert_refusal_redacts_connection(&recipes_err);
        let qual_err = restricted.connections().qualification_component(name).unwrap_err();
        assert_refusal_redacts_connection(&qual_err);

        let probe_err = probe_saved(&restricted, name).await.unwrap_err();
        assert_refusal_redacts_connection(&probe_err);

        let settings_err = crate::observed::run(&restricted, culprit_core::ProviderReadKind::Probe, async |op| {
            restricted
                .connections()
                .probe(
                    culprit_workspace::ProbeRequest::Settings {
                        name,
                        settings: &ConnectionSettings { environment: Environment::Production, security: None },
                    },
                    op,
                )
                .await
        })
        .await
        .unwrap_err();
        assert_refusal_redacts_connection(&settings_err);

        let ssh_err = crate::observed::run(&restricted, culprit_core::ProviderReadKind::Probe, async |op| {
            restricted
                .connections()
                .probe(
                    culprit_workspace::ProbeRequest::Ssh {
                        name,
                        ssh: Some(culprit_protocol::connection::SshConfig {
                            destination: "canary-bastion.invalid".into(),
                            port: None,
                            identity_file: None,
                        }),
                    },
                    op,
                )
                .await
        })
        .await
        .unwrap_err();
        assert_refusal_redacts_connection(&ssh_err);

        let scan_err = crate::observed::run(&restricted, culprit_core::ProviderReadKind::Scan, async |op| {
            restricted.scan(name, &SnapshotOptions::default(), op).await
        })
        .await
        .unwrap_err();
        assert_refusal_redacts_connection(&scan_err);
    }

    let draft_err = probe_draft(
        &restricted,
        &NewConnection {
            name: "draft-pg".into(),
            input: "postgres://canary_secret_user@canary-db-host.invalid:5432/orders".into(),
            auth: Some(AuthKind::ENTRA),
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert_refusal_redacts_connection(&draft_err);

    assert_eq!(secret_reads.load(Ordering::SeqCst), 0, "excluded engine must not read SecretStore");
    assert_eq!(token_calls.load(Ordering::SeqCst), 0, "excluded engine must not mint database tokens");
    assert_eq!(auth_calls.load(Ordering::SeqCst), 0, "excluded engine must not invoke auth providers");
}

#[test]
fn with_provider_rejects_engine_mismatch_and_excluded_roster_engines() {
    let dir = tempfile::tempdir().unwrap();
    let full_roster = Arc::new(culprit_portable_roster::builtin_roster());
    let mssql_reg = culprit_workspace::ProviderRegistration::new(
        engine_ids::MSSQL,
        Arc::new(|_, _| panic!("mismatched driver factory must never run")),
        culprit_workspace::ProviderConstructionPolicy::DeferredNativeWork,
        vec![],
    )
    .unwrap();
    let mismatch = Workspace::open_in(dir.path(), full_roster.clone())
        .with_provider(engine_ids::POSTGRES, mssql_reg.clone())
        .err()
        .expect("with_provider(POSTGRES, mssql_reg) must fail closed");
    assert_eq!(mismatch.code, ErrorCode::InvalidInput);
    assert_eq!(mismatch.message, culprit_model::t!("collection.invalid_source"));

    let subset_roster = Arc::new(culprit_portable_roster::builtin_subset(&[engine_ids::SQLITE]).unwrap());
    let pg_reg = culprit_workspace::ProviderRegistration::new(
        engine_ids::POSTGRES,
        Arc::new(|_, _| panic!("excluded driver factory must never run")),
        culprit_workspace::ProviderConstructionPolicy::DeferredNativeWork,
        vec![],
    )
    .unwrap();
    let excluded = Workspace::open_in(dir.path(), subset_roster.clone())
        .with_provider(engine_ids::POSTGRES, pg_reg.clone())
        .err()
        .expect("with_provider(excluded_engine, reg) must fail against a subset roster");
    assert_eq!(excluded.code, ErrorCode::InvalidInput);
    assert_eq!(excluded.hint.as_deref(), Some("postgres"));

    #[cfg(feature = "analytical-delivery")]
    {
        let rt_mismatch = culprit_workspace::collector_service::CollectorRuntime::new(full_roster)
            .with_provider(engine_ids::POSTGRES, mssql_reg)
            .err()
            .expect("CollectorRuntime::with_provider must reject engine mismatch");
        assert_eq!(rt_mismatch.code, ErrorCode::InvalidInput);
        let rt_excluded = culprit_workspace::collector_service::CollectorRuntime::new(subset_roster)
            .with_provider(engine_ids::POSTGRES, pg_reg)
            .err()
            .expect("CollectorRuntime::with_provider must reject excluded roster engine");
        assert_eq!(rt_excluded.code, ErrorCode::InvalidInput);
        assert_eq!(rt_excluded.hint.as_deref(), Some("postgres"));
    }
}

#[test]
fn with_provider_rejects_duplicate_engine_registration() {
    let dir = tempfile::tempdir().unwrap();
    let roster = Arc::new(culprit_portable_roster::builtin_roster());
    let make_reg = || {
        culprit_workspace::ProviderRegistration::new(
            engine_ids::POSTGRES,
            Arc::new(|_, _| panic!("duplicate driver factory must never run")),
            culprit_workspace::ProviderConstructionPolicy::DeferredNativeWork,
            vec![],
        )
        .unwrap()
    };
    let dup = Workspace::open_in(dir.path(), roster.clone())
        .with_provider(engine_ids::POSTGRES, make_reg())
        .unwrap()
        .with_provider(engine_ids::POSTGRES, make_reg())
        .err()
        .expect("Workspace::with_provider must refuse duplicate registration for the same engine");
    assert_eq!(dup.code, ErrorCode::InvalidInput);

    #[cfg(feature = "analytical-delivery")]
    {
        let rt_dup = culprit_workspace::collector_service::CollectorRuntime::new(roster)
            .with_provider(engine_ids::POSTGRES, make_reg())
            .unwrap()
            .with_provider(engine_ids::POSTGRES, make_reg())
            .err()
            .expect("CollectorRuntime::with_provider must refuse duplicate registration for the same engine");
        assert_eq!(rt_dup.code, ErrorCode::InvalidInput);
    }
}

#[test]
fn set_once_workspace_builders_refuse_second_call() {
    let roster = Arc::new(culprit_portable_roster::builtin_roster());
    let dir = tempfile::tempdir().unwrap();

    let second_secrets = Workspace::open_in(dir.path(), roster.clone())
        .with_secrets(Arc::new(Memory::default()))
        .unwrap()
        .with_secrets(Arc::new(Memory::default()))
        .err()
        .expect("second with_secrets call must be refused");
    assert_eq!(second_secrets.code, ErrorCode::InvalidInput);

    let created_dir = dir.path().join("created-workspace");
    let created_second_secrets = Workspace::create_in(&created_dir, roster.clone(), Arc::new(Memory::default()))
        .unwrap()
        .with_secrets(Arc::new(Memory::default()))
        .err()
        .expect("with_secrets after create_in must be refused");
    assert_eq!(created_second_secrets.code, ErrorCode::InvalidInput);

    let calls = Arc::new(AtomicUsize::new(0));
    let second_db_tokens = Workspace::open_in(dir.path(), roster.clone())
        .with_database_tokens(Arc::new(CountingTokens { kind: AuthKind::ENTRA, calls: calls.clone() }))
        .unwrap()
        .with_database_tokens(Arc::new(CountingTokens { kind: AuthKind::ENTRA, calls: calls.clone() }))
        .err()
        .expect("second with_database_tokens call must be refused");
    assert_eq!(second_db_tokens.code, ErrorCode::InvalidInput);

    let duplicate_conn_tokens = Workspace::open_in(dir.path(), roster)
        .with_connection_tokens("primary", Arc::new(CountingTokens { kind: AuthKind::ENTRA, calls: calls.clone() }))
        .unwrap()
        .with_connection_tokens("replica", Arc::new(CountingTokens { kind: AuthKind::ENTRA, calls: calls.clone() }))
        .unwrap()
        .with_connection_tokens("primary", Arc::new(CountingTokens { kind: AuthKind::ENTRA, calls }))
        .err()
        .expect("second with_connection_tokens for the same connection must be refused");
    assert_eq!(duplicate_conn_tokens.code, ErrorCode::InvalidInput);
}

#[test]
fn duplicate_provider_registration_uses_dedicated_message_distinct_from_invalid_qualification() {
    let dir = tempfile::tempdir().unwrap();
    let roster = Arc::new(culprit_portable_roster::builtin_roster());
    let make_reg = || {
        culprit_workspace::ProviderRegistration::new(
            engine_ids::POSTGRES,
            Arc::new(|_, _| panic!("duplicate driver factory must never run")),
            culprit_workspace::ProviderConstructionPolicy::DeferredNativeWork,
            vec![],
        )
        .unwrap()
    };

    let duplicate_msg = culprit_model::t!("engine.registry.duplicate_provider");
    let invalid_qual_msg = culprit_model::t!("engine.registry.invalid_qualification");
    assert_ne!(duplicate_msg, "engine.registry.duplicate_provider", "duplicate_provider catalog key must exist");
    assert_ne!(duplicate_msg, invalid_qual_msg);

    let dup = Workspace::open_in(dir.path(), roster.clone())
        .with_provider(engine_ids::POSTGRES, make_reg())
        .unwrap()
        .with_provider(engine_ids::POSTGRES, make_reg())
        .err()
        .expect("Workspace::with_provider must refuse duplicate registration");
    assert_eq!(dup.code, ErrorCode::InvalidInput);
    assert_eq!(dup.message, duplicate_msg);

    #[cfg(feature = "analytical-delivery")]
    {
        let rt_dup = culprit_workspace::collector_service::CollectorRuntime::new(roster)
            .with_provider(engine_ids::POSTGRES, make_reg())
            .unwrap()
            .with_provider(engine_ids::POSTGRES, make_reg())
            .err()
            .expect("CollectorRuntime::with_provider must refuse duplicate registration");
        assert_eq!(rt_dup.code, ErrorCode::InvalidInput);
        assert_eq!(rt_dup.message, duplicate_msg);
    }

    let invalid_qual = make_reg()
        .with_builtin_safety(
            culprit_model::ComponentVersion { component: String::new(), version: None, revision: None },
            Arc::new(|_| Ok(false)),
        )
        .err()
        .expect("empty qualification component must be refused");
    assert_eq!(invalid_qual.code, ErrorCode::InvalidInput);
    assert_eq!(invalid_qual.message, invalid_qual_msg);
}

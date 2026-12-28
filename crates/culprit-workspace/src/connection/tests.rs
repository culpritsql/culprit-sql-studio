use culprit_model::{
    AuthKind, EngineId, Environment, ServerInfo,
    error::{Error, ErrorCode, Result},
};
use culprit_portable_roster::engine_ids;

mod passwords;
mod saves;

use super::*;
use crate::{Workspace, fixture_admission::fixture_roster};

#[test]
fn a_draft_of_an_unknown_engine_lists_the_engines_of_this_workspace() {
    let hint = |engines: &[EngineId]| {
        let home = tempfile::tempdir().unwrap();
        let roster = culprit_portable_roster::builtin_subset(engines).unwrap();
        let workspace = Workspace::open_in(home.path(), std::sync::Arc::new(roster));
        let draft = NewConnection { name: "shop".into(), input: "db.internal:6000/shop".into(), ..Default::default() };
        let error = workspace.connections().validate_draft(&draft).unwrap_err();
        assert_eq!(error.message, t!("engine.connection.unknown_engine"));
        error.hint.unwrap()
    };
    let two = hint(&[engine_ids::CLICKHOUSE, engine_ids::YUGABYTE]);
    assert!(two.contains("ClickHouse") && two.contains("YugabyteDB") && !two.contains("MySQL"), "{two}");
    let three = hint(&[engine_ids::POSTGRES, engine_ids::MYSQL, engine_ids::SQLITE]);
    assert!(three.contains("SQLite") && !three.contains("ClickHouse"), "{three}");
}

#[test]
fn scoped_paste_preserves_tls_and_admits_after_structural_validation() {
    let home = tempfile::tempdir().unwrap();
    let scoped = Workspace::open_in(
        home.path(),
        std::sync::Arc::new(culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES]).unwrap()),
    );
    let input = "postgres://reader@db.example/orders?sslmode=verify-full";
    let scoped_preview = scoped.connections().parse(input, None, false).unwrap();
    let raw_preview = parse_connection_for_roster(input, None, false, fixture_roster()).unwrap();
    assert_eq!(serde_json::to_value(scoped_preview).unwrap(), serde_json::to_value(raw_preview).unwrap());

    let malformed = "mssql://reader@db.example:wrong/orders?encrypt=st_rict";
    assert_eq!(
        scoped.connections().parse(malformed, None, false).unwrap_err().message,
        parse_connection_for_roster(malformed, None, false, fixture_roster()).unwrap_err().message,
    );
    let excluded = "mssql://reader@db.example/orders?encrypt=st_rict";
    let refusal = scoped.roster().require(&engine_ids::MSSQL).unwrap_err();
    let actual = scoped.connections().parse(excluded, None, false).unwrap_err();
    assert_eq!((actual.code, actual.message), (refusal.code, refusal.message));
}

#[tokio::test]
async fn omitted_security_probe_refuses_a_save_between_snapshot_and_revision() {
    use culprit_protocol::ConnectionSecurity;
    use culprit_protocol::provider_observation::ProviderReadKind;
    use std::{
        cell::RefCell,
        rc::Rc,
        sync::{Arc, Mutex},
    };

    let home = tempfile::tempdir().unwrap();
    let opened_modes = Arc::new(Mutex::new(Vec::new()));
    let recorded = opened_modes.clone();
    let ws = Rc::new(
        Workspace::open_in(home.path(), Arc::new(culprit_portable_roster::builtin_roster()))
            .with_provider(
                engine_ids::MYSQL,
                ProviderRegistration::new(
                    engine_ids::MYSQL,
                    Arc::new(move |spec, _| {
                        recorded.lock().unwrap().push(spec.option("ssl-mode").map(str::to_owned));
                        Err(Error::new(ErrorCode::ConnectionFailed, "test factory"))
                    }),
                    crate::ProviderConstructionPolicy::DeferredNativeWork,
                    Vec::new(),
                )
                .unwrap(),
            )
            .unwrap(),
    );
    ws.connections()
        .add(NewConnection {
            name: "saved".into(),
            input: "mysql://reader@orders.example/orders?sslmode=DISABLED".into(),
            ..Default::default()
        })
        .unwrap();
    // Pin one writable mode key so the assertion detects the exact stale policy sent to the factory.
    ws.connections()
        .set_settings(
            "saved",
            &ConnectionSettings {
                environment: Environment::Development,
                security: Some(ConnectionSecurity { mode: Some("DISABLED".into()), ..Default::default() }),
            },
        )
        .unwrap();

    let writer = ws.clone();
    let saved = Rc::new(RefCell::new(false));
    let hardened = saved.clone();
    route_change_test::change_once(move || {
        writer
            .connections()
            .set_settings(
                "saved",
                &ConnectionSettings {
                    environment: Environment::Development,
                    security: Some(ConnectionSecurity { mode: Some("VERIFY_IDENTITY".into()), ..Default::default() }),
                },
            )
            .unwrap();
        *hardened.borrow_mut() = true;
    });
    let owner = ws.begin_provider_read(ProviderReadKind::Probe).unwrap();
    let result = ws
        .connections()
        .probe(
            crate::ProbeRequest::Settings {
                name: "saved",
                settings: &ConnectionSettings { environment: Environment::Staging, security: None },
            },
            owner.operation().unwrap(),
        )
        .await;
    let error = owner.finish_call(result).into_result().unwrap_err();
    assert!(*saved.borrow());
    assert_eq!(ws.store.get("saved").unwrap().options["ssl-mode"], "VERIFY_IDENTITY");
    assert_eq!(*opened_modes.lock().unwrap(), Vec::<Option<String>>::new());
    assert_eq!(serde_json::to_vec(&error).unwrap(), serde_json::to_vec(&store::connection_not_found("saved")).unwrap());
}

#[cfg(feature = "auth-aws")]
#[tokio::test]
async fn omitted_security_probe_materializes_the_mysql_ca_alias_only_in_the_draft() {
    use culprit_protocol::provider_observation::ProviderReadKind;
    use std::{path::Path, sync::Arc};

    let home = tempfile::tempdir().unwrap();
    let ws = Workspace::open_in(home.path(), Arc::new(culprit_portable_roster::builtin_roster()))
        .with_provider(
            engine_ids::MYSQL,
            ProviderRegistration::new(
                engine_ids::MYSQL,
                Arc::new(|spec, _| {
                    let ca = Path::new(spec.option("SSL_CA").unwrap());
                    assert!(ca.is_absolute(), "{ca:?}");
                    assert!(std::fs::read_to_string(ca).unwrap().contains("BEGIN CERTIFICATE"));
                    assert_eq!(spec.option("region"), Some("rds"));
                    assert_eq!(spec.bundled_rds_ca_options, ["SSL_CA".into()].into());
                    Err(Error::new(ErrorCode::ConnectionFailed, "probe reached the fixture"))
                }),
                crate::ProviderConstructionPolicy::DeferredNativeWork,
                Vec::new(),
            )
            .unwrap(),
        )
        .unwrap();
    ws.connections()
        .add(NewConnection {
            name: "saved".into(),
            input: "mysql://reader@orders.example/orders?sslmode=VERIFY_IDENTITY".into(),
            ..Default::default()
        })
        .unwrap();
    ws.store
        .update("saved", |stored| {
            stored.options.insert("SSL_CA".into(), "rds".into());
            stored.options.insert("region".into(), "rds".into());
        })
        .unwrap();
    let config = ws.paths().connections_file();
    let before = std::fs::read(&config).unwrap();
    let owner = ws.begin_provider_read(ProviderReadKind::Probe).unwrap();
    let result = ws
        .connections()
        .probe(
            crate::ProbeRequest::Settings {
                name: "saved",
                settings: &ConnectionSettings { environment: Environment::Staging, security: None },
            },
            owner.operation().unwrap(),
        )
        .await;
    let error = owner.finish_call(result).into_result().unwrap_err();
    assert_eq!(error.message, "probe reached the fixture");
    assert_eq!(std::fs::read(config).unwrap(), before);
}

#[test]
fn ssh_loopback_defaults_are_remote_and_never_inferred_from_passwords() {
    for host in ["localhost", "127.0.0.1", "[::1]"] {
        let input = format!("postgres://reader@{host}/shop");
        let direct = parse_connection_for_roster(&input, None, false, fixture_roster()).unwrap();
        assert_eq!(direct.environment, Environment::Local);
        assert_eq!(direct.suggested_name, "shop-local");
        let tunneled = parse_connection_for_roster(&input, None, true, fixture_roster()).unwrap();
        assert_eq!(tunneled.environment, Environment::Production);
        assert_eq!(tunneled.suggested_name, "shop");
        let staging = parse_connection_for_roster(&format!("{input}_staging"), None, true, fixture_roster()).unwrap();
        assert_eq!(staging.environment, Environment::Staging);
    }
    let parsed =
        parse_connection_for_roster("postgres://reader:production@db.example/shop", None, false, fixture_roster())
            .unwrap();
    assert_eq!(parsed.environment, Environment::Development);
}

fn rds_row(alias: &str, engine: EngineId, auth: AuthKind) -> DiscoveredDatabase {
    DiscoveredDatabase {
        alias: alias.into(),
        cloud: discover::Cloud::Aws,
        engine: engine.clone(),
        environment: Environment::Staging,
        server: alias.into(),
        host: format!("{alias}.abc123.eu-central-1.rds.amazonaws.com"),
        database: if engine == engine_ids::MYSQL { String::new() } else { "shop".into() },
        location: "eu-central-1".into(),
        subscription: "111122223333".into(),
        resource_group: String::new(),
        port: Some(if engine == engine_ids::MYSQL { 3306 } else { 5432 }),
        user: Some("app".into()),
        region: Some("eu-central-1".into()),
        auth,
        saved_as: None,
        review: None,
        candidate_id: None,
    }
}

#[test]
fn discovered_rds_databases_save_with_verified_tls_and_no_secret() {
    let home = std::env::temp_dir().join(format!("culprit-aws-test-{}", std::process::id()));
    let ws = Workspace::open_in(&home, std::sync::Arc::new(culprit_portable_roster::builtin_roster()));

    let iam = ws.connections().add_discovered(&rds_row("shop-api", engine_ids::POSTGRES, AuthKind::AWS_IAM)).unwrap();
    assert_eq!((iam.auth, iam.has_secret, iam.port), (AuthKind::AWS_IAM, false, Some(5432)));
    let stored = ws.store.get("shop-api").unwrap();
    assert_eq!(stored.options.get("region").map(String::as_str), Some("eu-central-1"));
    assert_eq!(stored.options.get("sslmode").map(String::as_str), Some("verify-full"));

    let mut spec = stored.spec();
    #[cfg(feature = "auth-aws")]
    {
        ws.connections().materialize_certificates(&mut spec).unwrap();
        let ca = std::path::PathBuf::from(spec.option("sslrootcert").unwrap());
        assert!(std::fs::read_to_string(&ca).unwrap().contains("BEGIN CERTIFICATE"));
    }
    #[cfg(not(feature = "auth-aws"))]
    assert_eq!(ws.connections().materialize_certificates(&mut spec).unwrap_err().code, ErrorCode::Unsupported);

    let password = ws.connections().add_discovered(&rds_row("events", engine_ids::MYSQL, AuthKind::PASSWORD)).unwrap();
    assert_eq!((password.auth, password.has_secret, password.database.as_deref()), (AuthKind::PASSWORD, false, None));
    assert_eq!(ws.store.get("events").unwrap().options.get("ssl-mode").map(String::as_str), Some("VERIFY_IDENTITY"));

    let sqlserver = ws.connections().add_discovered(&rds_row("reports", engine_ids::MSSQL, AuthKind::AWS_IAM)).unwrap();
    assert_eq!(sqlserver.auth, AuthKind::PASSWORD, "RDS for SQL Server has no IAM database auth");

    assert_eq!(ws.connections().set_password("shop-api", &"x".into()).unwrap_err().code, ErrorCode::InvalidInput);

    let saved_mysql = ws
        .connections()
        .add(NewConnection {
            name: "explicit-mysql".into(),
            input: "mysql://app@db.example:3306/shop".into(),
            engine: Some(engine_ids::POSTGRES),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(
        saved_mysql.engine,
        engine_ids::MYSQL,
        "explicit URL scheme must win over a stale picker engine in add_connection"
    );
    let _ = std::fs::remove_dir_all(home);
}

#[test]
fn a_sqlite_file_is_named_after_itself_or_its_project() {
    let name = |path: &str| {
        parse_connection_for_roster(path, Some(engine_ids::SQLITE), false, fixture_roster()).unwrap().suggested_name
    };
    assert_eq!(name("/Users/me/code/shop/db/production.sqlite3"), "shop-production");
    assert_eq!(name("/Users/me/Downloads/Chinook.db"), "chinook");
    assert_eq!(name("~/code/blog/instance/app.db"), "blog-app");
    assert_eq!(name("~/app.db"), "app");
    assert_eq!(name("app.db"), "app");
}

#[tokio::test]
async fn cached_provider_reuses_quiescent_pool_until_secret_route_or_shutdown_changes() {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };
    struct CountingProvider {
        uncertain: Arc<AtomicBool>,
    }
    #[async_trait::async_trait]
    impl crate::ScanSource for CountingProvider {
        fn engine(&self) -> culprit_model::Engine {
            culprit_portable_roster::builtin_roster().require(&(engine_ids::MSSQL)).unwrap()
        }
        async fn probe(&self) -> Result<ServerInfo> {
            unreachable!()
        }
        async fn acquire(
            &self,
            _: &str,
            _: &culprit_model::snapshot_options::SnapshotOptions,
        ) -> Result<culprit_core::SnapshotAcquisition> {
            unreachable!()
        }
        fn source_shutdown(&self) -> culprit_protocol::SourceShutdown {
            if self.uncertain.load(Ordering::SeqCst) {
                culprit_protocol::SourceShutdown::Unconfirmed
            } else {
                culprit_protocol::SourceShutdown::Quiescent
            }
        }
    }

    impl crate::ProviderReads for CountingProvider {}

    #[async_trait::async_trait]
    impl crate::QuerySession for CountingProvider {
        async fn live(&self) -> Result<culprit_core::LiveState> {
            unreachable!()
        }
        async fn explain(
            &self,
            _: &str,
            _: culprit_model::interactive::ExplainMode,
        ) -> Result<culprit_portable_roster::BuiltinPlan> {
            unreachable!()
        }
        async fn run(&self, _: &str, _: usize) -> Result<culprit_model::interactive::ResultSet> {
            unreachable!()
        }
    }

    impl Provider for CountingProvider {}

    #[derive(Default)]
    struct RecordingSecrets {
        memory: crate::secrets::Memory,
        forgotten: std::sync::Mutex<Vec<String>>,
    }

    impl crate::secrets::SecretStore for RecordingSecrets {
        fn get(&self, account: &str) -> Result<Option<culprit_model::Secret>> {
            self.memory.get(account)
        }
        fn set(&self, account: &str, secret: &culprit_model::Secret) -> Result<()> {
            self.memory.set(account, secret)
        }
        fn delete(&self, account: &str) -> Result<()> {
            self.memory.delete(account)
        }
        fn forget(&self, account: &str) {
            self.forgotten.lock().unwrap().push(account.to_owned());
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let opened = Arc::new(AtomicUsize::new(0));
    let uncertain = Arc::new(AtomicBool::new(false));
    let opened_clone = opened.clone();
    let uncertain_clone = uncertain.clone();
    let registration = ProviderRegistration::new(
        engine_ids::MSSQL,
        Arc::new(move |_, _| {
            opened_clone.fetch_add(1, Ordering::SeqCst);
            Ok(Box::new(CountingProvider { uncertain: uncertain_clone.clone() }))
        }),
        crate::ProviderConstructionPolicy::DeferredNativeWork,
        vec![],
    )
    .unwrap();
    let secrets = Arc::new(RecordingSecrets::default());
    let ws = Workspace::open_in(dir.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()))
        .with_secrets(secrets.clone())
        .unwrap()
        .with_provider(engine_ids::MSSQL, registration)
        .unwrap();
    ws.connections()
        .add(NewConnection {
            name: "parcels-db".into(),
            input: "Server=tcp:parcels.database.windows.net,1433;Database=parcels;User ID=reader;Password=first".into(),
            engine: Some(engine_ids::MSSQL),
            ..Default::default()
        })
        .unwrap();

    let p1 = ws.connections().cached_provider("parcels-db").await.unwrap();
    let p2 = ws.connections().cached_provider("parcels-db").await.unwrap();
    assert_eq!(opened.load(Ordering::SeqCst), 1, "unchanged route and secret must reuse warm provider");
    assert!(Arc::ptr_eq(&p1, &p2));

    ws.connections().set_password("parcels-db", &"second".into()).unwrap();
    let p3 = ws.connections().cached_provider("parcels-db").await.unwrap();
    assert_eq!(opened.load(Ordering::SeqCst), 2, "rotated secret must open a new provider");
    assert!(!Arc::ptr_eq(&p2, &p3));

    uncertain.store(true, Ordering::SeqCst);
    let p4 = ws.connections().cached_provider("parcels-db").await.unwrap();
    assert_eq!(opened.load(Ordering::SeqCst), 3, "unconfirmed shutdown must never be reused");
    assert!(!Arc::ptr_eq(&p3, &p4));

    uncertain.store(false, Ordering::SeqCst);
    let connection = ws.connections();
    let admitted = connection.agent_route("parcels-db").unwrap();
    ws.connections().rename("parcels-db", "previous-owner").unwrap();
    ws.connections()
        .add(NewConnection {
            name: "parcels-db".into(),
            input: "Server=replacement,1433;Database=parcels;User ID=reader;Password=third".into(),
            engine: Some(engine_ids::MSSQL),
            ..Default::default()
        })
        .unwrap();
    let replacement = connection.cached_provider("parcels-db").await.unwrap();
    secrets.forgotten.lock().unwrap().clear();
    let refusal: Result<()> = Err(Error::new(ErrorCode::AuthFailed, "fixture credentials rejected"));
    let error = connection.forget_rejected(&admitted, refusal).unwrap_err();
    assert_eq!(error.code, ErrorCode::AuthFailed);
    assert_eq!(secrets.forgotten.lock().unwrap().as_slice(), [admitted.stored.password_account.as_deref().unwrap()]);
    assert!(Arc::ptr_eq(&replacement, &connection.cached_provider("parcels-db").await.unwrap()));
}

impl Connections<'_> {
    pub(crate) async fn cached_provider(&self, name: &str) -> Result<std::sync::Arc<dyn Provider>> {
        let route = self.saved_route(name)?;
        let spec = self.spec_at_route(&route).await?;
        self.open_or_reuse_provider(name, &route.revision, &spec, None)
    }

    /// Validate the same immutable saved metadata that will supply authentication and native construction.
    #[cfg(feature = "collector")]
    pub(crate) async fn provider_admitted(
        &self,
        name: &str,
        admission: &culprit_native_collector::collector::fleet::FleetSourceAdmission<'_>,
    ) -> Result<std::sync::Arc<dyn Provider>> {
        admission.start.window()?.check_start()?;
        let route = self.saved_route(name)?.for_collection();
        self.provider_admitted_on(&route, admission, &culprit_portable_roster::builtin_roster()).await
    }
}

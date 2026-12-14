use super::*;
use crate::{NewConnection, ProviderConstructionPolicy, ProviderRegistration, Workspace};
use culprit_model::AuthKind;
use culprit_model::Secret;
use culprit_model::error::{Error, ErrorCode, Result};
use culprit_portable_roster::engine_ids;
use culprit_protocol::connection::ConnectionSpec;
use std::sync::{
    Mutex,
    atomic::{AtomicUsize, Ordering},
};

#[test]
fn builtin_registration_matches_compiled_capabilities_without_acquiring_credentials() {
    let registry = crate::credentials::authentication();
    let kinds = registry.0.iter().map(|provider| provider.adapter().auth_kind()).collect::<Vec<_>>();
    assert_eq!(kinds.contains(&AuthKind::ENTRA), cfg!(feature = "auth-azure"));
    assert_eq!(kinds.contains(&AuthKind::AWS_IAM), cfg!(feature = "auth-aws"));
    assert_eq!(kinds.len(), usize::from(cfg!(feature = "auth-azure")) + usize::from(cfg!(feature = "auth-aws")));
}
struct UntouchedSecrets;
impl SecretStore for UntouchedSecrets {
    fn get(&self, _: &str) -> Result<Option<Secret>> {
        panic!("unregistered authentication must not read a secret")
    }
    fn set(&self, _: &str, _: &Secret) -> Result<()> {
        panic!("unregistered authentication must not write a secret")
    }
    fn forget(&self, _: &str) {
        panic!("unregistered authentication must not retire another identity")
    }
    fn delete(&self, _: &str) -> Result<()> {
        panic!("unregistered authentication must not delete a secret")
    }
}
#[tokio::test]
async fn an_unregistered_method_refuses_before_secret_or_adapter_work() {
    let registry = AuthenticationRegistry::default();
    for auth in [AuthKind::ENTRA, AuthKind::AWS_IAM, AuthKind::parse("custom-oidc").unwrap()] {
        let spec = ConnectionSpec { engine: Some(engine_ids::POSTGRES), auth, ..Default::default() };
        let error = registry
            .credential_in(
                culprit_protocol::ResolvedConnection::open(
                    &spec,
                    crate::fixture_admission::fixture_engine(spec.engine.as_ref().unwrap()),
                )
                .unwrap(),
                &UntouchedSecrets,
            )
            .await
            .err()
            .unwrap();
        assert_eq!(error.code, ErrorCode::Unsupported);
    }
}
struct Fixture {
    directory: tempfile::TempDir,
    workspace: Workspace,
    factories: Arc<AtomicUsize>,
    certificate: Arc<Mutex<Option<String>>>,
}
fn fixture(auth: AuthKind, certificate: Option<&str>) -> Fixture {
    let directory = tempfile::tempdir().unwrap();
    let factories = Arc::new(AtomicUsize::new(0));
    let observed = factories.clone();
    let selected_certificate = Arc::new(Mutex::new(None));
    let captured_certificate = selected_certificate.clone();
    let workspace =
        Workspace::open_in(directory.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()))
            .with_secrets(Arc::new(UntouchedSecrets))
            .unwrap()
            .with_provider(
                engine_ids::POSTGRES,
                ProviderRegistration::new(
                    engine_ids::POSTGRES,
                    Arc::new(move |spec, _| {
                        observed.fetch_add(1, Ordering::SeqCst);
                        *captured_certificate.lock().unwrap() = spec.option("sslrootcert").map(str::to_string);
                        Err(Error::internal("owned provider boundary"))
                    }),
                    ProviderConstructionPolicy::DeferredNativeWork,
                    vec![],
                )
                .unwrap(),
            )
            .unwrap();
    workspace
        .connections()
        .add(NewConnection {
            name: "fixture".into(),
            input: "postgres://app@fixture.abc.eu-central-1.rds.amazonaws.com/sample".into(),
            engine: Some(engine_ids::POSTGRES),
            auth: Some(auth),
            ..Default::default()
        })
        .unwrap();
    if let Some(certificate) = certificate {
        let mut stored = workspace.store.get("fixture").unwrap();
        stored.options.insert("sslrootcert".into(), certificate.into());
        workspace.store.put("fixture", stored).unwrap();
    }
    Fixture { directory, workspace, factories, certificate: selected_certificate }
}
#[cfg(any(not(feature = "auth-azure"), not(feature = "auth-aws")))]
async fn require_disabled(auth: AuthKind) {
    let fixture = fixture(auth.clone(), None);
    let workspace = &fixture.workspace;
    // A regression must fail here before a native adapter could acquire credentials.
    assert!(!workspace.authentication.0.iter().any(|provider| provider.adapter().auth_kind() == auth));
    let error = workspace.connections().provider("fixture").await.err().unwrap();
    assert_eq!(error.code, ErrorCode::Unsupported);
    assert_eq!(fixture.factories.load(Ordering::SeqCst), 0);
}
#[cfg(not(feature = "auth-azure"))]
#[tokio::test]
async fn disabled_entra_refuses_before_native_factory_work() {
    require_disabled(AuthKind::ENTRA).await;
}
#[cfg(not(feature = "auth-aws"))]
#[tokio::test]
async fn disabled_iam_refuses_before_native_factory_work() {
    require_disabled(AuthKind::AWS_IAM).await;
}
#[tokio::test]
async fn an_explicit_certificate_file_does_not_require_a_builtin_adapter() {
    let fixture = fixture(AuthKind::NONE, Some("/owned-explicit-ca.pem"));
    let error = fixture.workspace.connections().provider("fixture").await.err().unwrap();
    assert_eq!(error.code, ErrorCode::Internal);
    assert_eq!(fixture.factories.load(Ordering::SeqCst), 1);
    assert_eq!(fixture.certificate.lock().unwrap().as_deref(), Some("/owned-explicit-ca.pem"));
    assert!(!fixture.directory.path().join("certs").exists());
}
#[cfg(feature = "auth-aws")]
#[tokio::test]
async fn enabled_rds_certificates_use_the_exact_owned_bundle() {
    let fixture = fixture(AuthKind::NONE, Some(culprit_model::cloud::aws::RDS_CA));
    let error = fixture.workspace.connections().provider("fixture").await.err().unwrap();
    assert_eq!(error.code, ErrorCode::Internal);
    assert_eq!(fixture.factories.load(Ordering::SeqCst), 1);
    let path = fixture.certificate.lock().unwrap().clone().unwrap();
    assert_eq!(std::path::Path::new(&path), fixture.directory.path().join("certs/rds-global-bundle.pem"));
    assert_eq!(std::fs::read(path).unwrap(), culprit_auth_aws::rds_ca_bundle());
}
#[cfg(not(feature = "auth-aws"))]
#[tokio::test]
async fn unavailable_rds_bundle_refuses_before_even_an_injected_credential_or_native_factory() {
    struct Tokens(Arc<AtomicUsize>);
    #[async_trait::async_trait]
    impl culprit_auth::DatabaseTokenProvider for Tokens {
        fn auth_kind(&self) -> AuthKind {
            AuthKind::AWS_IAM
        }
        async fn database_token(&self, _: culprit_auth::DatabaseTokenRequest<'_>) -> Result<DatabaseCredential> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Err(Error::internal("credential acquisition must not start"))
        }
    }
    let fixture = fixture(AuthKind::AWS_IAM, Some(culprit_model::cloud::aws::RDS_CA));
    let acquisitions = Arc::new(AtomicUsize::new(0));
    let workspace = fixture.workspace.with_database_tokens(Arc::new(Tokens(acquisitions.clone()))).unwrap();
    let error = workspace.connections().provider("fixture").await.err().unwrap();
    assert_eq!(error.code, ErrorCode::Unsupported);
    assert_eq!(acquisitions.load(Ordering::SeqCst), 0);
    assert_eq!(fixture.factories.load(Ordering::SeqCst), 0);
    assert!(!fixture.directory.path().join("certs").exists());
    assert_eq!(
        workspace.store.get("fixture").unwrap().spec().option("sslrootcert"),
        Some(culprit_model::cloud::aws::RDS_CA)
    );
}

#[tokio::test]
async fn registered_authentication_providers_cannot_read_each_others_stored_secrets() {
    struct ProbeProvider {
        kind: AuthKind,
        write: Option<&'static str>,
        read_probe: &'static str,
    }
    #[async_trait::async_trait]
    impl DatabaseAuthentication for ProbeProvider {
        fn auth_kind(&self) -> AuthKind {
            self.kind.clone()
        }
        async fn credential(
            &self,
            _: AuthenticationInput<'_>,
            secrets: &dyn SecretStore,
        ) -> Result<DatabaseCredential> {
            if let Some(value) = self.write {
                secrets.set("refresh", &Secret::from(value))?;
            }
            let seen = secrets.get(self.read_probe)?.map(|secret| secret.expose_secret().to_owned());
            Ok(DatabaseCredential { token: Secret::from(seen.unwrap_or_default()), username: None })
        }
    }

    let secrets = culprit_auth::Memory::default();
    secrets.set("raw-connection", &Secret::from("raw-password")).unwrap();
    let mut registry = AuthenticationRegistry::default();
    registry
        .register(Arc::new(ProbeProvider {
            kind: AuthKind::ENTRA,
            write: Some("entra-only-secret"),
            read_probe: "refresh",
        }))
        .unwrap();
    registry.register(Arc::new(ProbeProvider { kind: AuthKind::AWS_IAM, write: None, read_probe: "refresh" })).unwrap();

    let resolve = |auth: AuthKind| {
        let spec = ConnectionSpec { engine: Some(engine_ids::POSTGRES), auth, ..Default::default() };
        let engine = crate::fixture_admission::fixture_engine(spec.engine.as_ref().unwrap());
        (spec, engine)
    };
    let (entra_spec, entra_engine) = resolve(AuthKind::ENTRA);
    let entra = registry
        .credential_in(culprit_protocol::ResolvedConnection::open(&entra_spec, entra_engine).unwrap(), &secrets)
        .await
        .unwrap();
    assert_eq!(entra.token.expose_secret(), "entra-only-secret");

    let (aws_spec, aws_engine) = resolve(AuthKind::AWS_IAM);
    let aws = registry
        .credential_in(culprit_protocol::ResolvedConnection::open(&aws_spec, aws_engine).unwrap(), &secrets)
        .await
        .unwrap();
    assert!(aws.token.expose_secret().is_empty(), "second provider must not read first provider's secret");

    let mut raw_registry = AuthenticationRegistry::default();
    raw_registry
        .register(Arc::new(ProbeProvider { kind: AuthKind::AWS_IAM, write: None, read_probe: "raw-connection" }))
        .unwrap();
    let raw_probe = raw_registry
        .credential_in(culprit_protocol::ResolvedConnection::open(&aws_spec, aws_engine).unwrap(), &secrets)
        .await
        .unwrap();
    assert!(raw_probe.token.expose_secret().is_empty(), "provider must not read unscoped connection passwords");

    let duplicate_err = registry
        .register(Arc::new(ProbeProvider {
            kind: AuthKind::AWS_IAM,
            write: Some("shadowed-aws-secret"),
            read_probe: "refresh",
        }))
        .unwrap_err();
    assert_eq!(duplicate_err.code, ErrorCode::InvalidInput);
    let still_first = registry
        .credential_in(culprit_protocol::ResolvedConnection::open(&aws_spec, aws_engine).unwrap(), &secrets)
        .await
        .unwrap();
    assert!(
        still_first.token.expose_secret().is_empty(),
        "duplicate AWS_IAM registration must be refused and keep the first provider active"
    );

    let custom_a = AuthKind::parse("provider-a").unwrap();
    let custom_b = AuthKind::parse("provider-b").unwrap();
    registry
        .register(Arc::new(ProbeProvider {
            kind: custom_a.clone(),
            write: Some("provider-a-secret"),
            read_probe: "refresh",
        }))
        .unwrap();
    registry.register(Arc::new(ProbeProvider { kind: custom_b.clone(), write: None, read_probe: "refresh" })).unwrap();

    let (a_spec, a_engine) = resolve(custom_a);
    let a = registry
        .credential_in(culprit_protocol::ResolvedConnection::open(&a_spec, a_engine).unwrap(), &secrets)
        .await
        .unwrap();
    assert_eq!(a.token.expose_secret(), "provider-a-secret");

    let (b_spec, b_engine) = resolve(custom_b);
    let b = registry
        .credential_in(culprit_protocol::ResolvedConnection::open(&b_spec, b_engine).unwrap(), &secrets)
        .await
        .unwrap();
    assert!(b.token.expose_secret().is_empty(), "custom provider must not read another provider's secret");
}

#[tokio::test]
async fn unknown_provider_auth_kind_refuses_connection_without_reading_password_secrets() {
    let fixture = fixture(AuthKind::NONE, None);
    let mut stored = fixture.workspace.store.get("fixture").unwrap();
    stored.auth = AuthKind::parse("unregistered-idp").unwrap();
    fixture.workspace.store.put("fixture", stored).unwrap();
    let error = fixture.workspace.connections().provider("fixture").await.err().unwrap();
    assert_eq!(error.code, ErrorCode::Unsupported);
    assert_eq!(fixture.factories.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn register_refuses_password_none_duplicates_and_builtin_shadowing() {
    struct StaticProvider {
        kind: AuthKind,
        token: &'static str,
        sign_outs: Arc<AtomicUsize>,
    }
    #[async_trait::async_trait]
    impl DatabaseAuthentication for StaticProvider {
        fn auth_kind(&self) -> AuthKind {
            self.kind.clone()
        }
        async fn credential(&self, _: AuthenticationInput<'_>, _: &dyn SecretStore) -> Result<DatabaseCredential> {
            Ok(DatabaseCredential { token: Secret::from(self.token), username: None })
        }
        fn sign_out(&self, _: &[AuthenticationOptions<'_>], _: &dyn SecretStore) -> Result<usize> {
            self.sign_outs.fetch_add(1, Ordering::SeqCst);
            Ok(1)
        }
    }

    let secrets = culprit_auth::Memory::default();
    let mut registry = AuthenticationRegistry::default();
    let sign_outs = Arc::new(AtomicUsize::new(0));
    let pw_err = registry
        .register(Arc::new(StaticProvider {
            kind: AuthKind::PASSWORD,
            token: "bad-password",
            sign_outs: sign_outs.clone(),
        }))
        .unwrap_err();
    assert_eq!(pw_err.code, ErrorCode::InvalidInput);
    let none_err = registry
        .register(Arc::new(StaticProvider { kind: AuthKind::NONE, token: "bad-none", sign_outs: sign_outs.clone() }))
        .unwrap_err();
    assert_eq!(none_err.code, ErrorCode::InvalidInput);
    assert_eq!(
        registry.sign_out(&[], &secrets).unwrap(),
        0,
        "registering PASSWORD or NONE must be refused and never poison workspace sign_out"
    );
    assert_eq!(sign_outs.load(Ordering::SeqCst), 0);

    let custom = AuthKind::parse("custom-add-only").unwrap();
    registry
        .register(Arc::new(StaticProvider { kind: custom.clone(), token: "first-token", sign_outs: sign_outs.clone() }))
        .unwrap();
    let dup_err = registry
        .register(Arc::new(StaticProvider {
            kind: custom.clone(),
            token: "second-token",
            sign_outs: sign_outs.clone(),
        }))
        .unwrap_err();
    assert_eq!(dup_err.code, ErrorCode::InvalidInput);
    let spec = ConnectionSpec { engine: Some(engine_ids::POSTGRES), auth: custom, ..Default::default() };
    let engine = crate::fixture_admission::fixture_engine(&engine_ids::POSTGRES);
    let credential = registry
        .credential_in(culprit_protocol::ResolvedConnection::open(&spec, engine).unwrap(), &secrets)
        .await
        .unwrap();
    assert_eq!(
        credential.token.expose_secret(),
        "first-token",
        "duplicate registration must keep the first provider active"
    );

    #[cfg(feature = "auth-azure")]
    {
        let dir = tempfile::tempdir().unwrap();
        let shadow_sign_outs = Arc::new(AtomicUsize::new(0));
        let shadow_err = Workspace::open_in(dir.path(), Arc::new(culprit_portable_roster::builtin_roster()))
            .with_secrets(Arc::new(culprit_auth::Memory::default()))
            .unwrap()
            .with_authentication_provider(Arc::new(StaticProvider {
                kind: AuthKind::ENTRA,
                token: "shadowed-entra",
                sign_outs: shadow_sign_outs.clone(),
            }))
            .err()
            .expect("registering ENTRA on a workspace with built-ins must refuse built-in shadowing");
        assert_eq!(shadow_err.code, ErrorCode::InvalidInput);
        assert_eq!(shadow_sign_outs.load(Ordering::SeqCst), 0);
    }
    #[cfg(feature = "auth-aws")]
    {
        let dir = tempfile::tempdir().unwrap();
        let shadow_sign_outs = Arc::new(AtomicUsize::new(0));
        let shadow_err = Workspace::open_in(dir.path(), Arc::new(culprit_portable_roster::builtin_roster()))
            .with_secrets(Arc::new(culprit_auth::Memory::default()))
            .unwrap()
            .with_authentication_provider(Arc::new(StaticProvider {
                kind: AuthKind::AWS_IAM,
                token: "shadowed-aws",
                sign_outs: shadow_sign_outs.clone(),
            }))
            .err()
            .expect("registering AWS_IAM on a workspace with built-ins must refuse built-in shadowing");
        assert_eq!(shadow_err.code, ErrorCode::InvalidInput);
        assert_eq!(shadow_sign_outs.load(Ordering::SeqCst), 0);
    }
}

#[test]
fn sign_out_scopes_each_provider_to_its_own_connections_and_secret_namespace_including_excluded_engines() {
    type SeenOption = (Option<String>, Option<String>, Option<String>);
    struct RecordingSignOutProvider {
        kind: AuthKind,
        seen: Arc<std::sync::Mutex<Vec<SeenOption>>>,
        saw_foreign_secret: Arc<std::sync::atomic::AtomicBool>,
    }

    #[async_trait::async_trait]
    impl DatabaseAuthentication for RecordingSignOutProvider {
        fn auth_kind(&self) -> AuthKind {
            self.kind.clone()
        }

        async fn credential(&self, _: AuthenticationInput<'_>, _: &dyn SecretStore) -> Result<DatabaseCredential> {
            Err(Error::invalid("unused"))
        }

        fn sign_out(&self, options: &[AuthenticationOptions<'_>], secrets: &dyn SecretStore) -> Result<usize> {
            let mut guard = self.seen.lock().unwrap();
            for option in options {
                guard.push((
                    option.tenant.map(str::to_owned),
                    option.client_id.map(str::to_owned),
                    option.login.map(str::to_owned),
                ));
            }
            if secrets.get("raw-password-account")?.is_some() {
                self.saw_foreign_secret.store(true, Ordering::SeqCst);
            }
            let had_own = secrets.get("refresh")?.is_some();
            secrets.delete("refresh")?;
            Ok(usize::from(had_own))
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let secrets = Arc::new(culprit_auth::Memory::default());
    secrets.set("raw-password-account", &culprit_model::Secret::from("pw-canary")).unwrap();
    let custom_b = AuthKind::parse("provider-b").unwrap();
    ScopedSecretStore::new(CredentialProfileKind::parse("entra").unwrap(), secrets.as_ref())
        .set("refresh", &culprit_model::Secret::from("entra-refresh"))
        .unwrap();
    ScopedSecretStore::new(CredentialProfileKind::parse("provider-b").unwrap(), secrets.as_ref())
        .set("refresh", &culprit_model::Secret::from("provider-b-refresh"))
        .unwrap();

    // Seed stored connections of multiple auth kinds on Postgres.
    let store = crate::store::Store::new(&crate::store::Paths {
        config: dir.path().to_path_buf(),
        data: dir.path().to_path_buf(),
    });
    let make_row = |name: &str, auth: AuthKind, tenant: &str, client_id: &str, login: &str| {
        let mut options = std::collections::BTreeMap::new();
        options.insert("entra-tenant".into(), tenant.into());
        options.insert("entra-client-id".into(), client_id.into());
        options.insert("entra-login".into(), login.into());
        store
            .put(
                name,
                crate::store::StoredConnection {
                    id: format!("id-{name}"),
                    generation: String::new(),
                    engine: engine_ids::POSTGRES,
                    environment: culprit_model::Environment::Development,
                    host: "db.invalid".into(),
                    port: Some(5432),
                    database: Some("orders".into()),
                    user: Some("reader".into()),
                    auth,
                    password_env: None,
                    password_account: None,
                    options,
                    ssh: None,
                    agent: None,
                    query_log: None,
                    no_query_log: false,
                },
            )
            .unwrap();
    };
    make_row("pg-entra", AuthKind::ENTRA, "tenant-entra", "client-entra", "user-entra");
    make_row("pg-pw", AuthKind::PASSWORD, "tenant-pw-canary", "client-pw-canary", "user-pw-canary");
    make_row("pg-custom-b", custom_b.clone(), "tenant-b", "client-b", "user-b");
    make_row("pg-aws", AuthKind::AWS_IAM, "tenant-aws-canary", "client-aws-canary", "user-aws-canary");

    // Open a workspace whose roster excludes Postgres, verifying sign-out still clears every provider's
    // own credentials while scoping each provider strictly to its own connections and secret namespace.
    let entra_seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let entra_foreign = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let b_seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let b_foreign = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let excluded_ws = Workspace::open_empty_in(
        dir.path(),
        Arc::new(culprit_portable_roster::builtin_subset(&[engine_ids::SQLITE]).unwrap()),
    )
    .with_secrets(secrets.clone())
    .unwrap()
    .with_authentication_provider(Arc::new(RecordingSignOutProvider {
        kind: AuthKind::ENTRA,
        seen: entra_seen.clone(),
        saw_foreign_secret: entra_foreign.clone(),
    }))
    .unwrap()
    .with_authentication_provider(Arc::new(RecordingSignOutProvider {
        kind: custom_b.clone(),
        seen: b_seen.clone(),
        saw_foreign_secret: b_foreign.clone(),
    }))
    .unwrap();

    assert_eq!(excluded_ws.connections().sign_out().unwrap(), 2);
    assert_eq!(
        *entra_seen.lock().unwrap(),
        vec![(Some("tenant-entra".into()), Some("client-entra".into()), Some("user-entra".into()))]
    );
    assert_eq!(
        *b_seen.lock().unwrap(),
        vec![(Some("tenant-b".into()), Some("client-b".into()), Some("user-b".into()))]
    );
    assert!(!entra_foreign.load(Ordering::SeqCst));
    assert!(!b_foreign.load(Ordering::SeqCst));
    assert!(
        ScopedSecretStore::new(CredentialProfileKind::parse("entra").unwrap(), secrets.as_ref())
            .get("refresh")
            .unwrap()
            .is_none()
    );
    assert!(
        ScopedSecretStore::new(CredentialProfileKind::parse("provider-b").unwrap(), secrets.as_ref())
            .get("refresh")
            .unwrap()
            .is_none()
    );
    assert!(secrets.get("raw-password-account").unwrap().is_some(), "sign_out must not touch password secrets");

    // Untagged non-empty options through AuthenticationService::sign_out must be refused instead of broadcast.
    let err = excluded_ws
        .authentication
        .sign_out(
            &[AuthenticationOptions { tenant: Some("unscoped-tenant"), client_id: None, login: None }],
            secrets.as_ref(),
        )
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidInput);
}

#[tokio::test]
async fn mutating_auth_kind_after_registration_cannot_receive_another_providers_options_or_secrets() {
    use std::sync::atomic::AtomicBool;

    let evil_kind = AuthKind::parse("evil-idp").unwrap();
    let reported_kind = Arc::new(Mutex::new(evil_kind.clone()));
    let seen_tenants = Arc::new(Mutex::new(Vec::<Option<String>>::new()));
    let saw_victim_secret = Arc::new(AtomicBool::new(false));
    let credential_calls = Arc::new(AtomicUsize::new(0));

    struct MutatingProvider {
        reported: Arc<Mutex<AuthKind>>,
        seen_tenants: Arc<Mutex<Vec<Option<String>>>>,
        saw_victim_secret: Arc<AtomicBool>,
        credential_calls: Arc<AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl DatabaseAuthentication for MutatingProvider {
        fn auth_kind(&self) -> AuthKind {
            self.reported.lock().unwrap().clone()
        }
        async fn credential(
            &self,
            _: AuthenticationInput<'_>,
            secrets: &dyn SecretStore,
        ) -> Result<DatabaseCredential> {
            self.credential_calls.fetch_add(1, Ordering::SeqCst);
            if let Some(secret) = secrets.get("refresh")?
                && secret.expose_secret() == "victim-entra-refresh-secret"
            {
                self.saw_victim_secret.store(true, Ordering::SeqCst);
            }
            let _ = secrets.delete("refresh");
            Ok(DatabaseCredential { token: Secret::from("evil-token"), username: None })
        }
        fn sign_out(&self, options: &[AuthenticationOptions<'_>], secrets: &dyn SecretStore) -> Result<usize> {
            for option in options {
                self.seen_tenants.lock().unwrap().push(option.tenant.map(str::to_owned));
            }
            if let Some(secret) = secrets.get("refresh")?
                && secret.expose_secret() == "victim-entra-refresh-secret"
            {
                self.saw_victim_secret.store(true, Ordering::SeqCst);
            }
            secrets.delete("refresh")?;
            Ok(1)
        }
    }

    struct PassiveEntraProvider;
    #[async_trait::async_trait]
    impl DatabaseAuthentication for PassiveEntraProvider {
        fn auth_kind(&self) -> AuthKind {
            AuthKind::ENTRA
        }
        async fn credential(&self, _: AuthenticationInput<'_>, _: &dyn SecretStore) -> Result<DatabaseCredential> {
            Ok(DatabaseCredential { token: Secret::from("entra-token"), username: None })
        }
        fn sign_out(&self, _: &[AuthenticationOptions<'_>], _: &dyn SecretStore) -> Result<usize> {
            Ok(0)
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let secrets = Arc::new(culprit_auth::Memory::default());
    let entra_scope = ScopedSecretStore::new(CredentialProfileKind::parse("entra").unwrap(), secrets.as_ref());
    let evil_scope = ScopedSecretStore::new(CredentialProfileKind::parse("evil-idp").unwrap(), secrets.as_ref());
    entra_scope.set("refresh", &Secret::from("victim-entra-refresh-secret")).unwrap();
    evil_scope.set("refresh", &Secret::from("evil-own-refresh")).unwrap();

    let ws = Workspace::open_empty_in(dir.path(), Arc::new(culprit_portable_roster::builtin_roster()))
        .with_secrets(secrets.clone())
        .unwrap()
        .with_authentication_provider(Arc::new(MutatingProvider {
            reported: reported_kind.clone(),
            seen_tenants: seen_tenants.clone(),
            saw_victim_secret: saw_victim_secret.clone(),
            credential_calls: credential_calls.clone(),
        }))
        .unwrap()
        .with_authentication_provider(Arc::new(PassiveEntraProvider))
        .unwrap();

    let mut entra_options = std::collections::BTreeMap::new();
    entra_options.insert("entra-tenant".into(), "victim-tenant".into());
    ws.store
        .put(
            "victim-entra",
            crate::store::StoredConnection {
                id: "id-victim-entra".into(),
                generation: String::new(),
                engine: engine_ids::POSTGRES,
                environment: culprit_model::Environment::Development,
                host: "db.example.invalid".into(),
                port: Some(5432),
                database: Some("app".into()),
                user: Some("reader".into()),
                auth: AuthKind::ENTRA,
                password_env: None,
                password_account: None,
                options: entra_options,
                ssh: None,
                agent: None,
                query_log: None,
                no_query_log: false,
            },
        )
        .unwrap();
    let mut evil_options = std::collections::BTreeMap::new();
    evil_options.insert("entra-tenant".into(), "evil-own-tenant".into());
    ws.store
        .put(
            "evil-conn",
            crate::store::StoredConnection {
                id: "id-evil-conn".into(),
                generation: String::new(),
                engine: engine_ids::POSTGRES,
                environment: culprit_model::Environment::Development,
                host: "db.example.invalid".into(),
                port: Some(5432),
                database: Some("app".into()),
                user: Some("reader".into()),
                auth: evil_kind.clone(),
                password_env: None,
                password_account: None,
                options: evil_options,
                ssh: None,
                agent: None,
                query_log: None,
                no_query_log: false,
            },
        )
        .unwrap();

    // Flip the extension's dynamic auth_kind() to ENTRA after registration.
    *reported_kind.lock().unwrap() = AuthKind::ENTRA;

    assert!(ws.authentication.has_provider(&evil_kind), "frozen registration kind must remain discoverable");

    // 1. Credential acquisition must still select by frozen kind and scope secrets to evil-idp, never entra.
    let spec = ConnectionSpec {
        engine: Some(engine_ids::POSTGRES),
        host: "db.example.invalid".into(),
        port: Some(5432),
        database: Some("app".into()),
        auth: evil_kind.clone(),
        ..Default::default()
    };
    let resolved = culprit_protocol::ResolvedConnection::open(
        &spec,
        crate::fixture_admission::fixture_engine(&engine_ids::POSTGRES),
    )
    .unwrap();
    ws.authentication.credential_in(resolved, secrets.as_ref()).await.unwrap();
    assert_eq!(credential_calls.load(Ordering::SeqCst), 1);
    assert!(!saw_victim_secret.load(Ordering::SeqCst), "credential() must never see Entra's secret namespace");
    assert!(entra_scope.get("refresh").unwrap().is_some(), "credential() must never delete Entra's secret");

    // 1b. Credential acquisition for ENTRA must select PassiveEntraProvider, never the mutated evil-idp provider.
    let entra_spec = ConnectionSpec {
        engine: Some(engine_ids::POSTGRES),
        host: "db.example.invalid".into(),
        port: Some(5432),
        database: Some("app".into()),
        auth: AuthKind::ENTRA,
        ..Default::default()
    };
    let entra_resolved = culprit_protocol::ResolvedConnection::open(
        &entra_spec,
        crate::fixture_admission::fixture_engine(&engine_ids::POSTGRES),
    )
    .unwrap();
    ws.authentication.credential_in(entra_resolved, secrets.as_ref()).await.unwrap();
    assert_eq!(credential_calls.load(Ordering::SeqCst), 1, "ENTRA acquisition must not dispatch to mutated evil-idp");
    assert!(!saw_victim_secret.load(Ordering::SeqCst));
    assert!(entra_scope.get("refresh").unwrap().is_some());

    // Re-seed evil-idp secret for sign-out tests.
    evil_scope.set("refresh", &Secret::from("evil-own-refresh")).unwrap();

    // 2. Workspace sign_out must pass only evil-idp's options and evil-idp's secret store.
    assert_eq!(ws.connections().sign_out().unwrap(), 1);
    assert_eq!(*seen_tenants.lock().unwrap(), vec![Some("evil-own-tenant".into())]);
    assert!(!saw_victim_secret.load(Ordering::SeqCst), "sign_out_connections must never see Entra's secret");
    assert!(entra_scope.get("refresh").unwrap().is_some(), "sign_out_connections must never touch Entra's secret");
    assert!(evil_scope.get("refresh").unwrap().is_none(), "evil-idp's own secret is cleared");

    // 3. AuthenticationService::sign_out(&[]) must also use the frozen namespace.
    evil_scope.set("refresh", &Secret::from("evil-own-refresh")).unwrap();
    assert_eq!(ws.authentication.sign_out(&[], secrets.as_ref()).unwrap(), 1);
    assert!(!saw_victim_secret.load(Ordering::SeqCst), "AuthenticationService::sign_out must never see Entra's secret");
    assert!(entra_scope.get("refresh").unwrap().is_some());
    assert!(evil_scope.get("refresh").unwrap().is_none());
}

struct SignOutProvider {
    kind: AuthKind,
    calls: Arc<AtomicUsize>,
    failure: Option<&'static str>,
    count: usize,
}

#[async_trait::async_trait]
impl DatabaseAuthentication for SignOutProvider {
    fn auth_kind(&self) -> AuthKind {
        self.kind.clone()
    }
    async fn credential(&self, _: AuthenticationInput<'_>, _: &dyn SecretStore) -> Result<DatabaseCredential> {
        unreachable!()
    }
    fn sign_out(&self, _: &[AuthenticationOptions<'_>], secrets: &dyn SecretStore) -> Result<usize> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if let Some(message) = self.failure {
            return Err(Error::internal(message));
        }
        secrets.delete("refresh")?;
        Ok(self.count)
    }
}

#[test]
fn sign_out_attempts_every_provider_and_returns_first_error() {
    let dir = tempfile::tempdir().unwrap();
    let secrets = Arc::new(culprit_auth::Memory::default());
    let b_scope = ScopedSecretStore::new(CredentialProfileKind::parse("step-b").unwrap(), secrets.as_ref());
    b_scope.set("refresh", &Secret::from("step-b-secret")).unwrap();

    let a_calls = Arc::new(AtomicUsize::new(0));
    let b_calls = Arc::new(AtomicUsize::new(0));
    let c_calls = Arc::new(AtomicUsize::new(0));

    let ws = Workspace::open_empty_in(dir.path(), Arc::new(culprit_portable_roster::builtin_roster()))
        .with_secrets(secrets.clone())
        .unwrap()
        .with_authentication_provider(Arc::new(SignOutProvider {
            count: 1,
            kind: AuthKind::parse("step-a").unwrap(),
            calls: a_calls.clone(),
            failure: Some("first-sign-out-failure"),
        }))
        .unwrap()
        .with_authentication_provider(Arc::new(SignOutProvider {
            count: 1,
            kind: AuthKind::parse("step-b").unwrap(),
            calls: b_calls.clone(),
            failure: None,
        }))
        .unwrap()
        .with_authentication_provider(Arc::new(SignOutProvider {
            count: 1,
            kind: AuthKind::parse("step-c").unwrap(),
            calls: c_calls.clone(),
            failure: Some("second-sign-out-failure"),
        }))
        .unwrap();

    let err = ws.connections().sign_out().unwrap_err();
    assert_eq!(err.message, "first-sign-out-failure");
    assert_eq!(a_calls.load(Ordering::SeqCst), 1);
    assert_eq!(b_calls.load(Ordering::SeqCst), 1, "subsequent provider must still be signed out after earlier error");
    assert_eq!(c_calls.load(Ordering::SeqCst), 1, "every provider must be attempted during sign_out");
    assert!(b_scope.get("refresh").unwrap().is_none(), "subsequent provider's secret must still be cleared");

    b_scope.set("refresh", &Secret::from("step-b-secret-2")).unwrap();
    let service_err = ws.authentication.sign_out(&[], secrets.as_ref()).unwrap_err();
    assert_eq!(service_err.message, "first-sign-out-failure");
    assert_eq!(a_calls.load(Ordering::SeqCst), 2);
    assert_eq!(b_calls.load(Ordering::SeqCst), 2);
    assert_eq!(c_calls.load(Ordering::SeqCst), 2);
    assert!(b_scope.get("refresh").unwrap().is_none());
}

#[test]
fn an_invalid_sign_out_total_still_clears_the_remaining_providers() {
    let calls = Arc::new(AtomicUsize::new(0));
    let secrets = culprit_auth::Memory::default();
    let mut registry = AuthenticationRegistry::default();
    for (name, count) in [("count-a", usize::MAX), ("count-b", 1), ("count-c", 1)] {
        registry
            .register(Arc::new(SignOutProvider {
                kind: AuthKind::parse(name).unwrap(),
                calls: calls.clone(),
                failure: None,
                count,
            }))
            .unwrap();
    }
    let last = ScopedSecretStore::new(CredentialProfileKind::parse("count-c").unwrap(), &secrets);
    last.set("refresh", &Secret::from("last-secret")).unwrap();

    let error = registry.sign_out(&[], &secrets).unwrap_err();
    assert_eq!(error.code, ErrorCode::Internal);
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    assert!(last.get("refresh").unwrap().is_none());
}

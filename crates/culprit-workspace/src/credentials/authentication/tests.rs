use super::*;
use crate::{NewConnection, ProviderConstructionPolicy, ProviderRegistration, Workspace};
use culprit_core::AuthKind;
use culprit_core::Secret;
use culprit_core::engine_ids;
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
                culprit_core::ResolvedConnection::open(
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
        .add_connection(NewConnection {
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
    let fixture = fixture(auth, None);
    let workspace = &fixture.workspace;
    // A regression must fail here before a native adapter could acquire credentials.
    assert!(!workspace.authentication.0.iter().any(|provider| provider.adapter().auth_kind() == auth));
    let error = workspace.connection_service().provider("fixture").await.err().unwrap();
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
    let error = fixture.workspace.connection_service().provider("fixture").await.err().unwrap();
    assert_eq!(error.code, ErrorCode::Internal);
    assert_eq!(fixture.factories.load(Ordering::SeqCst), 1);
    assert_eq!(fixture.certificate.lock().unwrap().as_deref(), Some("/owned-explicit-ca.pem"));
    assert!(!fixture.directory.path().join("certs").exists());
}
#[cfg(feature = "auth-aws")]
#[tokio::test]
async fn enabled_rds_certificates_use_the_exact_owned_bundle() {
    let fixture = fixture(AuthKind::NONE, Some(culprit_core::cloud::aws::RDS_CA));
    let error = fixture.workspace.connection_service().provider("fixture").await.err().unwrap();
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
    let fixture = fixture(AuthKind::AWS_IAM, Some(culprit_core::cloud::aws::RDS_CA));
    let acquisitions = Arc::new(AtomicUsize::new(0));
    let workspace = fixture.workspace.with_database_tokens(Arc::new(Tokens(acquisitions.clone())));
    let error = workspace.connection_service().provider("fixture").await.err().unwrap();
    assert_eq!(error.code, ErrorCode::Unsupported);
    assert_eq!(acquisitions.load(Ordering::SeqCst), 0);
    assert_eq!(fixture.factories.load(Ordering::SeqCst), 0);
    assert!(!fixture.directory.path().join("certs").exists());
    assert_eq!(
        workspace.store.get("fixture").unwrap().spec().option("sslrootcert"),
        Some(culprit_core::cloud::aws::RDS_CA)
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
        .credential_in(culprit_core::ResolvedConnection::open(&entra_spec, entra_engine).unwrap(), &secrets)
        .await
        .unwrap();
    assert_eq!(entra.token.expose_secret(), "entra-only-secret");

    let (aws_spec, aws_engine) = resolve(AuthKind::AWS_IAM);
    let aws = registry
        .credential_in(culprit_core::ResolvedConnection::open(&aws_spec, aws_engine).unwrap(), &secrets)
        .await
        .unwrap();
    assert!(aws.token.expose_secret().is_empty(), "second provider must not read first provider's secret");

    let mut raw_registry = AuthenticationRegistry::default();
    raw_registry
        .register(Arc::new(ProbeProvider { kind: AuthKind::AWS_IAM, write: None, read_probe: "raw-connection" }))
        .unwrap();
    let raw_probe = raw_registry
        .credential_in(culprit_core::ResolvedConnection::open(&aws_spec, aws_engine).unwrap(), &secrets)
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
        .credential_in(culprit_core::ResolvedConnection::open(&aws_spec, aws_engine).unwrap(), &secrets)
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
        .credential_in(culprit_core::ResolvedConnection::open(&a_spec, a_engine).unwrap(), &secrets)
        .await
        .unwrap();
    assert_eq!(a.token.expose_secret(), "provider-a-secret");

    let (b_spec, b_engine) = resolve(custom_b);
    let b = registry
        .credential_in(culprit_core::ResolvedConnection::open(&b_spec, b_engine).unwrap(), &secrets)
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
    let error = fixture.workspace.connection_service().provider("fixture").await.err().unwrap();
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
    let credential =
        registry.credential_in(culprit_core::ResolvedConnection::open(&spec, engine).unwrap(), &secrets).await.unwrap();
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

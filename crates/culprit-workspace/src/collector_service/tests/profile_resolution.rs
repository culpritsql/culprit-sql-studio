use super::*;
use culprit_auth::{BearerTokenProvider, CredentialResolver, DatabaseTokenProvider, PasswordCredential};
use culprit_model::error::Result;
use std::sync::Mutex;

struct NoAcquisition;
#[async_trait::async_trait]
impl BearerTokenProvider for NoAcquisition {
    async fn bearer_token(&self, _: &str) -> Result<culprit_model::Secret> {
        panic!("offline validation acquired a bearer token")
    }
}
#[async_trait::async_trait]
impl DatabaseTokenProvider for NoAcquisition {
    fn auth_kind(&self) -> culprit_model::AuthKind {
        culprit_model::AuthKind::ENTRA
    }
    async fn database_token(
        &self,
        _: culprit_auth::DatabaseTokenRequest<'_>,
    ) -> Result<culprit_auth::DatabaseCredential> {
        panic!("offline validation acquired a database token")
    }
}
#[derive(Default)]
struct Profiles(Mutex<Vec<String>>);
impl CredentialResolver for Profiles {
    fn bearer(&self, profile: &str) -> Result<Arc<dyn BearerTokenProvider>> {
        self.0.lock().unwrap().push(format!("bearer:{profile}"));
        Ok(Arc::new(NoAcquisition))
    }
    fn database(&self, profile: &str) -> Result<Arc<dyn DatabaseTokenProvider>> {
        self.0.lock().unwrap().push(format!("database:{profile}"));
        Ok(Arc::new(NoAcquisition))
    }
    fn validate_password(&self, _: &str) -> Result<()> {
        panic!("not a password fixture")
    }
    fn password(&self, _: &str) -> Result<PasswordCredential> {
        panic!("offline password read")
    }
}

#[test]
fn generic_resolver_receives_each_roles_own_profile_without_acquiring_credentials() {
    let root = tempfile::tempdir().unwrap();
    let mut config = config(root.path());
    let TargetConfig::Adx(culprit_store_adx::write::WriteOptions { delivery, .. }) = &mut config.target else {
        panic!("ADX fixture")
    };
    delivery.credential = "staging".into();
    let profiles = Arc::new(Profiles::default());
    CollectorRuntime::new(std::sync::Arc::new(culprit_portable_roster::builtin_roster()))
        .with_credentials(profiles.clone())
        .unwrap()
        .validate(&config)
        .unwrap();
    assert_eq!(
        *profiles.0.lock().unwrap(),
        ["database:source", "bearer:recovery", "bearer:analytics", "bearer:staging"]
    );
    profiles.0.lock().unwrap().clear();
    ConfiguredAdapters::new(
        &config,
        SourceMode::DeliveryOnly,
        &CollectorRuntime::new(std::sync::Arc::new(culprit_portable_roster::builtin_roster()))
            .with_credentials(profiles.clone())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(*profiles.0.lock().unwrap(), ["bearer:recovery", "bearer:analytics", "bearer:staging"]);
    assert!(!config.state.exists());
    assert!(!config.workspace.join("source-admission").exists());
}

#[test]
fn queued_ingestion_resolves_its_own_identity_without_resolving_a_staging_identity() {
    let root = tempfile::tempdir().unwrap();
    let mut config = config(root.path());
    let TargetConfig::Adx(culprit_store_adx::write::WriteOptions { delivery, .. }) = &mut config.target else {
        panic!("ADX fixture")
    };
    delivery.credential = "ingestion".into();
    delivery.transport = AdxDeliveryTransport::default();
    let profiles = Arc::new(Profiles::default());
    CollectorRuntime::new(std::sync::Arc::new(culprit_portable_roster::builtin_roster()))
        .with_credentials(profiles.clone())
        .unwrap()
        .validate(&config)
        .unwrap();
    assert_eq!(
        *profiles.0.lock().unwrap(),
        ["database:source", "bearer:recovery", "bearer:analytics", "bearer:ingestion"]
    );
    assert!(!config.state.exists());
}

#[test]
fn bind_sources_validates_existence_roster_driver_and_auth_before_resolving_credentials() {
    use crate::collector::fleet::FleetBackend;
    use culprit_model::EngineId;
    use culprit_portable_roster::engine_ids;

    static NO_DRIVER_ID: EngineId = EngineId::from_static("fixture-collector-nodriver");
    static NO_DRIVER_PROFILE: std::sync::OnceLock<&'static culprit_model::Profile> = std::sync::OnceLock::new();
    let nodriver_profile = *NO_DRIVER_PROFILE.get_or_init(|| {
        let base = culprit_portable_roster::builtin_roster().require(&engine_ids::POSTGRES).unwrap().spec();
        Box::leak(Box::new(culprit_model::Profile {
            id: &NO_DRIVER_ID,
            debug_name: "FixtureCollectorNoDriver",
            products: base.products,
            connection: base.connection,
            plan: base.plan,
            grammar: base.grammar,
            wire_sql_syntax: base.wire_sql_syntax,
            catalog: base.catalog,
            capabilities: base.capabilities,
            reporting: base.reporting,
        }))
    });

    // 1. Missing connection in workspace store.
    {
        let root = tempfile::tempdir().unwrap();
        let mut config = config(root.path());
        config.inventory.targets[0].connection = "missing-conn".into();
        config.source_credentials.insert("missing-conn".into(), "source".into());
        let profiles = Arc::new(Profiles::default());
        let err = CollectorRuntime::new(Arc::new(culprit_portable_roster::builtin_roster()))
            .with_credentials(profiles.clone())
            .unwrap()
            .validate(&config)
            .unwrap_err();
        assert_eq!(err.code, culprit_model::error::ErrorCode::NotFound);
        assert!(
            !profiles.0.lock().unwrap().iter().any(|call| call.starts_with("database:")),
            "missing connection must fail before credentials.database(): {:?}",
            *profiles.0.lock().unwrap()
        );
    }

    // 2. Engine excluded from runtime roster.
    {
        let root = tempfile::tempdir().unwrap();
        let config = config(root.path());
        let profiles = Arc::new(Profiles::default());
        let subset = Arc::new(culprit_portable_roster::builtin_subset(&[engine_ids::SQLITE]).unwrap());
        assert!(
            CollectorRuntime::new(subset.clone())
                .with_credentials(profiles.clone())
                .unwrap()
                .validate(&config)
                .is_err()
        );
        assert!(
            !profiles.0.lock().unwrap().iter().any(|call| call.starts_with("database:")),
            "excluded engine must fail before credentials.database(): {:?}",
            *profiles.0.lock().unwrap()
        );
        let ws = Workspace::open_in(&config.workspace, subset)
            .with_connection_tokens("fixture", Arc::new(NoAcquisition))
            .unwrap();
        assert!(FleetBackend::validate_target(&ws, "fixture").is_err());
    }

    // 3. Engine admitted on roster but has no driver installed.
    {
        let root = tempfile::tempdir().unwrap();
        let config = config(root.path());
        let seed_ws = Workspace::open_in(&config.workspace, Arc::new(culprit_portable_roster::builtin_roster()));
        seed_ws.store.update("fixture", |stored| stored.engine = NO_DRIVER_ID.clone()).unwrap();
        let roster = Arc::new(culprit_model::Roster::new([nodriver_profile], &[&NO_DRIVER_ID]).unwrap());
        let profiles = Arc::new(Profiles::default());
        assert!(
            CollectorRuntime::new(roster.clone())
                .with_credentials(profiles.clone())
                .unwrap()
                .validate(&config)
                .is_err()
        );
        assert!(
            !profiles.0.lock().unwrap().iter().any(|call| call.starts_with("database:")),
            "missing driver must fail before credentials.database(): {:?}",
            *profiles.0.lock().unwrap()
        );
        let ws = Workspace::open_in(&config.workspace, roster)
            .with_connection_tokens("fixture", Arc::new(NoAcquisition))
            .unwrap();
        assert!(FleetBackend::validate_target(&ws, "fixture").is_err());
    }

    // 4. Unsupported (engine, auth) pair (e.g., MSSQL + AWS_IAM, MSSQL + NONE, Postgres + unregistered).
    for (engine, auth) in [
        (engine_ids::MSSQL, culprit_model::AuthKind::AWS_IAM),
        (engine_ids::MSSQL, culprit_model::AuthKind::NONE),
        (engine_ids::POSTGRES, culprit_model::AuthKind::parse("unregistered-idp").unwrap()),
    ] {
        let root = tempfile::tempdir().unwrap();
        let config = config(root.path());
        let seed_ws = Workspace::open_in(&config.workspace, Arc::new(culprit_portable_roster::builtin_roster()));
        seed_ws
            .store
            .update("fixture", |stored| {
                stored.engine = engine.clone();
                stored.auth = auth.clone();
            })
            .unwrap();
        let profiles = Arc::new(Profiles::default());
        assert!(
            CollectorRuntime::new(Arc::new(culprit_portable_roster::builtin_roster()))
                .with_credentials(profiles.clone())
                .unwrap()
                .validate(&config)
                .is_err(),
            "unsupported ({engine:?}, {auth:?}) must be refused by bind_sources"
        );
        assert!(
            !profiles.0.lock().unwrap().iter().any(|call| call.starts_with("database:")),
            "unsupported ({engine:?}, {auth:?}) must fail before credentials.database(): {:?}",
            *profiles.0.lock().unwrap()
        );
    }
}

use crate::{NewConnection, Workspace};
use culprit_auth::{DatabaseCredential, DatabaseTokenProvider, DatabaseTokenRequest};
use culprit_model::{
    AuthKind, EngineId,
    error::{Error, Result},
};
#[cfg(test)]
use culprit_portable_roster::engine_ids;
use std::sync::{Arc, Mutex};

#[derive(Debug, PartialEq, Eq)]
struct ObservedRequest {
    engine: EngineId,
    host: String,
    port: Option<u16>,
    username: Option<String>,
    region: Option<String>,
}
struct Tokens {
    kind: AuthKind,
    requests: Mutex<Vec<ObservedRequest>>,
}
#[async_trait::async_trait]
impl DatabaseTokenProvider for Tokens {
    fn auth_kind(&self) -> AuthKind {
        self.kind.clone()
    }
    async fn database_token(&self, request: DatabaseTokenRequest<'_>) -> Result<DatabaseCredential> {
        self.requests.lock().unwrap().push(ObservedRequest {
            engine: request.engine.id(),
            host: request.host.into(),
            port: request.port,
            username: request.username.map(str::to_string),
            region: request.region.map(str::to_string),
        });
        Ok(DatabaseCredential { token: "owned-token-canary".into(), username: Some("token-principal".into()) })
    }
}
#[tokio::test]
async fn workspace_uses_the_same_credential_interface_for_entra_and_iam_without_serializing_tokens() {
    for (kind, host, user, principal) in [
        (AuthKind::ENTRA, "fixture.postgres.database.azure.com", None, "token-principal"),
        (AuthKind::AWS_IAM, "fixture.abc.eu-central-1.rds.amazonaws.com", Some("explicit-user"), "explicit-user"),
    ] {
        let directory = tempfile::tempdir().unwrap();
        let tokens = Arc::new(Tokens { kind: kind.clone(), requests: Mutex::new(vec![]) });
        let captured = Arc::new(Mutex::new(None));
        let observed = captured.clone();
        let workspace =
            Workspace::open_in(directory.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()))
                .with_database_tokens(tokens.clone())
                .unwrap()
                .with_provider(
                    engine_ids::POSTGRES,
                    crate::ProviderRegistration::new(
                        engine_ids::POSTGRES,
                        Arc::new(move |spec, _context| {
                            *observed.lock().unwrap() = Some((
                                spec.token.as_ref().is_some_and(|value| value.expose_secret() == "owned-token-canary"),
                                spec.user.clone(),
                            ));
                            Err(Error::internal("owned provider boundary"))
                        }),
                        crate::ProviderConstructionPolicy::DeferredNativeWork,
                        Vec::new(),
                    )
                    .unwrap(),
                )
                .unwrap();
        workspace
            .connections()
            .add(NewConnection {
                name: "fixture".into(),
                input: format!("host={host} port=6432 dbname=fixture").into(),
                engine: Some(engine_ids::POSTGRES),
                user: user.map(str::to_string),
                auth: Some(kind),
                ..Default::default()
            })
            .unwrap();
        let mut stored = workspace.store.get("fixture").unwrap();
        stored.options.insert("region".into(), "eu-central-1".into());
        workspace.store.put("fixture", stored).unwrap();
        workspace.connections().provider("fixture").await.err().unwrap();
        let saved = std::fs::read_to_string(directory.path().join("connections.toml")).unwrap();
        assert!(!saved.contains("owned-token-canary"));
        assert_eq!(*captured.lock().unwrap(), Some((true, Some(principal.into()))));
        assert_eq!(
            *tokens.requests.lock().unwrap(),
            vec![ObservedRequest {
                engine: engine_ids::POSTGRES,
                host: host.into(),
                port: Some(6432),
                username: user.map(str::to_string),
                region: Some("eu-central-1".into())
            }]
        );
    }
}
#[tokio::test]
async fn an_injected_provider_for_another_authentication_mode_is_rejected_before_acquisition() {
    let directory = tempfile::tempdir().unwrap();
    let tokens = Arc::new(Tokens { kind: AuthKind::AWS_IAM, requests: Mutex::new(vec![]) });
    let workspace =
        Workspace::open_in(directory.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()))
            .with_database_tokens(tokens.clone())
            .unwrap();
    workspace
        .connections()
        .add(NewConnection {
            name: "fixture".into(),
            input: "host=fixture.postgres.database.azure.com dbname=fixture".into(),
            engine: Some(engine_ids::POSTGRES),
            auth: Some(AuthKind::ENTRA),
            ..Default::default()
        })
        .unwrap();
    let error = workspace.connections().provider("fixture").await.err().unwrap();
    assert_eq!(error.code, culprit_model::error::ErrorCode::InvalidInput);
    assert!(tokens.requests.lock().unwrap().is_empty());
}

#[derive(Default)]
struct AuthenticationLifecycle(Mutex<Vec<&'static str>>);
#[async_trait::async_trait]
impl culprit_auth::DatabaseAuthentication for AuthenticationLifecycle {
    fn auth_kind(&self) -> AuthKind {
        AuthKind::ENTRA
    }
    async fn credential(
        &self,
        _: culprit_auth::AuthenticationInput<'_>,
        _: &dyn culprit_auth::SecretStore,
    ) -> Result<DatabaseCredential> {
        self.0.lock().unwrap().push("credential");
        Ok(DatabaseCredential { token: "plugin-token".into(), username: Some("plugin-user".into()) })
    }
    fn set_sign_in_handler(&self, handler: Option<culprit_auth::SignInHandler>) {
        assert!(handler.is_some());
        self.0.lock().unwrap().push("handler");
    }
    fn cancel_sign_in(&self) {
        self.0.lock().unwrap().push("cancel");
    }
    fn sign_out(
        &self,
        options: &[culprit_auth::AuthenticationOptions<'_>],
        _: &dyn culprit_auth::SecretStore,
    ) -> Result<usize> {
        assert_eq!(options.len(), 1);
        self.0.lock().unwrap().push("sign-out");
        Ok(3)
    }
}
#[tokio::test]
async fn authentication_plugins_own_credential_acquisition_and_the_entire_interactive_lifecycle() {
    let directory = tempfile::tempdir().unwrap();
    let authentication = Arc::new(AuthenticationLifecycle::default());
    let workspace =
        Workspace::open_empty_in(directory.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()))
            .with_authentication_provider(authentication.clone())
            .unwrap()
            .with_sign_in_handler(Arc::new(|_| {}))
            .with_provider(
                engine_ids::POSTGRES,
                crate::ProviderRegistration::new(
                    engine_ids::POSTGRES,
                    Arc::new(|spec, _context| {
                        assert_eq!(spec.token.as_ref().map(culprit_model::Secret::expose_secret), Some("plugin-token"));
                        assert_eq!(spec.user.as_deref(), Some("plugin-user"));
                        Err(Error::internal("owned provider boundary"))
                    }),
                    crate::ProviderConstructionPolicy::DeferredNativeWork,
                    Vec::new(),
                )
                .unwrap(),
            )
            .unwrap();
    workspace
        .connections()
        .add(NewConnection {
            name: "fixture".into(),
            input: "host=fixture.postgres.database.azure.com dbname=fixture".into(),
            engine: Some(engine_ids::POSTGRES),
            auth: Some(AuthKind::ENTRA),
            ..Default::default()
        })
        .unwrap();
    workspace.connections().provider("fixture").await.err().unwrap();
    workspace.connections().cancel_sign_in();
    assert_eq!(workspace.connections().sign_out().unwrap(), 3);
    assert_eq!(*authentication.0.lock().unwrap(), ["handler", "credential", "cancel", "sign-out"]);
}

#[tokio::test]
async fn registered_token_providers_freeze_auth_kind_and_refuse_non_token_kinds() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    struct FlippingTokens {
        initial: AuthKind,
        flipped_to: AuthKind,
        flipped: AtomicBool,
        auth_kind_calls: AtomicUsize,
        token_calls: AtomicUsize,
    }

    #[async_trait::async_trait]
    impl DatabaseTokenProvider for FlippingTokens {
        fn auth_kind(&self) -> AuthKind {
            self.auth_kind_calls.fetch_add(1, Ordering::SeqCst);
            if self.flipped.load(Ordering::SeqCst) { self.flipped_to.clone() } else { self.initial.clone() }
        }
        async fn database_token(&self, _: DatabaseTokenRequest<'_>) -> Result<DatabaseCredential> {
            self.token_calls.fetch_add(1, Ordering::SeqCst);
            Ok(DatabaseCredential { token: "frozen-token-canary".into(), username: Some("frozen-user".into()) })
        }
    }

    let make_pg = || {
        crate::ProviderRegistration::new(
            engine_ids::POSTGRES,
            Arc::new(|_, _| Err(Error::internal("reached provider after frozen token validation"))),
            crate::ProviderConstructionPolicy::DeferredNativeWork,
            Vec::new(),
        )
        .unwrap()
    };

    // 1. Non-token kinds (PASSWORD, NONE) are refused at registration on both builders.
    for invalid_kind in [AuthKind::PASSWORD, AuthKind::NONE] {
        let dir = tempfile::tempdir().unwrap();
        let bad = Arc::new(FlippingTokens {
            initial: invalid_kind.clone(),
            flipped_to: AuthKind::ENTRA,
            flipped: AtomicBool::new(false),
            auth_kind_calls: AtomicUsize::new(0),
            token_calls: AtomicUsize::new(0),
        });
        let err = Workspace::open_in(dir.path(), Arc::new(culprit_portable_roster::builtin_roster()))
            .with_database_tokens(bad.clone())
            .err()
            .unwrap_or_else(|| panic!("with_database_tokens must refuse {invalid_kind}"));
        assert_eq!(err.code, culprit_model::error::ErrorCode::InvalidInput);
        let err = Workspace::open_in(dir.path(), Arc::new(culprit_portable_roster::builtin_roster()))
            .with_connection_tokens("primary", bad)
            .err()
            .unwrap_or_else(|| panic!("with_connection_tokens must refuse {invalid_kind}"));
        assert_eq!(err.code, culprit_model::error::ErrorCode::InvalidInput);
    }

    // 2. with_database_tokens freezes auth_kind at registration and never calls provider.auth_kind() again.
    let dir = tempfile::tempdir().unwrap();
    let db_tokens = Arc::new(FlippingTokens {
        initial: AuthKind::ENTRA,
        flipped_to: AuthKind::AWS_IAM,
        flipped: AtomicBool::new(false),
        auth_kind_calls: AtomicUsize::new(0),
        token_calls: AtomicUsize::new(0),
    });
    let ws = Workspace::open_in(dir.path(), Arc::new(culprit_portable_roster::builtin_roster()))
        .with_database_tokens(db_tokens.clone())
        .unwrap()
        .with_provider(engine_ids::POSTGRES, make_pg())
        .unwrap();
    assert_eq!(db_tokens.auth_kind_calls.load(Ordering::SeqCst), 1, "auth_kind sampled once at registration");
    db_tokens.flipped.store(true, Ordering::SeqCst);

    ws.connections()
        .add(NewConnection {
            name: "entra-conn".into(),
            input: "postgres://fixture.postgres.database.azure.com/shop".into(),
            auth: Some(AuthKind::ENTRA),
            ..Default::default()
        })
        .unwrap();
    ws.connections()
        .add(NewConnection {
            name: "iam-conn".into(),
            input: "postgres://iam@orders.abc.us-east-1.rds.amazonaws.com/shop".into(),
            auth: Some(AuthKind::AWS_IAM),
            ..Default::default()
        })
        .unwrap();

    // Matches frozen ENTRA -> reaches database_token without calling auth_kind again.
    let _ = ws.connections().provider("entra-conn").await;
    assert_eq!(db_tokens.token_calls.load(Ordering::SeqCst), 1);
    assert_eq!(db_tokens.auth_kind_calls.load(Ordering::SeqCst), 1);

    // Flipped-to AWS_IAM is STILL refused because registered kind stays frozen at ENTRA.
    let err = ws.connections().provider("iam-conn").await.err().unwrap();
    assert_eq!(err.code, culprit_model::error::ErrorCode::InvalidInput);
    assert_eq!(db_tokens.token_calls.load(Ordering::SeqCst), 1);
    assert_eq!(db_tokens.auth_kind_calls.load(Ordering::SeqCst), 1);

    // 3. with_connection_tokens freezes auth_kind at registration too.
    let dir2 = tempfile::tempdir().unwrap();
    let conn_tokens = Arc::new(FlippingTokens {
        initial: AuthKind::AWS_IAM,
        flipped_to: AuthKind::ENTRA,
        flipped: AtomicBool::new(false),
        auth_kind_calls: AtomicUsize::new(0),
        token_calls: AtomicUsize::new(0),
    });
    let ws2 = Workspace::open_in(dir2.path(), Arc::new(culprit_portable_roster::builtin_roster()))
        .with_connection_tokens("primary", conn_tokens.clone())
        .unwrap()
        .with_provider(engine_ids::POSTGRES, make_pg())
        .unwrap();
    assert_eq!(conn_tokens.auth_kind_calls.load(Ordering::SeqCst), 1);
    conn_tokens.flipped.store(true, Ordering::SeqCst);

    ws2.connections()
        .add(NewConnection {
            name: "primary".into(),
            input: "postgres://iam@orders.abc.us-east-1.rds.amazonaws.com/shop".into(),
            auth: Some(AuthKind::AWS_IAM),
            ..Default::default()
        })
        .unwrap();
    let _ = ws2.connections().provider("primary").await;
    assert_eq!(conn_tokens.token_calls.load(Ordering::SeqCst), 1);
    assert_eq!(conn_tokens.auth_kind_calls.load(Ordering::SeqCst), 1);

    #[cfg(feature = "collector")]
    {
        assert_eq!(ws2.tokens_for("primary").unwrap().auth_kind(), AuthKind::AWS_IAM);
        assert_eq!(conn_tokens.auth_kind_calls.load(Ordering::SeqCst), 1);
    }

    // Mutate stored auth to ENTRA (the flipped-to kind) -> still refused because registered kind is frozen AWS_IAM.
    ws2.store
        .update("primary", |stored| {
            stored.auth = AuthKind::ENTRA;
            stored.host = "fixture.postgres.database.azure.com".into();
        })
        .unwrap();
    let err = ws2.connections().provider("primary").await.err().unwrap();
    assert_eq!(err.code, culprit_model::error::ErrorCode::InvalidInput);
    assert_eq!(conn_tokens.token_calls.load(Ordering::SeqCst), 1);
    assert_eq!(conn_tokens.auth_kind_calls.load(Ordering::SeqCst), 1);
}

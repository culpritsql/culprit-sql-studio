use super::*;
use culprit_yugabyte_portable::ID;
#[test]
fn provider_rejects_foreign_engines_and_cloud_bearer_credentials() {
    let mut spec = ConnectionSpec { host: "db.example.com".into(), engine: Some(ID), ..Default::default() };
    for auth in [AuthKind::ENTRA, AuthKind::AWS_IAM] {
        spec.auth = auth;
        spec.token = Some("never-send-this-token".into());
        let error = YugabyteProvider::new(&spec).err().unwrap();
        assert!(!error.message.contains("never-send-this-token"));
        assert_eq!(error.code, culprit_model::ErrorCode::InvalidInput);
    }
    spec.auth = AuthKind::PASSWORD;
    spec.token = None;
    let defaults = YugabyteProvider::new(&spec).unwrap();
    assert_eq!(defaults.connector.port, 5433);
    let resolved = YugabyteProvider::connection_spec(&spec, fixture_owner().spec()).unwrap();
    assert_eq!(resolved.user.as_deref(), Some("yugabyte"));
    assert_eq!(resolved.database.as_deref(), Some("yugabyte"));
    spec.engine = Some(culprit_model::EngineId::from_static("postgres"));
    assert!(YugabyteProvider::new(&spec).is_err());
}

/// A debug build holds it several times in each function between the caller and the read.
#[test]
fn a_scan_takes_little_room_on_the_stack_of_its_caller() {
    let spec = ConnectionSpec { host: "db.example.com".into(), engine: Some(ID), ..Default::default() };
    let provider = YugabyteProvider::new(&spec).unwrap();
    let options = SnapshotOptions::default();
    let bytes = std::mem::size_of_val(&provider.acquire("shop", &options));
    assert!(bytes <= 24 * 1024, "{bytes} bytes");
}

#[test]
fn token_authentication_refuses_non_verifying_tls_modes() {
    let custom = AuthKind::parse("custom-idp").unwrap();
    for auth in [AuthKind::ENTRA, AuthKind::AWS_IAM, custom] {
        for mode in ["disable", "prefer", "require", "verify-ca"] {
            let mut spec = ConnectionSpec {
                engine: Some(ID),
                host: "db.example.com".into(),
                auth: auth.clone(),
                token: Some("t".into()),
                ..Default::default()
            };
            spec.options.insert("sslmode".into(), mode.into());
            let error = crate::wire::connector(&spec, fixture_owner())
                .err()
                .unwrap_or_else(|| panic!("yugabyte wire connector must refuse {auth:?} with sslmode={mode}"));
            assert_eq!(error.code, ErrorCode::InvalidInput, "{auth:?} with {mode}");
            assert_eq!(
                error.message,
                culprit_model::t!("core.connection_security.verified_required"),
                "{auth:?} with {mode}"
            );
        }
    }
}

#[tokio::test]
async fn production_measurements_reject_mutations_before_connecting() {
    use culprit_protocol::connection::{ConnectionEndpoint, ConnectionTransport};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    struct CountingRoute(AtomicUsize);
    #[async_trait::async_trait]
    impl ConnectionTransport for CountingRoute {
        async fn endpoint(&self, _: &str, _: u16) -> Result<ConnectionEndpoint> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Err(Error::new(ErrorCode::ConnectionFailed, "dialed"))
        }
    }

    let route = Arc::new(CountingRoute(AtomicUsize::new(0)));
    let provider = YugabyteProvider::new(&ConnectionSpec {
        engine: Some(ID),
        host: "db.example.test".into(),
        environment: Environment::Production,
        transport: Some(route.clone()),
        ..Default::default()
    })
    .unwrap();

    for statement in [
        "SELECT yb_create_global_view('public', 'pg_settings')",
        "UPDATE orders SET total = 0",
        "SELECT * FROM orders FOR UPDATE",
    ] {
        let error = provider.explain(statement, ExplainMode::Analyze).await.unwrap_err();
        assert_eq!(error.code, ErrorCode::PermissionDenied, "{statement}");
        assert_eq!(error.message, t!("provider.yugabyte.error.production_analyze"), "{statement}");
        let direct = provider.explain_ysql(statement, ExplainMode::Analyze).await.unwrap_err();
        assert_eq!(direct.code, ErrorCode::PermissionDenied, "{statement}");
        assert_eq!(route.0.load(Ordering::SeqCst), 0, "dialed for `{statement}`");
    }
}

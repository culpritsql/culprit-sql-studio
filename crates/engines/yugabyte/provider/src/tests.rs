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

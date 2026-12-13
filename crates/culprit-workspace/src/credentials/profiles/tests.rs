use super::profile_registry;
use culprit_auth::{ConfiguredCredentials, CredentialProfile, CredentialResolver};
#[cfg(any(feature = "auth-azure", feature = "auth-aws"))]
use culprit_model::AuthKind;
use serde_json::json;

#[test]
fn password_profiles_keep_named_identity_and_do_not_resolve_the_environment_during_configuration() {
    let profile: CredentialProfile = serde_json::from_value(json!({
        "kind":"password-environment", "username":"selected-user", "variable":"CULPRIT_UNUSED_ADAPTER_PROFILE"
    }))
    .unwrap();
    let profiles =
        ConfiguredCredentials::with_providers(&[("selected".into(), profile)].into(), &profile_registry()).unwrap();
    profiles.validate_password("selected").unwrap();
    assert!(profiles.validate_password("another-identity").is_err());
    assert!(profiles.database("selected").is_err());
    assert!(profiles.bearer("selected").is_err());
    assert!(profiles.access_keys("selected").is_err());
}
#[test]
fn azure_profile_schema_and_construction_follow_the_compiled_capability_without_token_acquisition() {
    let profile: CredentialProfile = serde_json::from_value(json!({
        "kind":"azure", "identity":{"kind":"managed-identity","client_id":null}
    }))
    .unwrap();
    let configured = ConfiguredCredentials::with_providers(&[("selected".into(), profile)].into(), &profile_registry());
    assert_eq!(configured.is_ok(), cfg!(feature = "auth-azure"));
    #[cfg(feature = "auth-azure")]
    {
        let profiles = configured.unwrap();
        assert_eq!(profiles.database("selected").unwrap().auth_kind(), AuthKind::ENTRA);
        assert!(profiles.bearer("selected").is_ok());
        assert!(profiles.access_keys("selected").is_err());
        assert!(profiles.validate_password("selected").is_err());
    }
}
#[test]
fn aws_profile_schema_and_construction_follow_the_compiled_capability_without_cli_or_token_acquisition() {
    let profile: CredentialProfile = serde_json::from_value(json!({"kind":"aws","profile":"owned-profile"})).unwrap();
    let configured = ConfiguredCredentials::with_providers(&[("selected".into(), profile)].into(), &profile_registry());
    assert_eq!(configured.is_ok(), cfg!(feature = "auth-aws"));
    #[cfg(feature = "auth-aws")]
    {
        let profiles = configured.unwrap();
        assert_eq!(profiles.database("selected").unwrap().auth_kind(), AuthKind::AWS_IAM);
        assert!(profiles.access_keys("selected").is_ok());
        assert!(profiles.bearer("selected").is_err());
        assert!(profiles.validate_password("selected").is_err());
    }
}

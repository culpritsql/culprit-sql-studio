use crate::{
    BearerTokenProvider, ConfiguredCredentials, ConfiguredProvider, CredentialProfile, CredentialProfileKind,
    CredentialProfileProvider, CredentialProfileRegistry, CredentialResolver, Memory, PASSWORD_ENVIRONMENT_KIND,
    SECRET_ENVIRONMENT_KIND, ScopedSecretStore, SecretStore,
};
use culprit_model::{Result, Secret};
use serde_json::{Map, Value, json};
use std::sync::Arc;

struct StaticBearer;
#[async_trait::async_trait]
impl BearerTokenProvider for StaticBearer {
    async fn bearer_token(&self, _: &str) -> Result<Secret> {
        panic!("constructing a profile must never acquire a token")
    }
}

struct ExampleProvider {
    declared: CredentialProfileKind,
    returned_owner: CredentialProfileKind,
}

impl CredentialProfileProvider for ExampleProvider {
    fn kind(&self) -> CredentialProfileKind {
        self.declared.clone()
    }

    fn configure(&self, options: &Map<String, Value>) -> Result<ConfiguredProvider> {
        if options.keys().any(|key| key != "audience") {
            return Err(culprit_model::Error::invalid("unexpected option"));
        }
        Ok(ConfiguredProvider::new(self.returned_owner.clone()).with_bearer(Arc::new(StaticBearer)))
    }
}

#[test]
fn password_profiles_keep_named_identity_and_do_not_resolve_the_environment_during_configuration() {
    let profile: CredentialProfile = serde_json::from_value(json!({
        "kind":"password-environment", "username":"selected-user", "variable":"CULPRIT_UNUSED_ADAPTER_PROFILE"
    }))
    .unwrap();
    let profiles = ConfiguredCredentials::builtins(&[("selected".into(), profile)].into()).unwrap();
    profiles.validate_password("selected").unwrap();
    profiles.validate_secret("selected").unwrap();
    assert_eq!(profiles.owner_kind("selected").unwrap(), PASSWORD_ENVIRONMENT_KIND);
    assert!(profiles.validate_password("another-identity").is_err());
    assert!(profiles.database("selected").is_err());
    assert!(profiles.bearer("selected").is_err());
    assert!(profiles.access_keys("selected").is_err());
}

#[test]
fn secret_environment_profiles_require_no_username_and_refuse_password_capability() {
    let profile: CredentialProfile = serde_json::from_value(json!({
        "kind": "secret-environment",
        "variable": "CULPRIT_UNUSED_SECRET_ENV"
    }))
    .unwrap();
    assert_eq!(profile, CredentialProfile::secret_environment("CULPRIT_UNUSED_SECRET_ENV"));
    let profiles = ConfiguredCredentials::builtins(&[("webhook".into(), profile)].into()).unwrap();
    profiles.validate_secret("webhook").unwrap();
    assert_eq!(profiles.owner_kind("webhook").unwrap(), SECRET_ENVIRONMENT_KIND);
    assert!(profiles.validate_password("webhook").is_err());
    assert!(profiles.password("webhook").is_err());
    assert!(profiles.bearer("webhook").is_err());
    assert!(profiles.database("webhook").is_err());
    assert!(profiles.access_keys("webhook").is_err());

    let extra: CredentialProfile = serde_json::from_value(json!({
        "kind": "secret-environment",
        "variable": "CULPRIT_UNUSED_SECRET_ENV",
        "username": "dummy"
    }))
    .unwrap();
    assert!(ConfiguredCredentials::builtins(&[("webhook".into(), extra)].into()).is_err());
}

#[test]
fn open_provider_kinds_fail_closed_when_unregistered_and_forbid_shadowing_or_spoofing() {
    let custom_kind = CredentialProfileKind::from_static("custom-idp");
    let other_kind = CredentialProfileKind::from_static("other-idp");
    let profile: CredentialProfile = serde_json::from_value(json!({
        "kind": "custom-idp",
        "audience": "archive"
    }))
    .unwrap();

    // Unknown kinds fail closed.
    assert!(ConfiguredCredentials::builtins(&[("selected".into(), profile.clone())].into()).is_err());

    let mut registry = CredentialProfileRegistry::default();
    // Built-in kinds cannot be shadowed by a registered provider.
    for builtin in [PASSWORD_ENVIRONMENT_KIND, SECRET_ENVIRONMENT_KIND] {
        let kind = CredentialProfileKind::parse(builtin).unwrap();
        assert!(registry.register(Arc::new(ExampleProvider { declared: kind.clone(), returned_owner: kind })).is_err());
    }

    // Valid open registration configures only its own kind and capabilities.
    registry
        .register(Arc::new(ExampleProvider { declared: custom_kind.clone(), returned_owner: custom_kind.clone() }))
        .unwrap();
    // Duplicate kinds are rejected.
    assert!(
        registry
            .register(Arc::new(ExampleProvider { declared: custom_kind.clone(), returned_owner: custom_kind.clone() }))
            .is_err()
    );
    let configured =
        ConfiguredCredentials::with_providers(&[("selected".into(), profile.clone())].into(), &registry).unwrap();
    assert_eq!(configured.owner_kind("selected").unwrap(), "custom-idp");
    assert!(configured.bearer("selected").is_ok());
    assert!(configured.database("selected").is_err());
    assert!(configured.access_keys("selected").is_err());
    assert!(configured.validate_password("selected").is_err());
    assert!(configured.validate_secret("selected").is_err());

    // A provider returning a mismatched owner kind is refused.
    let mut spoofed = CredentialProfileRegistry::default();
    spoofed.register(Arc::new(ExampleProvider { declared: custom_kind, returned_owner: other_kind })).unwrap();
    assert!(ConfiguredCredentials::with_providers(&[("selected".into(), profile)].into(), &spoofed).is_err());
}

#[test]
fn scoped_secret_store_prevents_one_provider_from_reading_or_deleting_another_providers_secrets() {
    let backing = Memory::default();
    backing.set("connection-password", &Secret::from("raw-db-secret")).unwrap();

    let alpha = ScopedSecretStore::new(CredentialProfileKind::from_static("alpha"), &backing);
    let beta = ScopedSecretStore::new(CredentialProfileKind::from_static("beta"), &backing);

    alpha.set("refresh", &Secret::from("alpha-secret")).unwrap();
    assert_eq!(alpha.get("refresh").unwrap().unwrap().expose_secret(), "alpha-secret");
    // Another provider cannot read the same account name or forge alpha's scoped key.
    assert!(beta.get("refresh").unwrap().is_none());
    assert!(beta.get("auth-provider:alpha:refresh").unwrap().is_none());
    assert!(beta.get("connection-password").unwrap().is_none());

    // Another provider deleting the same account name does not remove alpha's secret or raw connection passwords.
    beta.delete("refresh").unwrap();
    beta.delete("connection-password").unwrap();
    assert_eq!(alpha.get("refresh").unwrap().unwrap().expose_secret(), "alpha-secret");
    assert_eq!(backing.get("connection-password").unwrap().unwrap().expose_secret(), "raw-db-secret");

    // Control characters or empty accounts are refused.
    assert!(alpha.get("").is_err());
    assert!(alpha.set("bad\naccount", &Secret::from("x")).is_err());
}

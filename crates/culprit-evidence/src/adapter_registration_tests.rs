use crate::adapter_registration::{ReadOptions, ReadRegistration};
use culprit_model::Result;
use culprit_protocol::{BearerTokenProvider, CredentialResolver, DatabaseTokenProvider, PasswordCredential};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

struct Resolver(AtomicUsize);
impl CredentialResolver for Resolver {
    fn bearer(&self, _: &str) -> Result<Arc<dyn BearerTokenProvider>> {
        panic!("this registration uses password profile validation")
    }

    fn database(&self, _: &str) -> Result<Arc<dyn DatabaseTokenProvider>> {
        panic!("this registration uses password profile validation")
    }

    fn validate_password(&self, profile: &str) -> Result<()> {
        assert_eq!(profile, "archive-reader");
        self.0.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn password(&self, _: &str) -> Result<PasswordCredential> {
        panic!("registration must not read the password")
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Options {
    endpoint: String,
}

impl ReadOptions for Options {
    type Reader = String;

    fn open(self, profile: &str, credentials: &dyn CredentialResolver) -> Result<Arc<String>> {
        credentials.validate_password(profile)?;
        Ok(Arc::new(self.endpoint))
    }

    fn archive_fields(self, profile: &str) -> Result<Map<String, Value>> {
        Ok([("endpoint".into(), self.endpoint.into()), ("profile".into(), profile.into())].into_iter().collect())
    }
}

#[test]
fn malformed_adapter_options_and_public_settings_leave_credential_profiles_unread() {
    let registration = ReadRegistration::new::<Options>("example", None);
    let credentials = Resolver(AtomicUsize::new(0));
    let profile = "archive-reader";
    let options = json!({ "endpoint": "https://example.test" });
    assert!(registration.configure(&json!({ "endpoint": 123 }), profile, &credentials).is_err());
    assert_eq!(
        registration.archive_settings(&options, profile).unwrap(),
        json!({ "kind": "example", "endpoint": "https://example.test", "profile": "archive-reader" })
    );
    assert_eq!(credentials.0.load(Ordering::Relaxed), 0);
    assert_eq!(registration.configure(&options, profile, &credentials).unwrap().as_str(), "https://example.test");
    assert_eq!(credentials.0.load(Ordering::Relaxed), 1);
}

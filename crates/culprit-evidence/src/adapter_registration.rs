//! Read registrations are assembled by the host. Options are decoded before credential resolution.

use crate::analytical::query_helpers::{QueryHelperAssets, QueryHelperBinding};
use crate::analytical::read_store::AnalyticalReadStore;
use crate::delivery::object_store::transport::ObjectReadTransport;
use culprit_model::{Result, StoreKind, error_detail::DeliveryProblem};
use culprit_protocol::CredentialResolver;
use serde::de::DeserializeOwned;
use serde_json::Value;
use std::sync::Arc;

pub type QueryAssets = fn(QueryHelperBinding) -> Result<QueryHelperAssets>;
type ReadFactory<R> = fn(&Value, &str, &dyn CredentialResolver) -> Result<Arc<R>>;
type ArchiveSettings = fn(&Value, &str) -> Result<serde_json::Map<String, Value>>;

/// The adapter defines its typed, credential-free options and builds only the requested read capability.
pub trait ReadOptions: DeserializeOwned {
    type Reader: ?Sized;

    fn open(self, profile: &str, credentials: &dyn CredentialResolver) -> Result<Arc<Self::Reader>>;

    /// Public connection fields only. The profile is a reference, never a resolved credential.
    fn archive_fields(self, profile: &str) -> Result<serde_json::Map<String, Value>>;
}

/// Erases the option type at configuration ingress. The factory still receives typed options.
pub struct ReadRegistration<R: ?Sized> {
    kind: &'static str,
    factory: ReadFactory<R>,
    query_assets: Option<QueryAssets>,
    archive_settings: ArchiveSettings,
}

impl<R: ?Sized> ReadRegistration<R> {
    pub const fn new<Options: ReadOptions<Reader = R>>(kind: &'static str, query_assets: Option<QueryAssets>) -> Self {
        Self { kind, factory: open::<Options>, query_assets, archive_settings: archive_fields::<Options> }
    }

    pub const fn name(&self) -> &'static str {
        self.kind
    }

    pub fn matches(&self, kind: &StoreKind) -> bool {
        self.kind == kind.as_str()
    }

    pub fn configure(&self, options: &Value, profile: &str, credentials: &dyn CredentialResolver) -> Result<Arc<R>> {
        (self.factory)(options, profile, credentials)
    }

    pub fn archive_settings(&self, options: &Value, profile: &str) -> Result<Value> {
        let mut fields = (self.archive_settings)(options, profile)?;
        fields.insert("kind".into(), Value::String(self.kind.into()));
        Ok(Value::Object(fields))
    }

    pub const fn query_assets(&self) -> Option<QueryAssets> {
        self.query_assets
    }
}

/// A host may install a built-in or an injected analytical store.
pub trait EvidenceStoreProvider: Send + Sync {
    fn name(&self) -> &str;
    fn configure(
        &self,
        options: &Value,
        profile: &str,
        credentials: &dyn CredentialResolver,
    ) -> Result<Arc<dyn AnalyticalReadStore>>;

    fn query_assets(&self) -> Option<QueryAssets> {
        None
    }

    fn archive_settings(&self, _options: &Value, _profile: &str) -> Result<Value> {
        Err(DeliveryProblem::UnsupportedSchema.error())
    }
}

impl EvidenceStoreProvider for StoreReadRegistration {
    fn name(&self) -> &str {
        self.name()
    }

    fn configure(
        &self,
        options: &Value,
        profile: &str,
        credentials: &dyn CredentialResolver,
    ) -> Result<Arc<dyn AnalyticalReadStore>> {
        self.configure(options, profile, credentials)
    }

    fn query_assets(&self) -> Option<QueryAssets> {
        self.query_assets()
    }

    fn archive_settings(&self, options: &Value, profile: &str) -> Result<Value> {
        self.archive_settings(options, profile)
    }
}

pub type StoreReadRegistration = ReadRegistration<dyn AnalyticalReadStore>;
pub type BlobReadRegistration = ReadRegistration<dyn ObjectReadTransport>;

/// A host may install a built-in or an injected recovery reader.
pub trait EvidenceRecoveryProvider: Send + Sync {
    fn name(&self) -> &str;
    fn configure(
        &self,
        options: &Value,
        profile: &str,
        credentials: &dyn CredentialResolver,
    ) -> Result<Arc<dyn ObjectReadTransport>>;

    fn archive_settings(&self, _options: &Value, _profile: &str) -> Result<Value> {
        Err(DeliveryProblem::UnsupportedSchema.error())
    }
}

impl EvidenceRecoveryProvider for BlobReadRegistration {
    fn name(&self) -> &str {
        self.name()
    }

    fn configure(
        &self,
        options: &Value,
        profile: &str,
        credentials: &dyn CredentialResolver,
    ) -> Result<Arc<dyn ObjectReadTransport>> {
        self.configure(options, profile, credentials)
    }

    fn archive_settings(&self, options: &Value, profile: &str) -> Result<Value> {
        self.archive_settings(options, profile)
    }
}

fn open<Options: ReadOptions>(
    options: &Value,
    profile: &str,
    credentials: &dyn CredentialResolver,
) -> Result<Arc<Options::Reader>> {
    decode_options::<Options>(options)?.open(profile, credentials)
}

fn archive_fields<Options: ReadOptions>(options: &Value, profile: &str) -> Result<serde_json::Map<String, Value>> {
    decode_options::<Options>(options)?.archive_fields(profile)
}

pub fn decode_options<Options: DeserializeOwned>(options: &Value) -> Result<Options> {
    serde_json::from_value(options.clone()).map_err(|_| DeliveryProblem::InvalidContract.error())
}

/// Hash the existing physical layout and identity encodings without changing their wire representation.
pub fn sha256_digest(bytes: &[u8]) -> culprit_model::Digest {
    use sha2::{Digest, Sha256};

    let hex = Sha256::digest(bytes).iter().map(|byte| format!("{byte:02x}")).collect::<String>();
    culprit_model::Digest::try_from(hex).expect("SHA-256 is encoded as 64 lowercase hexadecimal digits")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;
    use serde_json::json;

    #[test]
    fn published_connection_settings_use_the_registered_options_and_kind() {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct ExampleOptions {
            endpoint: String,
        }

        impl ReadOptions for ExampleOptions {
            type Reader = ();

            fn open(self, _: &str, _: &dyn CredentialResolver) -> Result<Arc<Self::Reader>> {
                panic!("public connection metadata must not open a reader");
            }

            fn archive_fields(self, profile: &str) -> Result<serde_json::Map<String, Value>> {
                Ok([("endpoint".into(), self.endpoint.into()), ("profile".into(), profile.into())]
                    .into_iter()
                    .collect())
            }
        }

        let registration = ReadRegistration::new::<ExampleOptions>("example", None);
        assert!(registration.matches(&StoreKind::parse("example").unwrap()));
        assert!(registration.archive_settings(&json!({"endpoint": 4}), "archive").is_err());
        let settings = registration.archive_settings(&json!({"endpoint": "https://example.test"}), "archive").unwrap();
        assert_eq!(settings, json!({"kind": "example", "endpoint": "https://example.test", "profile": "archive"}));
    }

    #[test]
    fn digest_uses_the_canonical_lowercase_wire_encoding() {
        assert_eq!(sha256_digest(b"abc").as_str(), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }
}

use crate::{AzureBlobConfig, configure};
use culprit_auth::CredentialResolver;
use culprit_evidence::{
    adapter_registration::{BlobReadRegistration, ReadOptions},
    delivery::object_store::transport::ObjectReadTransport,
};
use culprit_model::Result;
use std::sync::Arc;

pub const READ: BlobReadRegistration = BlobReadRegistration::new::<AzureBlobConfig>("azure-blob", None);

impl ReadOptions for AzureBlobConfig {
    type Reader = dyn ObjectReadTransport;

    fn open(self, profile: &str, credentials: &dyn CredentialResolver) -> Result<Arc<Self::Reader>> {
        Ok(configure(self, profile, credentials)?.transport)
    }

    fn archive_fields(self, profile: &str) -> Result<serde_json::Map<String, serde_json::Value>> {
        self.access_scope()?;
        Ok([
            ("account".into(), self.account.into()),
            ("container".into(), self.container.into()),
            ("prefix".into(), self.prefix.into()),
            ("authentication".into(), serde_json::json!({"name": profile, "tenant": null})),
        ]
        .into_iter()
        .collect())
    }
}

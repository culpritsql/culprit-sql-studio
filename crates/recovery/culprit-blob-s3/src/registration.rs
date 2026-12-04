use crate::{S3Config, configure};
use culprit_auth::CredentialResolver;
use culprit_evidence::{
    adapter_registration::{BlobReadRegistration, ReadOptions},
    delivery::object_store::transport::ObjectReadTransport,
};
use culprit_model::Result;
use std::sync::Arc;

pub const READ: BlobReadRegistration = BlobReadRegistration::new::<S3Config>("s3", None);

impl ReadOptions for S3Config {
    type Reader = dyn ObjectReadTransport;

    fn open(self, profile: &str, credentials: &dyn CredentialResolver) -> Result<Arc<Self::Reader>> {
        Ok(configure(self, profile, credentials)?.transport)
    }

    fn archive_fields(self, profile: &str) -> Result<serde_json::Map<String, serde_json::Value>> {
        self.access_scope()?;
        Ok([
            ("bucket".into(), self.bucket.into()),
            ("region".into(), self.region.into()),
            ("prefix".into(), self.prefix.into()),
            ("expected_owner".into(), self.expected_owner.unwrap_or_default().into()),
            ("authentication".into(), serde_json::json!({"name": profile, "profile": null})),
        ]
        .into_iter()
        .collect())
    }
}

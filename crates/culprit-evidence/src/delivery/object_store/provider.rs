//! Runtime-pluggable recovery adapters. Configuration creates credential owners without acquiring secrets or tokens.
use super::transport::ObjectTransport;
use culprit_model::Result;
use culprit_protocol::CredentialResolver;
use serde_json::Value;
use std::sync::Arc;

pub struct RecoveryTarget {
    pub transport: Arc<dyn ObjectTransport>,
    /// The access boundary (bucket or container), excluding a prefix. Staging must not expose private recovery data.
    pub access_scope: String,
}

/// A typed staging location binds its credential and reports the container or bucket boundary.
pub trait StagingLocation {
    fn configure_staging(&self, profile: &str, credentials: &dyn CredentialResolver) -> Result<RecoveryTarget>;
}

pub trait RecoveryProvider: Send + Sync {
    fn name(&self) -> &str;
    fn configure(
        &self,
        options: &Value,
        credential: &str,
        credentials: &dyn CredentialResolver,
    ) -> Result<RecoveryTarget>;
}

//! Re-export warehouse credential profiles with the engine's safe cloud-CLI command runner wired in.
use culprit_auth::{BearerTokenProvider, CredentialResolver, DatabaseTokenProvider, PasswordCredential};
use culprit_core::Result;
pub use culprit_warehouse::profiles::CredentialProfile;
use std::{collections::BTreeMap, sync::Arc};

pub struct ConfiguredCredentials(culprit_warehouse::profiles::ConfiguredCredentials);

impl ConfiguredCredentials {
    pub fn new(profiles: &BTreeMap<String, CredentialProfile>) -> Result<Self> {
        #[cfg(feature = "auth-aws")]
        let aws_runner: Option<Arc<dyn culprit_auth::CommandRunner>> = Some(super::aws_commands());
        #[cfg(not(feature = "auth-aws"))]
        let aws_runner = None;
        Ok(Self(culprit_warehouse::profiles::ConfiguredCredentials::with_aws_runner(profiles, aws_runner)?))
    }
}

impl CredentialResolver for ConfiguredCredentials {
    fn access_keys(&self, profile: &str) -> Result<Arc<dyn culprit_auth::AccessKeyProvider>> {
        self.0.access_keys(profile)
    }
    fn bearer(&self, profile: &str) -> Result<Arc<dyn BearerTokenProvider>> {
        self.0.bearer(profile)
    }
    fn database(&self, profile: &str) -> Result<Arc<dyn DatabaseTokenProvider>> {
        self.0.database(profile)
    }
    fn validate_password(&self, profile: &str) -> Result<()> {
        self.0.validate_password(profile)
    }
    fn password(&self, profile: &str) -> Result<PasswordCredential> {
        self.0.password(profile)
    }
}

#[cfg(test)]
mod tests;

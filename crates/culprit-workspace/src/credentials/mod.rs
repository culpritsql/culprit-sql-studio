//! Credential composition; native acquisition belongs to the authentication provider crates.
mod authentication;
pub(crate) use authentication::AuthenticationRegistry;
#[cfg(any(test, feature = "evidence", feature = "notify"))]
mod profiles;
#[cfg(feature = "auth-aws")]
use crate::private_fs;
#[cfg(any(feature = "auth-azure", feature = "auth-aws"))]
use crate::program::{self, Cli};
#[cfg(any(feature = "auth-azure", feature = "auth-aws"))]
use culprit_auth::CommandRunner;
#[cfg(feature = "auth-aws")]
use culprit_core::Result;
#[cfg(feature = "analytical-delivery")]
pub(crate) use profiles::collector_profile_registry;
#[cfg(any(feature = "evidence", feature = "notify"))]
pub(crate) use profiles::profile_registry;
#[cfg(feature = "auth-aws")]
use std::path::{Path, PathBuf};
#[cfg(any(feature = "auth-azure", feature = "auth-aws"))]
use std::sync::Arc;

#[cfg(any(feature = "auth-azure", feature = "auth-aws"))]
struct CloudCommand(Cli);
#[cfg(any(feature = "auth-azure", feature = "auth-aws"))]
#[async_trait::async_trait]
impl CommandRunner for CloudCommand {
    async fn output(
        &self,
        arguments: &[&str],
        environment: &[(&str, &str)],
    ) -> culprit_core::Result<std::process::Output> {
        let mut command = program::command(self.0)?;
        command.args(arguments).envs(environment.iter().copied());
        crate::cloud_process::output(command).await
    }
}
#[cfg(feature = "auth-azure")]
pub(crate) fn entra() -> culprit_auth_azure::entra::EntraAuth {
    culprit_auth_azure::entra::EntraAuth::new(Arc::new(CloudCommand(Cli::Azure)))
}
#[cfg(feature = "auth-aws")]
pub(crate) fn aws() -> culprit_auth_aws::AwsCli {
    culprit_auth_aws::AwsCli::new(Arc::new(CloudCommand(Cli::Aws)))
}
/// Write the bundled RDS certificate authorities next to Culprit's data, once, and return the file.
#[cfg(feature = "auth-aws")]
pub(crate) fn rds_ca_file(data_dir: &Path) -> Result<PathBuf> {
    let dir = data_dir.join("certs");
    let path = dir.join("rds-global-bundle.pem");
    let current = std::fs::read(&path).ok();
    if current.as_deref() != Some(culprit_auth_aws::rds_ca_bundle()) {
        private_fs::create_dir(&dir).map_err(|e| culprit_core::Error::internal(format!("{}: {e}", dir.display())))?;
        private_fs::write_atomic(&path, culprit_auth_aws::rds_ca_bundle())
            .map_err(|e| culprit_core::Error::internal(format!("{}: {e}", path.display())))?;
    }
    Ok(path)
}

#[cfg(test)]
mod tests;

#[cfg(feature = "auth-azure")]
impl crate::Workspace {
    /// Resolve a supplied identity file through the installed database authentication adapter.
    pub fn with_azure_identity_file(self, path: &std::path::Path) -> culprit_core::Result<Self> {
        let credential = culprit_auth_azure::AzureCredential::from_file(path)?;
        Ok(self.with_database_tokens(std::sync::Arc::new(credential)))
    }
}

pub(crate) fn authentication() -> AuthenticationRegistry {
    let registry = AuthenticationRegistry::default();
    #[cfg(feature = "auth-azure")]
    let registry = registry.with_azure(entra());
    #[cfg(feature = "auth-aws")]
    let registry = registry.with_aws(aws());
    registry
}

#[cfg(feature = "auth-azure")]
pub(crate) fn azure_cli() -> culprit_auth_azure::cli::AzureCliCredential {
    culprit_auth_azure::cli::AzureCliCredential::new(Arc::new(CloudCommand(Cli::Azure)))
}

#[cfg(feature = "auth-azure")]
pub(crate) fn azure_commands() -> Arc<dyn CommandRunner> {
    Arc::new(CloudCommand(Cli::Azure))
}

#[cfg(feature = "auth-aws")]
pub(crate) fn aws_commands() -> Arc<dyn CommandRunner> {
    Arc::new(CloudCommand(Cli::Aws))
}

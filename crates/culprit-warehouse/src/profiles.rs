//! Authentication composition: configuration holds references, and only the selected provider resolves credentials.
#[cfg(feature = "auth-aws")]
use culprit_auth::CommandRunner;
use culprit_auth::{BearerTokenProvider, CredentialResolver, DatabaseTokenProvider, PasswordCredential};
#[cfg(feature = "auth-azure")]
use culprit_auth_azure::{AzureCredential, IdentityConfig};
use culprit_core::{Error, ErrorCode, Result, t};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, sync::Arc};

const MAX_PROFILES: usize = 128;
const MAX_PROFILE_NAME_BYTES: usize = 128;
const MAX_USERNAME_BYTES: usize = 256;
const MAX_ENVIRONMENT_NAME_BYTES: usize = 256;

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum CredentialProfile {
    #[cfg(feature = "auth-azure")]
    Azure {
        identity: IdentityConfig,
    },
    #[cfg(feature = "auth-aws")]
    Aws {
        profile: Option<String>,
    },
    PasswordEnvironment {
        username: String,
        variable: String,
    },
}

enum ConfiguredProfile {
    #[cfg(feature = "auth-azure")]
    Azure(Arc<AzureCredential>),
    #[cfg(feature = "auth-aws")]
    Aws {
        access_keys: Arc<dyn culprit_auth::AccessKeyProvider>,
        database: Arc<culprit_auth_aws::AwsCli>,
    },
    PasswordEnvironment {
        username: String,
        variable: String,
    },
}

pub struct ConfiguredCredentials(BTreeMap<String, ConfiguredProfile>);

impl ConfiguredCredentials {
    pub fn new(profiles: &BTreeMap<String, CredentialProfile>) -> Result<Self> {
        Self::with_aws_runner(profiles, None)
    }

    pub fn with_aws_runner(
        profiles: &BTreeMap<String, CredentialProfile>,
        aws_runner: Option<Arc<dyn culprit_auth::CommandRunner>>,
    ) -> Result<Self> {
        Self::configure(profiles, aws_runner, false)
    }

    /// Use ambient AWS access keys for the collector's unnamed AWS profiles.
    pub fn for_collector(
        profiles: &BTreeMap<String, CredentialProfile>,
        aws_runner: Option<Arc<dyn culprit_auth::CommandRunner>>,
    ) -> Result<Self> {
        Self::configure(profiles, aws_runner, true)
    }

    fn configure(
        profiles: &BTreeMap<String, CredentialProfile>,
        aws_runner: Option<Arc<dyn culprit_auth::CommandRunner>>,
        native_aws_keys: bool,
    ) -> Result<Self> {
        #[cfg(not(feature = "auth-aws"))]
        let _ = (&aws_runner, native_aws_keys);
        if profiles.len() > MAX_PROFILES {
            return Err(invalid());
        }
        let profiles = profiles
            .iter()
            .map(|(name, profile)| {
                if name.is_empty()
                    || name.len() > MAX_PROFILE_NAME_BYTES
                    || !name.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
                {
                    return Err(invalid());
                }
                let profile = match profile {
                    #[cfg(feature = "auth-azure")]
                    CredentialProfile::Azure { identity } => {
                        ConfiguredProfile::Azure(Arc::new(AzureCredential::new(identity.clone())?))
                    }
                    #[cfg(feature = "auth-aws")]
                    CredentialProfile::Aws { profile } => {
                        let runner: Arc<dyn CommandRunner> = aws_runner.clone().ok_or_else(invalid)?;
                        let database = Arc::new(culprit_auth_aws::AwsCli::with_profile(runner, profile.clone())?);
                        let access_keys: Arc<dyn culprit_auth::AccessKeyProvider> =
                            if native_aws_keys && profile.is_none() {
                                Arc::new(culprit_auth_aws::NativeAccessKeys::default())
                            } else {
                                database.clone()
                            };
                        ConfiguredProfile::Aws { access_keys, database }
                    }
                    CredentialProfile::PasswordEnvironment { username, variable } => {
                        if username.is_empty()
                            || username.len() > MAX_USERNAME_BYTES
                            || username.chars().any(char::is_control)
                            || !environment_name(variable)
                        {
                            return Err(invalid());
                        }
                        ConfiguredProfile::PasswordEnvironment {
                            username: username.clone(),
                            variable: variable.clone(),
                        }
                    }
                };
                Ok((name.clone(), profile))
            })
            .collect::<Result<_>>()?;
        Ok(Self(profiles))
    }

    fn profile(&self, name: &str) -> Result<&ConfiguredProfile> {
        self.0.get(name).ok_or_else(invalid)
    }
}

impl CredentialResolver for ConfiguredCredentials {
    fn access_keys(&self, profile: &str) -> Result<Arc<dyn culprit_auth::AccessKeyProvider>> {
        match self.profile(profile)? {
            #[cfg(feature = "auth-aws")]
            ConfiguredProfile::Aws { access_keys, .. } => Ok(access_keys.clone()),
            ConfiguredProfile::PasswordEnvironment { .. } => Err(invalid()),
            #[cfg(feature = "auth-azure")]
            ConfiguredProfile::Azure(_) => Err(invalid()),
        }
    }
    fn bearer(&self, profile: &str) -> Result<Arc<dyn BearerTokenProvider>> {
        match self.profile(profile)? {
            #[cfg(feature = "auth-azure")]
            ConfiguredProfile::Azure(credential) => Ok(credential.clone()),
            ConfiguredProfile::PasswordEnvironment { .. } => Err(invalid()),
            #[cfg(feature = "auth-aws")]
            ConfiguredProfile::Aws { .. } => Err(invalid()),
        }
    }
    fn database(&self, profile: &str) -> Result<Arc<dyn DatabaseTokenProvider>> {
        match self.profile(profile)? {
            #[cfg(feature = "auth-azure")]
            ConfiguredProfile::Azure(credential) => Ok(credential.clone()),
            #[cfg(feature = "auth-aws")]
            ConfiguredProfile::Aws { database, .. } => Ok(database.clone()),
            ConfiguredProfile::PasswordEnvironment { .. } => Err(invalid()),
        }
    }
    fn validate_password(&self, profile: &str) -> Result<()> {
        match self.profile(profile)? {
            ConfiguredProfile::PasswordEnvironment { .. } => Ok(()),
            #[cfg(any(feature = "auth-azure", feature = "auth-aws"))]
            _ => Err(invalid()),
        }
    }
    fn password(&self, profile: &str) -> Result<PasswordCredential> {
        match self.profile(profile)? {
            ConfiguredProfile::PasswordEnvironment { username, variable } => {
                let password = std::env::var(variable).map_err(|_| {
                    Error::new(ErrorCode::AuthFailed, t!("engine.connection.password_env_unset", variable = variable))
                })?;
                Ok(PasswordCredential { username: username.clone(), password: culprit_core::Secret::new(password) })
            }
            #[cfg(any(feature = "auth-azure", feature = "auth-aws"))]
            _ => Err(invalid()),
        }
    }
}

fn environment_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_ENVIRONMENT_NAME_BYTES
        && name.bytes().enumerate().all(|(position, byte)| {
            byte == b'_' || byte.is_ascii_alphabetic() || (position > 0 && byte.is_ascii_digit())
        })
}

fn invalid() -> Error {
    Error::invalid(t!("engine.credentials.invalid_profile"))
}

#[cfg(test)]
mod tests;

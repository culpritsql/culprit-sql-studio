//! Declarative credential profile references and provider-declared profile registration.
//! Configuration holds references only; credentials are resolved lazily by the declaring provider.
use crate::{AccessKeyProvider, BearerTokenProvider, CredentialResolver, DatabaseTokenProvider, PasswordCredential};
use culprit_model::{Error, ErrorCode, Result, Secret, t};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::{collections::BTreeMap, fmt, sync::Arc};

const MAX_PROFILES: usize = 128;
const MAX_PROFILE_NAME_BYTES: usize = 128;
const MAX_KIND_BYTES: usize = 64;
const MAX_USERNAME_BYTES: usize = 256;
const MAX_ENVIRONMENT_NAME_BYTES: usize = 256;

/// Built-in profile kind resolving a username and password from an environment variable.
pub const PASSWORD_ENVIRONMENT_KIND: &str = "password-environment";
/// Built-in profile kind resolving a generic secret (webhook target, signing key, token) from an environment variable.
pub const SECRET_ENVIRONMENT_KIND: &str = "secret-environment";

/// Open, provider-declared credential profile kind (`[a-z0-9]`, single `-` separators, max 64 bytes).
/// Because `:` is forbidden, this slug also serves as an injective provider secret-store namespace.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct CredentialProfileKind(String);

impl CredentialProfileKind {
    pub fn parse(value: impl Into<String>) -> Result<Self> {
        let value = value.into();
        if valid_kind(&value) { Ok(Self(value)) } else { Err(invalid()) }
    }

    pub fn from_static(value: &'static str) -> Self {
        assert!(valid_kind(value), "invalid credential profile kind: {value}");
        Self(value.to_owned())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for CredentialProfileKind {
    type Error = Error;

    fn try_from(value: String) -> Result<Self> {
        Self::parse(value)
    }
}

impl From<CredentialProfileKind> for String {
    fn from(value: CredentialProfileKind) -> Self {
        value.0
    }
}

impl fmt::Display for CredentialProfileKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

fn valid_kind(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_KIND_BYTES
        && !value.starts_with('-')
        && !value.ends_with('-')
        && !value.contains("--")
        && value.bytes().all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

/// Declarative credential reference; holds only references and public options, never secret values.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CredentialProfile {
    pub kind: CredentialProfileKind,
    #[serde(flatten)]
    pub options: Map<String, Value>,
}

impl CredentialProfile {
    pub fn new(kind: CredentialProfileKind, options: Map<String, Value>) -> Self {
        Self { kind, options }
    }

    pub fn password_environment(username: impl Into<String>, variable: impl Into<String>) -> Self {
        let mut options = Map::new();
        options.insert("username".into(), Value::String(username.into()));
        options.insert("variable".into(), Value::String(variable.into()));
        Self { kind: CredentialProfileKind::from_static(PASSWORD_ENVIRONMENT_KIND), options }
    }

    pub fn secret_environment(variable: impl Into<String>) -> Self {
        let mut options = Map::new();
        options.insert("variable".into(), Value::String(variable.into()));
        Self { kind: CredentialProfileKind::from_static(SECRET_ENVIRONMENT_KIND), options }
    }
}

/// Capabilities produced by a registered `CredentialProfileProvider` for one named profile.
/// Tagged with the declaring provider's kind so resolution remains strictly bound to its owner.
pub struct ConfiguredProvider {
    owner: CredentialProfileKind,
    bearer: Option<Arc<dyn BearerTokenProvider>>,
    database: Option<Arc<dyn DatabaseTokenProvider>>,
    access_keys: Option<Arc<dyn AccessKeyProvider>>,
}

impl ConfiguredProvider {
    pub fn new(owner: CredentialProfileKind) -> Self {
        Self { owner, bearer: None, database: None, access_keys: None }
    }

    pub fn with_bearer(mut self, bearer: Arc<dyn BearerTokenProvider>) -> Self {
        self.bearer = Some(bearer);
        self
    }

    pub fn with_database(mut self, database: Arc<dyn DatabaseTokenProvider>) -> Self {
        self.database = Some(database);
        self
    }

    pub fn with_access_keys(mut self, access_keys: Arc<dyn AccessKeyProvider>) -> Self {
        self.access_keys = Some(access_keys);
        self
    }

    pub fn owner(&self) -> &CredentialProfileKind {
        &self.owner
    }
}

/// Implemented by each authentication adapter crate to declare and configure its own profile kind.
pub trait CredentialProfileProvider: Send + Sync {
    fn kind(&self) -> CredentialProfileKind;
    fn configure(&self, options: &Map<String, Value>) -> Result<ConfiguredProvider>;
}

/// Host-assembled registry of open credential profile providers.
/// Unknown kinds fail closed; built-in kinds cannot be overridden or shadowed.
#[derive(Default, Clone)]
pub struct CredentialProfileRegistry {
    providers: BTreeMap<CredentialProfileKind, Arc<dyn CredentialProfileProvider>>,
}

impl CredentialProfileRegistry {
    pub fn register(&mut self, provider: Arc<dyn CredentialProfileProvider>) -> Result<()> {
        let kind = provider.kind();
        if is_builtin_kind(kind.as_str()) || self.providers.contains_key(&kind) {
            return Err(invalid());
        }
        self.providers.insert(kind, provider);
        Ok(())
    }

    pub fn with_provider(mut self, provider: Arc<dyn CredentialProfileProvider>) -> Result<Self> {
        self.register(provider)?;
        Ok(self)
    }

    pub fn kinds(&self) -> Vec<&str> {
        self.providers.keys().map(CredentialProfileKind::as_str).collect()
    }

    fn provider(&self, kind: &CredentialProfileKind) -> Result<&dyn CredentialProfileProvider> {
        self.providers.get(kind).map(Arc::as_ref).ok_or_else(invalid)
    }
}

fn is_builtin_kind(kind: &str) -> bool {
    matches!(kind, PASSWORD_ENVIRONMENT_KIND | SECRET_ENVIRONMENT_KIND)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PasswordEnvironmentOptions {
    username: String,
    variable: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SecretEnvironmentOptions {
    variable: String,
}

enum ConfiguredProfile {
    Provider(ConfiguredProvider),
    PasswordEnvironment { username: String, variable: String },
    SecretEnvironment { variable: String },
}

pub struct ConfiguredCredentials(BTreeMap<String, ConfiguredProfile>);

impl ConfiguredCredentials {
    /// Configure named profiles using only the built-in environment kinds (`password-environment`, `secret-environment`).
    /// Any provider-declared kind fails closed unless registered in `with_providers`.
    pub fn builtins(profiles: &BTreeMap<String, CredentialProfile>) -> Result<Self> {
        Self::with_providers(profiles, &CredentialProfileRegistry::default())
    }

    /// Configure named profiles against the host's registered authentication profile providers.
    pub fn with_providers(
        profiles: &BTreeMap<String, CredentialProfile>,
        registry: &CredentialProfileRegistry,
    ) -> Result<Self> {
        if profiles.len() > MAX_PROFILES {
            return Err(invalid());
        }
        let configured = profiles
            .iter()
            .map(|(name, profile)| {
                if name.is_empty()
                    || name.len() > MAX_PROFILE_NAME_BYTES
                    || !name.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
                {
                    return Err(invalid());
                }
                let entry = match profile.kind.as_str() {
                    PASSWORD_ENVIRONMENT_KIND => {
                        let parsed: PasswordEnvironmentOptions =
                            serde_json::from_value(Value::Object(profile.options.clone())).map_err(|_| invalid())?;
                        if parsed.username.is_empty()
                            || parsed.username.len() > MAX_USERNAME_BYTES
                            || parsed.username.chars().any(char::is_control)
                            || !environment_name(&parsed.variable)
                        {
                            return Err(invalid());
                        }
                        ConfiguredProfile::PasswordEnvironment { username: parsed.username, variable: parsed.variable }
                    }
                    SECRET_ENVIRONMENT_KIND => {
                        let parsed: SecretEnvironmentOptions =
                            serde_json::from_value(Value::Object(profile.options.clone())).map_err(|_| invalid())?;
                        if !environment_name(&parsed.variable) {
                            return Err(invalid());
                        }
                        ConfiguredProfile::SecretEnvironment { variable: parsed.variable }
                    }
                    _ => {
                        let provider = registry.provider(&profile.kind)?;
                        let configured = provider.configure(&profile.options)?;
                        if configured.owner() != &profile.kind {
                            return Err(invalid());
                        }
                        ConfiguredProfile::Provider(configured)
                    }
                };
                Ok((name.clone(), entry))
            })
            .collect::<Result<_>>()?;
        Ok(Self(configured))
    }

    fn profile(&self, name: &str) -> Result<&ConfiguredProfile> {
        self.0.get(name).ok_or_else(invalid)
    }

    pub fn owner_kind(&self, name: &str) -> Result<&str> {
        match self.profile(name)? {
            ConfiguredProfile::Provider(provider) => Ok(provider.owner().as_str()),
            ConfiguredProfile::PasswordEnvironment { .. } => Ok(PASSWORD_ENVIRONMENT_KIND),
            ConfiguredProfile::SecretEnvironment { .. } => Ok(SECRET_ENVIRONMENT_KIND),
        }
    }
}

impl CredentialResolver for ConfiguredCredentials {
    fn access_keys(&self, profile: &str) -> Result<Arc<dyn AccessKeyProvider>> {
        match self.profile(profile)? {
            ConfiguredProfile::Provider(provider) => provider.access_keys.clone().ok_or_else(invalid),
            ConfiguredProfile::PasswordEnvironment { .. } | ConfiguredProfile::SecretEnvironment { .. } => {
                Err(invalid())
            }
        }
    }

    fn bearer(&self, profile: &str) -> Result<Arc<dyn BearerTokenProvider>> {
        match self.profile(profile)? {
            ConfiguredProfile::Provider(provider) => provider.bearer.clone().ok_or_else(invalid),
            ConfiguredProfile::PasswordEnvironment { .. } | ConfiguredProfile::SecretEnvironment { .. } => {
                Err(invalid())
            }
        }
    }

    fn database(&self, profile: &str) -> Result<Arc<dyn DatabaseTokenProvider>> {
        match self.profile(profile)? {
            ConfiguredProfile::Provider(provider) => provider.database.clone().ok_or_else(invalid),
            ConfiguredProfile::PasswordEnvironment { .. } | ConfiguredProfile::SecretEnvironment { .. } => {
                Err(invalid())
            }
        }
    }

    fn validate_password(&self, profile: &str) -> Result<()> {
        match self.profile(profile)? {
            ConfiguredProfile::PasswordEnvironment { .. } => Ok(()),
            ConfiguredProfile::SecretEnvironment { .. } | ConfiguredProfile::Provider(_) => Err(invalid()),
        }
    }

    fn password(&self, profile: &str) -> Result<PasswordCredential> {
        match self.profile(profile)? {
            ConfiguredProfile::PasswordEnvironment { username, variable } => {
                let password = read_env_secret(variable)?;
                Ok(PasswordCredential { username: username.clone(), password })
            }
            ConfiguredProfile::SecretEnvironment { .. } | ConfiguredProfile::Provider(_) => Err(invalid()),
        }
    }

    fn validate_secret(&self, profile: &str) -> Result<()> {
        match self.profile(profile)? {
            ConfiguredProfile::PasswordEnvironment { .. } | ConfiguredProfile::SecretEnvironment { .. } => Ok(()),
            ConfiguredProfile::Provider(_) => Err(invalid()),
        }
    }

    fn secret(&self, profile: &str) -> Result<Secret> {
        match self.profile(profile)? {
            ConfiguredProfile::PasswordEnvironment { variable, .. }
            | ConfiguredProfile::SecretEnvironment { variable } => read_env_secret(variable),
            ConfiguredProfile::Provider(_) => Err(invalid()),
        }
    }
}

fn read_env_secret(variable: &str) -> Result<Secret> {
    let value = std::env::var(variable).map_err(|_| {
        Error::new(ErrorCode::AuthFailed, t!("engine.connection.password_env_unset", variable = variable))
    })?;
    Ok(Secret::new(value))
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

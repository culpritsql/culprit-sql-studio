//! Resolved credential contracts for transport and recovery adapters.

use async_trait::async_trait;
use culprit_model::{AuthKind, Engine, Error, Result, Secret};
use std::sync::Arc;

#[async_trait]
pub trait BearerTokenProvider: Send + Sync {
    async fn bearer_token(&self, resource: &str) -> Result<Secret>;
}

pub struct DatabaseTokenRequest<'a> {
    pub engine: Engine,
    pub host: &'a str,
    pub port: Option<u16>,
    pub username: Option<&'a str>,
    pub region: Option<&'a str>,
}

pub struct DatabaseCredential {
    pub token: Secret,
    pub username: Option<String>,
}
/// Native authentication owns its input requirements, principal metadata and host validation.
#[async_trait]
pub trait DatabaseTokenProvider: Send + Sync {
    fn auth_kind(&self) -> AuthKind;
    async fn database_token(&self, request: DatabaseTokenRequest<'_>) -> Result<DatabaseCredential>;
}

pub struct PasswordCredential {
    pub username: String,
    pub password: Secret,
}

/// Access-key credentials for request-signing protocols. Native adapters own the signing scheme and endpoint policy.
/// Neither credentials nor their providers are serializable or printable.
pub struct AccessKeyCredential {
    pub key_id: Secret,
    pub secret_key: Secret,
    pub session_token: Option<Secret>,
    pub expires_at: Option<std::time::SystemTime>,
}

#[async_trait]
pub trait AccessKeyProvider: Send + Sync {
    async fn access_keys(&self) -> Result<AccessKeyCredential>;
}

/// Named profiles are selected by the host. Validation never acquires a token or reads a password.
pub trait CredentialResolver: Send + Sync {
    fn bearer(&self, profile: &str) -> Result<Arc<dyn BearerTokenProvider>>;
    fn database(&self, profile: &str) -> Result<Arc<dyn DatabaseTokenProvider>>;
    fn validate_password(&self, profile: &str) -> Result<()>;
    fn password(&self, profile: &str) -> Result<PasswordCredential>;
    fn validate_secret(&self, profile: &str) -> Result<()> {
        self.validate_password(profile)
    }
    fn secret(&self, profile: &str) -> Result<Secret> {
        self.password(profile).map(|credential| credential.password)
    }
    fn access_keys(&self, _profile: &str) -> Result<Arc<dyn AccessKeyProvider>> {
        Err(Error::invalid(culprit_model::t!("engine.credentials.invalid_profile")))
    }
}

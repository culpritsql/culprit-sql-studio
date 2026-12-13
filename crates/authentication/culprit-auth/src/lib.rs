//! Credentials are resolved by the embedding runtime; adapters never discover credentials or log token contents.
mod assertion;
pub mod profiles;

pub use assertion::{AssertionUnavailable, read_workload_assertion};

use async_trait::async_trait;
use culprit_model::Result;
pub use culprit_model::{AuthKind, Secret};
pub use culprit_protocol::{
    AccessKeyCredential, AccessKeyProvider, BearerTokenProvider, CredentialResolver, DatabaseCredential,
    DatabaseTokenProvider, DatabaseTokenRequest, PasswordCredential,
};
pub use profiles::{
    ConfiguredCredentials, ConfiguredProvider, CredentialProfile, CredentialProfileKind, CredentialProfileProvider,
    CredentialProfileRegistry, PASSWORD_ENVIRONMENT_KIND, SECRET_ENVIRONMENT_KIND,
};

/// Adapter options projected from the selected route. Missing values use the adapter's own defaults.
#[derive(Clone, Copy, Default)]
pub struct AuthenticationOptions<'a> {
    pub tenant: Option<&'a str>,
    pub client_id: Option<&'a str>,
    pub login: Option<&'a str>,
}

/// An authentication request for an already admitted engine and the endpoint selected by the caller.
pub struct AuthenticationInput<'a> {
    pub request: DatabaseTokenRequest<'a>,
    pub kind: AuthKind,
    pub options: AuthenticationOptions<'a>,
}

/// Make an explicit copy for an authentication adapter's credential cache.
pub fn copy_access_key_credential(credential: &AccessKeyCredential) -> AccessKeyCredential {
    AccessKeyCredential {
        key_id: credential.key_id.copy_secret(),
        secret_key: credential.secret_key.copy_secret(),
        session_token: credential.session_token.as_ref().map(Secret::copy_secret),
        expires_at: credential.expires_at,
    }
}

/// A canonical DNS HTTPS origin. Adapter policy decides which hosts and resources it trusts.
pub fn https_origin(endpoint: &str) -> Option<String> {
    let host = endpoint.strip_prefix("https://")?;
    let host = host.strip_suffix('/').unwrap_or(host);
    if host.len() > 253
        || host.is_empty()
        || host.split('.').any(|part| {
            part.is_empty()
                || part.len() > 63
                || part.starts_with('-')
                || part.ends_with('-')
                || !part.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
    {
        return None;
    }
    Some(format!("https://{}", host.to_ascii_lowercase()))
}

use culprit_model::Error;
use std::{collections::HashMap, sync::Mutex};
pub trait SecretStore: Send + Sync {
    fn get(&self, account: &str) -> Result<Option<Secret>>;
    fn set(&self, account: &str, secret: &Secret) -> Result<()>;
    /// Deleting something that isn't there is not an error.
    fn delete(&self, account: &str) -> Result<()>;
    /// Drop any copy kept in this process (the server rejected it), so the next `get` reads the backing store again.
    fn forget(&self, _account: &str) {}
}

/// Secrets that live as long as the process. Nothing touches the OS keychain.
#[derive(Default)]
pub struct Memory(Mutex<HashMap<String, Secret>>);

impl SecretStore for Memory {
    fn get(&self, account: &str) -> Result<Option<Secret>> {
        Ok(self.0.lock().map_err(|_| Error::internal("secret store poisoned"))?.get(account).map(Secret::copy_secret))
    }

    fn set(&self, account: &str, secret: &Secret) -> Result<()> {
        self.0
            .lock()
            .map_err(|_| Error::internal("secret store poisoned"))?
            .insert(account.into(), secret.copy_secret());
        Ok(())
    }

    fn delete(&self, account: &str) -> Result<()> {
        self.0.lock().map_err(|_| Error::internal("secret store poisoned"))?.remove(account);
        Ok(())
    }
}

/// Isolates a credential provider's stored secrets under its declared kind so one provider can never
/// read, overwrite, forget, or delete another provider's secrets or raw connection passwords.
pub struct ScopedSecretStore<'a> {
    namespace: CredentialProfileKind,
    inner: &'a dyn SecretStore,
}

impl<'a> ScopedSecretStore<'a> {
    pub fn new(namespace: CredentialProfileKind, inner: &'a dyn SecretStore) -> Self {
        Self { namespace, inner }
    }

    fn scoped_account(&self, account: &str) -> Result<String> {
        if account.is_empty() || account.len() > 256 || account.chars().any(char::is_control) {
            return Err(Error::invalid(culprit_model::t!("engine.credentials.invalid_profile")));
        }
        Ok(format!("auth-provider:{}:{account}", self.namespace.as_str()))
    }
}

impl SecretStore for ScopedSecretStore<'_> {
    fn get(&self, account: &str) -> Result<Option<Secret>> {
        self.inner.get(&self.scoped_account(account)?)
    }

    fn set(&self, account: &str, secret: &Secret) -> Result<()> {
        self.inner.set(&self.scoped_account(account)?, secret)
    }

    fn delete(&self, account: &str) -> Result<()> {
        self.inner.delete(&self.scoped_account(account)?)
    }

    fn forget(&self, account: &str) {
        if let Ok(scoped) = self.scoped_account(account) {
            self.inner.forget(&scoped);
        }
    }
}

/// The host owns executable discovery, bounded output and cancellation of the complete process tree.
#[async_trait]
pub trait CommandRunner: Send + Sync {
    async fn output(&self, arguments: &[&str], environment: &[(&str, &str)]) -> Result<std::process::Output>;
}

use serde::{Deserialize, Serialize};
use std::sync::Arc;
/// A process outcome safe to present without exposing either output stream.
pub fn command_failure_status(status: std::process::ExitStatus) -> culprit_model::i18n::Message {
    match status.code() {
        Some(code) => culprit_model::message!(
            "engine.credentials.command_exit",
            code = culprit_model::i18n::MessageValue::Digits(code.to_string())
        ),
        None => culprit_model::message!("engine.credentials.command_terminated"),
    }
}

/// What the person needs to finish a device-code sign-in.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct DeviceCodePrompt {
    pub user_code: String,
    pub verification_uri: String,
    /// The identity provider's instructions, e.g. "To sign in, use a web browser to open the page … and enter the code …".
    pub message: String,
    pub expires_in_secs: u64,
}

/// Device-code sign-in progress, for whoever shows it (the CLI prints, the app opens a dialog).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(tag = "state", rename_all = "lowercase")]
pub enum SignInEvent {
    Code { prompt: DeviceCodePrompt },
    Done,
    Failed { message: String },
}

pub type SignInHandler = Arc<dyn Fn(SignInEvent) + Send + Sync>;

/// A native authentication adapter, including any interactive lifecycle it owns. Headless credential providers
/// remain separate: resolving an unattended profile must never start an interactive sign-in.
#[async_trait]
pub trait DatabaseAuthentication: Send + Sync {
    fn auth_kind(&self) -> AuthKind;
    async fn credential(&self, input: AuthenticationInput<'_>, secrets: &dyn SecretStore)
    -> Result<DatabaseCredential>;
    fn set_sign_in_handler(&self, _handler: Option<SignInHandler>) {}
    fn cancel_sign_in(&self) {}
    fn sign_out(&self, _options: &[AuthenticationOptions<'_>], _secrets: &dyn SecretStore) -> Result<usize> {
        Ok(0)
    }
}

#[async_trait]
pub trait AuthenticationService: Send + Sync {
    async fn credential(&self, input: AuthenticationInput<'_>, secrets: &dyn SecretStore)
    -> Result<DatabaseCredential>;
    fn set_sign_in_handler(&self, handler: Option<SignInHandler>);
    fn cancel_sign_in(&self);
    fn sign_out(&self, options: &[AuthenticationOptions<'_>], secrets: &dyn SecretStore) -> Result<usize>;
}

/// An authenticated native command client. Only the selected adapter interprets native CLI failures.
#[async_trait]
pub trait CommandClient: Send + Sync {
    async fn run(&self, arguments: &[&str]) -> Result<Vec<u8>>;
}

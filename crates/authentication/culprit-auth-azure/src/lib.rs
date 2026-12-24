//! Explicit unattended Azure credentials. No CLI, device-code, refresh-token or keychain fallback.
use culprit_model::{
    Engine, Error, ErrorCode, Result, Secret, authentication_endpoint::entra_host_allowed_for_suffixes, t,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::time::Instant;

pub mod cli;
mod endpoint;
#[cfg(test)]
mod tests;
use endpoint::{IdentityEndpoint, IdentityRequest};

const MAX_AUDIENCES: usize = 16;
const MAX_CONFIGURATION_BYTES: u64 = 16 * 1024;
const REFRESH_MARGIN: Duration = Duration::from_secs(300);
const FAILURE_BACKOFF: Duration = Duration::from_secs(5);
const MAX_TOKEN_BYTES: usize = 32 * 1024;
const MAX_TOKEN_LIFETIME: Duration = Duration::from_secs(24 * 60 * 60);

pub const PROFILE_KIND: &str = "azure";

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AzureProfile {
    pub identity: IdentityConfig,
}

impl AzureProfile {
    pub fn new(identity: IdentityConfig) -> Self {
        Self { identity }
    }

    pub fn into_profile(self) -> culprit_auth::CredentialProfile {
        let mut options = serde_json::Map::new();
        options.insert(
            "identity".into(),
            serde_json::to_value(self.identity).expect("IdentityConfig serialization is infallible"),
        );
        culprit_auth::CredentialProfile::new(culprit_auth::CredentialProfileKind::from_static(PROFILE_KIND), options)
    }
}

/// Registers the `"azure"` credential profile kind with a host's `CredentialProfileRegistry`.
#[derive(Default)]
pub struct AzureProfileProvider;

impl culprit_auth::CredentialProfileProvider for AzureProfileProvider {
    fn kind(&self) -> culprit_auth::CredentialProfileKind {
        culprit_auth::CredentialProfileKind::from_static(PROFILE_KIND)
    }

    fn configure(
        &self,
        options: &serde_json::Map<String, serde_json::Value>,
    ) -> Result<culprit_auth::ConfiguredProvider> {
        let parsed: AzureProfile =
            serde_json::from_value(serde_json::Value::Object(options.clone())).map_err(|_| configuration_error())?;
        let credential = Arc::new(AzureCredential::new(parsed.identity)?);
        Ok(culprit_auth::ConfiguredProvider::new(self.kind()).with_bearer(credential.clone()).with_database(credential))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum IdentityConfig {
    WorkloadIdentity { tenant_id: String, client_id: String, token_file: PathBuf },
    ManagedIdentity { client_id: Option<String> },
}
impl IdentityConfig {
    fn validate(&self) -> Result<()> {
        match self {
            Self::WorkloadIdentity { tenant_id, client_id, token_file }
                if is_guid(tenant_id) && is_guid(client_id) && token_file.is_absolute() =>
            {
                Ok(())
            }
            Self::ManagedIdentity { client_id } if client_id.as_deref().is_none_or(is_guid) => Ok(()),
            _ => Err(configuration_error()),
        }
    }
}
/// An Entra resource, never a caller-supplied token URL. Kusto resources come from validated service metadata.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Audience(String);
impl Audience {
    pub fn database(engine: Engine) -> Result<Self> {
        database_resource(engine).map(|value| Self(value.into()))
    }
    pub fn storage() -> Self {
        Self("https://storage.azure.com/".into())
    }
    pub fn monitor() -> Self {
        Self("https://monitor.azure.com/".into())
    }
    pub fn arm() -> Self {
        Self("https://management.azure.com/".into())
    }
    pub fn resource(&self) -> &str {
        &self.0
    }
}
fn database_resource(engine: Engine) -> Result<&'static str> {
    engine.spec().connection.authentication.and_then(|policy| policy.entra_resource).ok_or_else(configuration_error)
}

struct AccessToken {
    value: culprit_model::Secret,
    refresh_at: Instant,
    expires_at: Instant,
}
#[derive(Default)]
struct CachedIdentity {
    token: Option<AccessToken>,
    failure: Option<(Instant, Error)>,
}
impl CachedIdentity {
    fn token_until(&self, end: fn(&AccessToken) -> Instant) -> Option<culprit_model::Secret> {
        self.token.as_ref().filter(|token| Instant::now() < end(token)).map(|token| token.value.copy_secret())
    }
    /// The identity service can be away for a few minutes, and the last token works until it expires.
    fn token_until_expiry(&self) -> Option<culprit_model::Secret> {
        self.token_until(|token| token.expires_at)
    }
}
type AudienceCache = Arc<tokio::sync::Mutex<CachedIdentity>>;

/// One configured identity owns its audience caches. Changing identity requires a new credential owner.
pub struct AzureCredential {
    config: IdentityConfig,
    endpoint: Arc<dyn IdentityEndpoint>,
    audiences: Mutex<BTreeMap<Audience, AudienceCache>>,
}
/// Exhaustive check (no wildcard arm): adding a secret-bearing variant forces a compile error here and enforces `0o077 == 0`.
#[cfg(unix)]
fn config_carries_secret(config: &IdentityConfig) -> bool {
    match config {
        IdentityConfig::WorkloadIdentity { .. } => false,
        IdentityConfig::ManagedIdentity { .. } => false,
    }
}

#[cfg(unix)]
fn unix_config_mode_allowed(mode: u32, carries_secret: bool) -> bool {
    if mode & 0o022 != 0 {
        return false;
    }
    if carries_secret && mode & 0o077 != 0 {
        return false;
    }
    true
}

impl AzureCredential {
    pub fn from_file(path: &std::path::Path) -> Result<Self> {
        use std::io::Read;
        let mut options = std::fs::OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
            options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        }
        let file = options.open(path).map_err(|_| configuration_error())?;
        let metadata = file.metadata().map_err(|_| configuration_error())?;
        if !metadata.is_file() {
            return Err(configuration_error());
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
            if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err(configuration_error());
            }
        }
        #[cfg(unix)]
        let file_mode = {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            // SAFETY: geteuid takes no arguments and performs no caller-controlled memory access.
            if metadata.uid() != unsafe { libc::geteuid() } {
                return Err(configuration_error());
            }
            let mode = metadata.permissions().mode();
            if !unix_config_mode_allowed(mode, false) {
                return Err(configuration_error());
            }
            mode
        };
        let mut bytes = zeroize::Zeroizing::new(Vec::new());
        file.take(MAX_CONFIGURATION_BYTES + 1).read_to_end(&mut bytes).map_err(|_| configuration_error())?;
        if bytes.len() as u64 > MAX_CONFIGURATION_BYTES {
            return Err(configuration_error());
        }
        let config: IdentityConfig = serde_json::from_slice(&bytes).map_err(|_| configuration_error())?;
        #[cfg(unix)]
        if !unix_config_mode_allowed(file_mode, config_carries_secret(&config)) {
            return Err(configuration_error());
        }
        Self::new(config)
    }
    pub fn new(config: IdentityConfig) -> Result<Self> {
        Self::with_endpoint(config, Arc::new(endpoint::HttpEndpoint))
    }
    fn with_endpoint(config: IdentityConfig, endpoint: Arc<dyn IdentityEndpoint>) -> Result<Self> {
        config.validate()?;
        Ok(Self { config, endpoint, audiences: Mutex::new(BTreeMap::new()) })
    }
    pub async fn token(&self, audience: &Audience) -> Result<culprit_model::Secret> {
        let cache = self.audience(audience)?;
        let mut cache = cache.lock().await;
        if let Some(token) = cache.token_until(|token| token.refresh_at) {
            return Ok(token);
        }
        if let Some((at, failure)) = &cache.failure
            && at.elapsed() < FAILURE_BACKOFF
        {
            return cache.token_until_expiry().ok_or_else(|| failure.clone());
        }
        let started = Instant::now();
        let request = IdentityRequest { config: self.config.clone(), audience: audience.clone() };
        let result = self.endpoint.request(request).await.and_then(|reply| parse_token(reply, audience, started));
        match result {
            Ok(token) => {
                let value = token.value.copy_secret();
                cache.token = Some(token);
                cache.failure = None;
                Ok(value)
            }
            Err(error) => {
                cache.failure = Some((Instant::now(), error.clone()));
                cache.token_until_expiry().ok_or(error)
            }
        }
    }
    fn audience(&self, audience: &Audience) -> Result<AudienceCache> {
        let mut caches = self.audiences.lock().map_err(|_| configuration_error())?;
        if !caches.contains_key(audience) && caches.len() >= MAX_AUDIENCES {
            return Err(configuration_error());
        }
        Ok(caches.entry(audience.clone()).or_default().clone())
    }
    /// Host validation applies before acquisition, including when a token already exists in memory.
    pub async fn database_token(&self, owner: culprit_model::Engine, host: &str) -> Result<culprit_model::Secret> {
        if !entra_host_allowed_for_suffixes(host, owner.spec().entra_allowed_host_suffixes()) {
            return Err(Error::new(
                ErrorCode::PermissionDenied,
                t!("engine.entra.host_refused", host = host, engine = owner.label()),
            ));
        }
        self.token(&Audience::database(owner)?).await
    }
}

fn parse_token(reply: endpoint::IdentityReply, audience: &Audience, started: Instant) -> Result<AccessToken> {
    if reply.status != 200 {
        return Err(authentication_error().with_class(culprit_model::error::FailureClass::Http(reply.failure)));
    }
    if !reply.token_type.as_deref().is_some_and(|value| value.eq_ignore_ascii_case("Bearer")) {
        return Err(authentication_error());
    }
    if reply.resource.as_deref().is_some_and(|resource| resource != audience.resource()) {
        return Err(authentication_error());
    }
    let value = reply
        .access_token
        .filter(|value| {
            let value = value.expose_secret();
            !value.is_empty()
                && value.len() <= MAX_TOKEN_BYTES
                && !value.bytes().any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
        })
        .ok_or_else(authentication_error)?;
    let mut lifetime = reply.expires_in.map(Duration::from_secs).ok_or_else(authentication_error)?;
    if let Some(expires_on) = reply.expires_on.map_err(|()| authentication_error())? {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| authentication_error())?
            .as_secs();
        lifetime = lifetime.min(Duration::from_secs(expires_on.saturating_sub(now)));
    }
    if lifetime.is_zero() || lifetime > MAX_TOKEN_LIFETIME {
        return Err(authentication_error());
    }
    let refresh_at = started + lifetime - REFRESH_MARGIN.min(lifetime / 5);
    if Instant::now() >= refresh_at {
        return Err(authentication_error());
    }
    Ok(AccessToken { value, refresh_at, expires_at: started + lifetime })
}
fn configuration_error() -> Error {
    Error::invalid(t!("engine.identity.invalid_configuration"))
}
fn authentication_error() -> Error {
    Error::new(ErrorCode::AuthFailed, t!("engine.identity.authentication_failed"))
}

#[async_trait::async_trait]
impl culprit_auth::BearerTokenProvider for AzureCredential {
    async fn bearer_token(&self, resource: &str) -> Result<culprit_model::Secret> {
        let fixed = [Audience::storage(), Audience::arm(), Audience::monitor()];
        let audience = if let Some(audience) = fixed.into_iter().find(|a| a.resource() == resource) {
            audience
        } else {
            let origin = culprit_auth::https_origin(resource).ok_or_else(configuration_error)?;
            if origin != resource || !origin.ends_with(".kusto.windows.net") {
                return Err(configuration_error());
            }
            Audience(origin)
        };
        self.token(&audience).await
    }
}
#[async_trait::async_trait]
impl culprit_auth::DatabaseTokenProvider for AzureCredential {
    fn auth_kind(&self) -> culprit_model::AuthKind {
        culprit_model::AuthKind::ENTRA
    }
    async fn database_token(
        &self,
        request: culprit_auth::DatabaseTokenRequest<'_>,
    ) -> Result<culprit_auth::DatabaseCredential> {
        let token = AzureCredential::database_token(self, request.engine, request.host).await?;
        Ok(database_credential(request.engine, token))
    }
}

pub fn is_guid(text: &str) -> bool {
    let parts: Vec<&str> = text.split('-').collect();
    parts.len() == 5
        && [8, 4, 4, 4, 12].iter().zip(&parts).all(|(n, p)| p.len() == *n && p.chars().all(|c| c.is_ascii_hexdigit()))
}

pub mod entra;
pub mod interactive_http;

fn database_credential(engine: Engine, token: Secret) -> culprit_auth::DatabaseCredential {
    let username = engine
        .spec()
        .connection
        .authentication
        .is_some_and(|policy| policy.entra_username_from_token)
        .then(|| entra::token_user(token.expose_secret()))
        .flatten();
    culprit_auth::DatabaseCredential { token, username }
}

#[cfg(test)]
fn test_engine(tag: &'static str) -> Engine {
    let id = culprit_model::EngineId::from_static(tag);
    culprit_portable_roster::builtin_roster().require(&id).unwrap()
}

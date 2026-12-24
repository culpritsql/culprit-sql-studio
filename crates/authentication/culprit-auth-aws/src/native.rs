//! The collector's ambient AWS access keys. Only an unconfigured source advances the chain.
mod http;
#[cfg(test)]
mod tests;

use super::access_keys::{EXPIRY_MARGIN, FAILURE_BACKOFF, checked_keys, system_expiry};
use culprit_auth::{AccessKeyCredential, AccessKeyProvider};
use culprit_model::{Error, ErrorCode, Result, Secret, UtcInstant, parse_utc_instant, t};
use http::{Endpoints, RemoteSource};
use serde::Deserialize;
use std::{
    ffi::OsString,
    path::PathBuf,
    sync::Arc,
    time::{Instant, SystemTime},
};
use tokio::sync::{Mutex, Semaphore};

static REMOTE_REQUESTS: Semaphore = Semaphore::const_new(4);

type Clock = dyn Fn() -> ClockReading + Send + Sync;

enum Source {
    Environment(AccessKeyCredential),
    Remote(Arc<RemoteSource>),
}

impl Source {
    fn from_environment(environment: &impl Fn(&str) -> Option<OsString>) -> Result<Self, ConfigurationError> {
        if let Some(keys) = environment_keys(environment)? {
            return Ok(Self::Environment(keys));
        }
        remote_source(environment).map(|source| Self::Remote(Arc::new(source)))
    }
}

#[derive(Clone, Copy)]
enum ConfigurationError {
    Environment,
    WebIdentity,
    MetadataDisabled,
}

impl ConfigurationError {
    fn error(self) -> Error {
        auth_error(match self {
            Self::Environment => t!("engine.aws.environment_invalid"),
            Self::WebIdentity => t!("engine.aws.web_identity_configuration"),
            Self::MetadataDisabled => t!("engine.aws.metadata_disabled"),
        })
    }
}

#[derive(Clone, Copy)]
struct ClockReading {
    monotonic: Instant,
    wall: SystemTime,
}

impl ClockReading {
    fn now() -> Self {
        Self { monotonic: Instant::now(), wall: SystemTime::now() }
    }
}

struct CachedRemoteKeys {
    credential: AccessKeyCredential,
    refresh_deadline: Instant,
    expiry_deadline: Instant,
}

impl CachedRemoteKeys {
    fn usable_at(&self, now: ClockReading) -> bool {
        now.monotonic < self.refresh_deadline && self.valid_at(now)
    }
    fn valid_at(&self, now: ClockReading) -> bool {
        now.monotonic < self.expiry_deadline && self.credential.expires_at.is_some_and(|expiry| now.wall < expiry)
    }
}

/// Resolves environment, STS web identity and EC2 IMDSv2 access keys on demand.
pub struct NativeAccessKeys {
    source: Result<Source, ConfigurationError>,
    endpoints: Endpoints,
    clock: Arc<Clock>,
    cache: Arc<Mutex<Option<CachedRemoteKeys>>>,
}

impl Default for NativeAccessKeys {
    fn default() -> Self {
        Self::with_environment(|name| std::env::var_os(name), Endpoints::default())
    }
}

impl NativeAccessKeys {
    fn with_environment(environment: impl Fn(&str) -> Option<OsString>, endpoints: Endpoints) -> Self {
        Self {
            source: Source::from_environment(&environment),
            endpoints,
            clock: Arc::new(ClockReading::now),
            cache: Arc::default(),
        }
    }
}

#[async_trait::async_trait]
impl AccessKeyProvider for NativeAccessKeys {
    async fn access_keys(&self) -> Result<AccessKeyCredential> {
        let source = match self.source.as_ref().map_err(|error| error.error())? {
            Source::Environment(keys) => {
                if keys.expires_at.is_some_and(|expiry| (self.clock)().wall >= expiry) {
                    return Err(ConfigurationError::Environment.error());
                }
                return Ok(culprit_auth::copy_access_key_credential(keys));
            }
            Source::Remote(source) => source,
        };
        let mut cache = self.cache.clone().lock_owned().await;
        let now = (self.clock)();
        if let Some(keys) = cache.as_ref().filter(|keys| keys.usable_at(now)) {
            return Ok(culprit_auth::copy_access_key_credential(&keys.credential));
        }

        let permit = REMOTE_REQUESTS.acquire().await.map_err(|_| source.unavailable())?;
        let source = source.clone();
        let endpoints = self.endpoints.clone();
        let clock = self.clock.clone();
        let unavailable = source.unavailable();
        // Once started, the worker owns the refresh lock and permit through native completion, even if the caller drops.
        let language = culprit_model::i18n::LanguageContext::current();
        let refresh = move || {
            let _permit = permit;
            let fetched = source.fetch(&endpoints);
            let acquired = clock();
            let remaining = |keys: &AccessKeyCredential| {
                keys.expires_at?.duration_since(acquired.wall).ok().filter(|remaining| !remaining.is_zero())
            };
            let fetched = fetched.and_then(|keys| match remaining(&keys) {
                Some(remaining) => Ok((keys, remaining)),
                None => Err(source.invalid_credentials()),
            });
            let (keys, remaining) = match fetched {
                Ok(fetched) => fetched,
                Err(error) => {
                    // The identity service can be away for a moment, and the last keys work until they expire.
                    cache.take_if(|last| !last.valid_at(acquired));
                    let last = cache.as_mut().ok_or(error)?;
                    last.refresh_deadline = acquired.monotonic + FAILURE_BACKOFF;
                    return Ok(culprit_auth::copy_access_key_credential(&last.credential));
                }
            };
            let after = |time| acquired.monotonic.checked_add(time);
            let refresh = remaining.checked_sub(EXPIRY_MARGIN).filter(|rest| !rest.is_zero()).and_then(after);
            *cache = refresh.zip(after(remaining)).map(|(refresh_deadline, expiry_deadline)| CachedRemoteKeys {
                credential: culprit_auth::copy_access_key_credential(&keys),
                refresh_deadline,
                expiry_deadline,
            });
            Ok(keys)
        };
        tokio::task::spawn_blocking(move || language.run(refresh)).await.map_err(|_| unavailable)?
    }
}

fn environment_keys(
    environment: &impl Fn(&str) -> Option<OsString>,
) -> Result<Option<AccessKeyCredential>, ConfigurationError> {
    let read = |name| {
        environment(name)
            .map(|value| {
                String::from_utf8(value.into_encoded_bytes()).map(Secret::new).map_err(|error| {
                    drop(Secret::new(error.into_bytes()));
                    ConfigurationError::Environment
                })
            })
            .transpose()
    };
    let (key_id, secret_key, session_token) =
        match (read("AWS_ACCESS_KEY_ID")?, read("AWS_SECRET_ACCESS_KEY")?, read("AWS_SESSION_TOKEN")?) {
            (None, None, None) => return Ok(None),
            (Some(key_id), Some(secret_key), session_token) => (key_id, secret_key, session_token),
            _ => return Err(ConfigurationError::Environment),
        };
    let mut keys = checked_keys(key_id, secret_key, session_token).ok_or(ConfigurationError::Environment)?;
    keys.expires_at = environment("AWS_CREDENTIAL_EXPIRATION")
        .map(|value| {
            value
                .to_str()
                .and_then(|value| parse_utc_instant(value).ok())
                .and_then(system_expiry)
                .ok_or(ConfigurationError::Environment)
        })
        .transpose()?;
    Ok(Some(keys))
}

fn remote_source(environment: &impl Fn(&str) -> Option<OsString>) -> Result<RemoteSource, ConfigurationError> {
    match (environment("AWS_ROLE_ARN"), environment("AWS_WEB_IDENTITY_TOKEN_FILE")) {
        (None, None) => {
            if environment("AWS_EC2_METADATA_DISABLED").is_some_and(|value| value.eq_ignore_ascii_case("true")) {
                return Err(ConfigurationError::MetadataDisabled);
            }
            Ok(RemoteSource::Metadata)
        }
        (Some(role), Some(token_file)) if !token_file.is_empty() => {
            let invalid = ConfigurationError::WebIdentity;
            let role = role.into_string().map_err(|_| invalid)?;
            let region = environment("AWS_REGION").or_else(|| environment("AWS_DEFAULT_REGION"));
            let sts_origin = sts_origin(region, &role).ok_or(invalid)?;
            let session_name = environment("AWS_ROLE_SESSION_NAME")
                .unwrap_or_else(|| OsString::from("culprit-collector"))
                .into_string()
                .ok()
                .filter(|name| (2..=64).contains(&name.len()) && role_name_is_valid(name))
                .ok_or(invalid)?;
            Ok(RemoteSource::WebIdentity { role, token_file: PathBuf::from(token_file), session_name, sts_origin })
        }
        _ => Err(ConfigurationError::WebIdentity),
    }
}

fn sts_origin(region: Option<OsString>, role: &str) -> Option<String> {
    let (partition, rest) = role.strip_prefix("arn:")?.split_once(":iam::")?;
    let (account, name) = rest.split_once(":role/")?;
    if account.len() != 12 || !account.bytes().all(|byte| byte.is_ascii_digit()) || name.is_empty() {
        return None;
    }
    let Some(region) = region else {
        return (partition == "aws").then(|| "https://sts.amazonaws.com".into());
    };
    let region = region.into_string().ok().filter(|region| super::valid_region(region))?;
    let domain = match partition {
        "aws-cn" if region.starts_with("cn-") => "amazonaws.com.cn",
        "aws-us-gov" if region.starts_with("us-gov-") => "amazonaws.com",
        "aws" if !region.starts_with("cn-") && !region.starts_with("us-gov-") => "amazonaws.com",
        _ => return None,
    };
    Some(format!("https://sts.{region}.{domain}"))
}

fn role_name_is_valid(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"+=,.@_-".contains(&byte))
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct TemporaryKeys {
    code: Option<String>,
    access_key_id: Secret,
    secret_access_key: Secret,
    #[serde(alias = "Token")]
    session_token: Secret,
    expiration: UtcInstant,
}

impl TemporaryKeys {
    fn into_credential(self) -> Option<AccessKeyCredential> {
        let mut keys = checked_keys(self.access_key_id, self.secret_access_key, Some(self.session_token))?;
        keys.expires_at = Some(system_expiry(self.expiration.datetime())?);
        Some(keys)
    }
}

fn auth_error(message: String) -> Error {
    Error::new(ErrorCode::AuthFailed, message)
}

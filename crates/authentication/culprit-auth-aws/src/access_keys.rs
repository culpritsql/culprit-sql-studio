//! AWS credential resolution stays in the native authentication adapter. Exports never reach the CLI's user output.
use super::AwsCli;
use chrono::{DateTime, Utc};
use culprit_auth::{AccessKeyCredential, AccessKeyProvider};
use culprit_model::{Error, ErrorCode, Result, Secret, parse_utc_instant, t};
use serde::Deserialize;
use std::time::{Duration, SystemTime};
use zeroize::Zeroizing;

const CACHE_LIFETIME: Duration = Duration::from_secs(300);
pub(super) const EXPIRY_MARGIN: Duration = Duration::from_secs(60);
/// After a failed refresh the last keys are used for this long before anybody asks again.
pub(super) const FAILURE_BACKOFF: Duration = Duration::from_secs(5);
const WINDOWS_EPOCH_OFFSET_SECONDS: i64 = 11_644_473_600;
const WINDOWS_TICKS_PER_SECOND: i64 = 10_000_000;
const NANOS_PER_WINDOWS_TICK: u32 = 100;
pub(super) struct CachedKeys {
    credential: AccessKeyCredential,
    refresh_at: SystemTime,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct ExportedKeys {
    version: u32,
    access_key_id: Secret,
    secret_access_key: Secret,
    session_token: Option<Secret>,
    expiration: Option<String>,
}
#[async_trait::async_trait]
impl AccessKeyProvider for AwsCli {
    async fn access_keys(&self) -> Result<AccessKeyCredential> {
        let mut cached = self.credentials.lock().await;
        if let Some(keys) = cached.as_ref().filter(|keys| keys.refresh_at > SystemTime::now()) {
            return Ok(culprit_auth::copy_access_key_credential(&keys.credential));
        }
        match self.exported_keys().await {
            Ok(keys) => {
                let credential = culprit_auth::copy_access_key_credential(&keys.credential);
                *cached = Some(keys);
                Ok(credential)
            }
            Err(error) => {
                // A sign-in can fail for a moment. Keys that don't say when they expire aren't used again.
                let now = SystemTime::now();
                cached.take_if(|keys| keys.credential.expires_at.is_none_or(|expiry| expiry <= now));
                let keys = cached.as_mut().ok_or(error)?;
                keys.refresh_at = keys.credential.expires_at.map_or(now, |expiry| expiry.min(now + FAILURE_BACKOFF));
                Ok(culprit_auth::copy_access_key_credential(&keys.credential))
            }
        }
    }
}
impl AwsCli {
    async fn exported_keys(&self) -> Result<CachedKeys> {
        let now = SystemTime::now();
        let bytes = Zeroizing::new(self.run(&["configure", "export-credentials", "--format", "process"]).await?);
        let exported: ExportedKeys = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
        if exported.version != 1 {
            return Err(invalid());
        }
        let mut credential = checked_keys(exported.access_key_id, exported.secret_access_key, exported.session_token)
            .ok_or_else(invalid)?;
        credential.expires_at = exported
            .expiration
            .as_deref()
            .map(|text| parse_utc_instant(text).ok().and_then(system_expiry).ok_or_else(invalid))
            .transpose()?;
        if credential.expires_at.is_some_and(|expiry| expiry <= now + EXPIRY_MARGIN) {
            return Err(invalid());
        }
        let refresh_at = credential
            .expires_at
            .and_then(|expiry| expiry.checked_sub(EXPIRY_MARGIN))
            .map_or(now + CACHE_LIFETIME, |expiry| expiry.min(now + CACHE_LIFETIME));
        Ok(CachedKeys { credential, refresh_at })
    }
}
pub(super) fn checked_keys(
    key_id: Secret,
    secret_key: Secret,
    session_token: Option<Secret>,
) -> Option<AccessKeyCredential> {
    let valid = [&key_id, &secret_key]
        .into_iter()
        .chain(session_token.as_ref())
        .all(|value| valid_secret(value.expose_secret()));
    valid.then_some(AccessKeyCredential { key_id, secret_key, session_token, expires_at: None })
}

pub(super) fn system_expiry(expiration: DateTime<Utc>) -> Option<SystemTime> {
    let seconds = expiration.timestamp();
    let nanos = expiration.timestamp_subsec_nanos();

    // Apply the Windows SystemTime range on every host, so that a date before 1601 has the same verdict.
    let windows_seconds = seconds.checked_add(WINDOWS_EPOCH_OFFSET_SECONDS)?;
    if windows_seconds < 0 {
        return None;
    }
    windows_seconds.checked_mul(WINDOWS_TICKS_PER_SECOND)?.checked_add(i64::from(nanos / NANOS_PER_WINDOWS_TICK))?;

    if seconds < 0 {
        SystemTime::UNIX_EPOCH
            .checked_sub(Duration::from_secs(seconds.unsigned_abs()))?
            .checked_add(Duration::from_nanos(u64::from(nanos)))
    } else {
        SystemTime::UNIX_EPOCH.checked_add(Duration::new(seconds as u64, nanos))
    }
}

pub(super) fn valid_secret(value: &str) -> bool {
    !value.is_empty() && value.len() <= 16384 && value.bytes().all(|b| b.is_ascii_graphic())
}
fn invalid() -> Error {
    Error::new(ErrorCode::AuthFailed, t!("engine.aws.invalid_credentials"))
}

#[cfg(test)]
mod tests {
    use super::{AwsCli, CachedKeys, invalid, system_expiry};
    use chrono::{DateTime, Utc};
    use culprit_auth::{AccessKeyCredential, AccessKeyProvider, CommandRunner};
    use culprit_model::{ErrorCode, Result, Secret};
    use std::sync::{Arc, Mutex};
    struct Commands {
        body: Secret<Vec<u8>>,
        arguments: Mutex<Vec<Vec<String>>>,
    }
    #[async_trait::async_trait]
    impl CommandRunner for Commands {
        async fn output(&self, args: &[&str], _: &[(&str, &str)]) -> Result<std::process::Output> {
            self.arguments.lock().unwrap().push(args.iter().map(|s| s.to_string()).collect());
            #[cfg(unix)]
            let status = {
                use std::os::unix::process::ExitStatusExt;
                std::process::ExitStatus::from_raw(0)
            };
            #[cfg(windows)]
            let status = {
                use std::os::windows::process::ExitStatusExt;
                std::process::ExitStatus::from_raw(0)
            };
            tokio::task::yield_now().await;
            Ok(std::process::Output { status, stdout: self.body.expose_secret().to_vec(), stderr: vec![] })
        }
    }
    #[tokio::test]
    async fn one_profile_owns_single_flight_resolution_and_expiring_credentials() {
        let commands = Arc::new(Commands { body: Secret::new(serde_json::to_vec(&serde_json::json!({
            "Version":1, "AccessKeyId":"fixture-key", "SecretAccessKey":"private-secret-canary", "SessionToken":"private-session-canary",
            "Expiration": (chrono::Utc::now()+chrono::Duration::hours(1)).to_rfc3339(),
        })).unwrap()), arguments: Mutex::new(vec![]) });
        let provider = Arc::new(AwsCli::with_profile(commands.clone(), Some("archive-role".into())).unwrap());
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..16 {
            let provider = provider.clone();
            tasks.spawn(async move { provider.access_keys().await.unwrap() });
        }
        while let Some(result) = tasks.join_next().await {
            let credential = result.unwrap();
            assert!(
                credential.session_token.as_ref().map(Secret::expose_secret) == Some("private-session-canary"),
                "credential did not match the fixture"
            );
        }
        let calls = commands.arguments.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0], ["configure", "export-credentials", "--format", "process", "--profile", "archive-role"]);
    }
    #[tokio::test]
    async fn a_failed_export_leaves_keys_in_use_only_until_the_expiry_that_they_name() {
        for (expires_in, used) in [(Some(30), true), (Some(-1), false), (None, false)] {
            let commands = Commands { body: Secret::new(b"not json".to_vec()), arguments: Mutex::new(vec![]) };
            let provider = AwsCli::new(Arc::new(commands));
            let now = std::time::SystemTime::now();
            let expires_at = expires_in.map(|seconds: i64| match u64::try_from(seconds) {
                Ok(seconds) => now + std::time::Duration::from_secs(seconds),
                Err(_) => now - std::time::Duration::from_secs(seconds.unsigned_abs()),
            });
            let credential = AccessKeyCredential {
                key_id: "last-key".into(),
                secret_key: "last-secret".into(),
                session_token: None,
                expires_at,
            };
            *provider.credentials.lock().await = Some(CachedKeys { credential, refresh_at: now });
            let keys = provider.access_keys().await;
            assert_eq!(keys.is_ok_and(|keys| keys.key_id.expose_secret() == "last-key"), used, "{expires_in:?}");
            assert_eq!(provider.credentials.lock().await.is_some(), used, "expired keys don't stay in memory");
        }
    }
    #[tokio::test]
    async fn invalid_or_expired_exports_never_return_or_print_credentials() {
        for body in [
            serde_json::json!({"Version":2,"AccessKeyId":"key","SecretAccessKey":"private-canary"}),
            serde_json::json!({"Version":1,"AccessKeyId":"key","SecretAccessKey":"private-canary","Expiration":"2000-01-01T00:00:00Z"}),
            serde_json::json!({"Version":1,"AccessKeyId":"key","SecretAccessKey":"private-canary","SessionToken":"invalid\nheader"}),
        ] {
            let commands = Arc::new(Commands {
                body: Secret::new(serde_json::to_vec(&body).unwrap()),
                arguments: Mutex::new(vec![]),
            });
            let error = AwsCli::new(commands).access_keys().await.err().unwrap();
            assert_eq!(error.code, ErrorCode::AuthFailed);
            assert!(!format!("{error:?}").contains("private-canary"));
        }
    }

    #[tokio::test]
    async fn cli_expirations_outside_the_portable_range_return_the_fixed_error() {
        for expiration in ["+100000-01-01T00:00:00Z", "1500-01-01T00:00:00Z"] {
            let parsed = expiration.parse::<DateTime<Utc>>().expect("fixture should parse in Chrono");
            assert!(system_expiry(parsed).is_none(), "fixture is outside the portable expiration range");
            let body = serde_json::json!({
                "Version": 1,
                "AccessKeyId": "fixture-key",
                "SecretAccessKey": "fixture-secret",
                "Expiration": expiration,
            });
            let commands = Arc::new(Commands {
                body: Secret::new(serde_json::to_vec(&body).unwrap()),
                arguments: Mutex::new(vec![]),
            });
            let error = AwsCli::new(commands).access_keys().await.err().expect("unrepresentable expiry was accepted");
            assert_eq!(error.code, ErrorCode::AuthFailed);
            assert!(error.message == invalid().message, "CLI returned an unexpected diagnostic");
        }
    }
}

//! Where secrets live: connection passwords (account = the committed password reference) and the Microsoft Entra ID refresh token from
//! device-code sign-in (account = `entra-refresh:<tenant>:<client>`). The OS keychain in normal use; memory for tests,
//! embedders that keep state out of the global config, and `CULPRIT_KEYCHAIN=off`.

use culprit_model::Secret;
use std::collections::HashMap;
use std::sync::Mutex;

use culprit_model::{
    error::{Error, ErrorCode, Result},
    t,
};

pub(crate) const KEYCHAIN_SERVICE: &str = "culprit";

pub use culprit_auth::{Memory, SecretStore};

/// The OS keychain (macOS Keychain, Windows Credential Manager, Secret Service on Linux), service `culprit`.
///
/// Every scan, plan and live refresh opens connections, and on macOS each keychain read by a binary the person hasn't
/// "Always Allow"-ed is a password prompt. So each secret is read at most once per process and kept in memory (wiped
/// when dropped or replaced); the database drivers hold their own copies while connections are open anyway.
#[derive(Default)]
pub struct Keychain(Mutex<HashMap<String, Secret>>);

impl Keychain {
    fn read(&self) -> std::sync::MutexGuard<'_, HashMap<String, Secret>> {
        self.0.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// What to do when there is no keychain to talk to (a headless server, a container, CI) or it refused access.
fn unavailable_hint() -> String {
    if cfg!(target_os = "macos") {
        t!("engine.secrets.unavailable_hint.macos")
    } else if cfg!(windows) {
        t!("engine.secrets.unavailable_hint.windows")
    } else {
        t!("engine.secrets.unavailable_hint.linux")
    }
}

fn keychain_error(error: keyring::Error) -> Error {
    let unavailable = matches!(
        error,
        keyring::Error::NoDefaultStore | keyring::Error::NoStorageAccess(_) | keyring::Error::PlatformFailure(_)
    );
    let e = Error::new(ErrorCode::Internal, t!("engine.secrets.keychain_error", error = error.to_string()));
    if unavailable { e.with_hint(unavailable_hint()) } else { e }
}

impl SecretStore for Keychain {
    fn get(&self, account: &str) -> Result<Option<Secret>> {
        if let Some(secret) = self.read().get(account) {
            return Ok(Some(secret.copy_secret()));
        }
        let entry = keyring::Entry::new(KEYCHAIN_SERVICE, account).map_err(keychain_error)?;
        match entry.get_password() {
            Ok(secret) => {
                let secret = Secret::from(secret);
                self.read().insert(account.to_string(), secret.copy_secret());
                Ok(Some(secret))
            }
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(keychain_error(e)),
        }
    }

    fn set(&self, account: &str, secret: &Secret) -> Result<()> {
        keyring::Entry::new(KEYCHAIN_SERVICE, account)
            .and_then(|e| e.set_password(secret.expose_secret()))
            .map_err(keychain_error)?;
        self.read().insert(account.to_string(), secret.copy_secret());
        Ok(())
    }

    fn forget(&self, account: &str) {
        self.read().remove(account);
    }

    fn delete(&self, account: &str) -> Result<()> {
        self.read().remove(account);
        let entry = keyring::Entry::new(KEYCHAIN_SERVICE, account).map_err(keychain_error)?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(keychain_error(e)),
        }
    }
}

/// The keychain, unless `CULPRIT_KEYCHAIN=off` (tests, CI, scratch configs): then memory only, and passwords come from
/// `--password-env`.
pub fn default_store() -> std::sync::Arc<dyn SecretStore> {
    store_for(keychain_enabled())
}

pub(crate) fn store_for(keychain: bool) -> std::sync::Arc<dyn SecretStore> {
    if keychain { std::sync::Arc::new(Keychain::default()) } else { std::sync::Arc::new(Memory::default()) }
}

pub(crate) fn keychain_enabled() -> bool {
    !std::env::var("CULPRIT_KEYCHAIN").is_ok_and(|v| matches!(v.to_ascii_lowercase().as_str(), "off" | "0" | "false"))
}

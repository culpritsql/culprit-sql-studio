//! Where secrets live: connection passwords (account = the committed password reference) and the Microsoft Entra ID refresh token from
//! device-code sign-in (account = `entra-refresh:<tenant>:<client>`). The OS keychain in normal use; memory for tests,
//! embedders that keep state out of the global config, and `CULPRIT_KEYCHAIN=off`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};

use culprit_model::{
    Secret,
    error::{Error, ErrorCode, Result},
    t,
};
use keyring_core::{CredentialStore, Entry, Error as KeychainError};

pub(crate) const KEYCHAIN_SERVICE: &str = "culprit";

pub use culprit_auth::{Memory, SecretStore};

/// The OS keychain (macOS Keychain, Windows Credential Manager, Secret Service on Linux), service `culprit`.
///
/// Every scan, plan and live refresh opens connections, and on macOS each keychain read by a binary the person hasn't
/// "Always Allow"-ed is a password prompt. So each secret is read at most once per process and kept in memory (wiped
/// when dropped or replaced); the database drivers hold their own copies while connections are open anyway.
#[derive(Default)]
pub struct Keychain(Mutex<KeychainState>);

#[derive(Default)]
struct KeychainState {
    store: Option<Arc<CredentialStore>>,
    passwords: HashMap<String, Secret>,
}

impl Keychain {
    fn lock(&self) -> MutexGuard<'_, KeychainState> {
        self.0.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl KeychainState {
    // Open only when needed. A failed initialization can be retried if the desktop session comes back.
    fn entry(&mut self, account: &str) -> Result<Entry> {
        let store = match &self.store {
            Some(store) => store,
            None => self.store.insert(native_store().map_err(keychain_error)?),
        };
        Entry::new_in_store(store, KEYCHAIN_SERVICE, account).map_err(keychain_error)
    }
}

fn native_store() -> keyring_core::Result<Arc<CredentialStore>> {
    #[cfg(target_os = "macos")]
    {
        Ok(apple_native_keyring_store::keychain::Store::new()?)
    }
    #[cfg(target_os = "windows")]
    {
        Ok(windows_native_keyring_store::Store::new()?)
    }
    #[cfg(all(unix, not(any(target_os = "macos", target_os = "ios", target_os = "android"))))]
    {
        Ok(zbus_secret_service_keyring_store::Store::new()?)
    }
    #[cfg(not(all(any(unix, windows), not(any(target_os = "ios", target_os = "android")))))]
    {
        Err(KeychainError::NoDefaultStore)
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

fn keychain_error(error: KeychainError) -> Error {
    let unavailable = matches!(
        error,
        KeychainError::NoDefaultStore | KeychainError::NoStorageAccess(_) | KeychainError::PlatformFailure(_)
    );
    let e = Error::new(ErrorCode::Internal, t!("engine.secrets.keychain_error", error = error.to_string()));
    if unavailable { e.with_hint(unavailable_hint()) } else { e }
}

impl SecretStore for Keychain {
    fn get(&self, account: &str) -> Result<Option<Secret>> {
        let mut state = self.lock();
        if let Some(secret) = state.passwords.get(account) {
            return Ok(Some(secret.copy_secret()));
        }
        match state.entry(account)?.get_password() {
            Ok(secret) => {
                let secret = Secret::from(secret);
                state.passwords.insert(account.to_string(), secret.copy_secret());
                Ok(Some(secret))
            }
            Err(KeychainError::NoEntry) => Ok(None),
            Err(e) => Err(keychain_error(e)),
        }
    }

    fn set(&self, account: &str, secret: &Secret) -> Result<()> {
        let mut state = self.lock();
        state.entry(account)?.set_password(secret.expose_secret()).map_err(keychain_error)?;
        state.passwords.insert(account.to_string(), secret.copy_secret());
        Ok(())
    }

    fn forget(&self, account: &str) {
        self.lock().passwords.remove(account);
    }

    fn delete(&self, account: &str) -> Result<()> {
        let mut state = self.lock();
        state.passwords.remove(account);
        match state.entry(account)?.delete_credential() {
            Ok(()) | Err(KeychainError::NoEntry) => Ok(()),
            Err(e) => Err(keychain_error(e)),
        }
    }
}

pub(crate) fn store_for(keychain: bool) -> Arc<dyn SecretStore> {
    if keychain { Arc::new(Keychain::default()) } else { Arc::new(Memory::default()) }
}

pub(crate) fn keychain_enabled() -> bool {
    !std::env::var("CULPRIT_KEYCHAIN").is_ok_and(|v| matches!(v.to_ascii_lowercase().as_str(), "off" | "0" | "false"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_entries_preserve_the_service_and_account_and_forget_only_the_cached_password() {
        let store: Arc<CredentialStore> = keyring_core::mock::Store::new().unwrap();
        let keychain = Keychain::default();
        keychain.lock().store = Some(store.clone());
        let entry = Entry::new_in_store(&store, "culprit", "account").unwrap();
        assert!(keychain.get("account").unwrap().is_none());
        keychain.set("account", &Secret::from("first")).unwrap();
        assert_eq!(entry.get_password().unwrap(), "first");
        assert!(keychain.get("another").unwrap().is_none());
        entry.set_password("second").unwrap();
        assert_eq!(keychain.get("account").unwrap().unwrap().expose_secret(), "first");
        keychain.forget("account");
        assert_eq!(keychain.get("account").unwrap().unwrap().expose_secret(), "second");
        keychain.delete("account").unwrap();
        keychain.delete("account").unwrap();
        assert!(keychain.get("account").unwrap().is_none());
        assert!(matches!(entry.get_password(), Err(KeychainError::NoEntry)));
    }

    #[test]
    fn a_failed_write_does_not_replace_a_cached_password() {
        let keychain = Keychain::default();
        keychain.lock().store = Some(keyring_core::mock::Store::new().unwrap());
        keychain.set("account", &Secret::from("saved")).unwrap();
        let entry = keychain.lock().entry("account").unwrap();
        entry.as_any().downcast_ref::<keyring_core::mock::Cred>().unwrap().set_error(KeychainError::NoDefaultStore);
        assert!(keychain.set("account", &Secret::from("unsaved")).is_err());
        assert_eq!(keychain.get("account").unwrap().unwrap().expose_secret(), "saved");
        assert_eq!(entry.get_password().unwrap(), "saved");
    }
}

//! Saved connections: metadata in `connections.toml`. Secrets live in a `secrets::SecretStore` (the OS keychain).

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use culprit_core::{AuthKind, ConnectionSpec, Engine, Environment, Error, Result};
use serde::{Deserialize, Serialize};

use crate::private_fs;

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct StoredConnection {
    /// Immutable connection identity used for report directories and saved-route checks.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub id: String,
    pub engine: Engine,
    pub environment: Environment,
    pub host: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub database: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(default)]
    pub auth: AuthKind,
    /// Read the password from this environment variable instead of the OS keychain (CI, agents).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_env: Option<String>,
    /// The one committed keychain account. Each password write stages a fresh account.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_account: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub options: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh: Option<culprit_core::SshConfig>,
    /// What coding agents may do with this connection (`culprit mcp`); `stats` when unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<crate::agent::AgentAccess>,
    /// A log the application's framework writes (Rails, Django, Entity Framework Core, Phoenix), which scans read the
    /// statements from when the database keeps no history of them (SQLite). An absolute path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query_log: Option<String>,
    /// The person removed the query log: scans don't look for one again.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub no_query_log: bool,
}

impl StoredConnection {
    pub fn spec(&self) -> ConnectionSpec {
        ConnectionSpec {
            engine: Some(self.engine),
            host: self.host.clone(),
            port: self.port,
            database: self.database.clone(),
            user: self.user.clone(),
            auth: self.auth,
            environment: self.environment,
            options: self.options.clone(),
            ssh: self.ssh.clone(),
            transport: None,
            bundled_rds_ca_options: Default::default(),
            password: None,
            token: None,
        }
    }
}

#[derive(Serialize, Deserialize, Default)]
struct ConnectionsFile {
    #[serde(default)]
    connections: BTreeMap<String, StoredConnection>,
    /// Register accounts before writing a secret. Accounts without a committed row can be collected after a crash.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    password_accounts: BTreeSet<String>,
    /// Only the password-edit lock holder can reserve or consume a staged new connection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    new_connection_reservation: Option<NewConnectionReservation>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct NewConnectionReservation {
    id: String,
    account: String,
}

pub struct Paths {
    pub config: PathBuf,
    pub data: PathBuf,
}

impl Paths {
    /// `CULPRIT_HOME` puts everything in one directory; otherwise XDG-style config and data directories.
    pub fn resolve() -> Result<Paths> {
        if let Some(home) = std::env::var_os("CULPRIT_HOME") {
            let home = PathBuf::from(home);
            return Ok(Paths { config: home.clone(), data: home });
        }
        let config = xdg("XDG_CONFIG_HOME", ".config", dirs::config_dir)?;
        let data = xdg("XDG_DATA_HOME", ".local/share", dirs::data_dir)?;
        Ok(Paths { config: config.join("culprit"), data: data.join("culprit") })
    }

    pub fn connections_file(&self) -> PathBuf {
        self.config.join("connections.toml")
    }

    pub fn reports_dir(&self, connection: &str) -> PathBuf {
        self.data.join("reports").join(safe_file_name(connection))
    }

    /// Where reports of removed connections go when their name is given to another connection. No connection's folder
    /// starts with a dot, so this is never one.
    pub fn removed_reports_dir(&self) -> PathBuf {
        self.data.join("reports").join(".removed")
    }
}

fn xdg(var: &str, unix_default: &str, fallback: fn() -> Option<PathBuf>) -> Result<PathBuf> {
    if let Some(v) = std::env::var_os(var).filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(v));
    }
    if cfg!(windows) {
        return fallback().ok_or_else(|| Error::internal(culprit_core::t!("engine.store.no_data_dir")));
    }
    dirs::home_dir()
        .map(|h| h.join(unix_default))
        .ok_or_else(|| Error::internal(culprit_core::t!("engine.store.no_home_dir")))
}

pub fn safe_file_name(name: &str) -> String {
    let safe = report_file_component(name);
    if cfg!(windows) { windows_safe(safe) } else { safe }
}

/// Compare report ownership across supported filesystems. Keep the directory's spelling when opening it.
pub(crate) fn report_key(id: &str) -> String {
    windows_safe(report_file_component(id)).to_ascii_lowercase()
}

fn report_file_component(name: &str) -> String {
    let mut safe: String = name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' { c } else { '_' })
        .collect();
    // `.` and `..` are the directory itself and its parent; a leading dot also hides the folder. Never produce either.
    if safe.starts_with('.') || safe.is_empty() {
        safe.insert(0, '_');
    }
    safe
}

/// Windows reserves device names (CON, NUL, COM1…) whatever the extension, and drops a trailing dot. Only applied on
/// Windows, so existing report folders elsewhere keep their names.
pub(crate) fn windows_safe(mut name: String) -> String {
    let stem = name.split('.').next().unwrap_or_default().to_ascii_uppercase();
    let numbered =
        stem.len() == 4 && (stem.starts_with("COM") || stem.starts_with("LPT")) && stem.as_bytes()[3].is_ascii_digit();
    if numbered || ["CON", "PRN", "AUX", "NUL"].contains(&stem.as_str()) {
        name.insert(0, '_');
    }
    if name.ends_with('.') {
        name.push('_');
    }
    name
}

pub fn new_connection_id() -> String {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut bytes = [0u8; 16];
    if SystemRandom::new().fill(&mut bytes).is_ok() {
        let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        return format!("conn-{hex}");
    }
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    let fallback = format!("conn-{}-{now}-{seq}", std::process::id());
    format!("conn-{}", &culprit_core::telemetry::digest(fallback.as_bytes())[..32])
}

pub fn validate_name(name: &str) -> Result<()> {
    // No leading dot: names become folder names, and `.`/`..` would point at the reports folder itself or its parent.
    let ok = !name.is_empty()
        && name.len() <= 64
        && !name.starts_with('.')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.');
    if ok {
        return Ok(());
    }
    Err(Error::invalid(culprit_core::t!("engine.store.bad_name", name = name))
        .with_hint(culprit_core::t!("engine.store.bad_name_hint")))
}

pub struct Store {
    file: PathBuf,
}

pub(crate) fn connection_not_found(name: &str) -> Error {
    Error::not_found(culprit_core::t!("engine.store.not_found", name = name))
        .with_hint(culprit_core::t!("engine.store.not_found_hint"))
}

impl Store {
    pub fn new(paths: &Paths) -> Store {
        Store { file: paths.connections_file() }
    }

    fn load(&self) -> Result<ConnectionsFile> {
        let text = match fs::read_to_string(&self.file) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(ConnectionsFile::default()),
            Err(error) => return Err(io_error(&self.file, error)),
        };
        let mut parsed: ConnectionsFile = toml::from_str(&text).map_err(|e| {
            Error::invalid(culprit_core::t!(
                "engine.store.file_invalid",
                file = self.file.display().to_string(),
                why = e.to_string()
            ))
        })?;
        for (name, conn) in &mut parsed.connections {
            if conn.id.is_empty() {
                conn.id = safe_file_name(name);
            } else {
                validate_name(&conn.id)?;
            }
        }
        self.validate_bindings(&parsed)?;
        for account in &parsed.password_accounts {
            validate_name(account)?;
        }
        Ok(parsed)
    }

    fn save(&self, file: &ConnectionsFile) -> Result<()> {
        self.validate_bindings(file)?;
        if let Some(dir) = self.file.parent() {
            private_fs::create_dir(dir).map_err(|e| io_error(dir, e))?;
        }
        let text = toml::to_string_pretty(file).map_err(|e| Error::internal(e.to_string()))?;
        private_fs::write_atomic(&self.file, text.as_bytes()).map_err(|e| io_error(&self.file, e))
    }

    fn validate_bindings(&self, file: &ConnectionsFile) -> Result<()> {
        let mut ids = BTreeSet::new();
        let mut report_keys = BTreeSet::new();
        let mut accounts = BTreeSet::new();
        for (alias, row) in &file.connections {
            let id = if row.id.is_empty() { Cow::Owned(safe_file_name(alias)) } else { Cow::Borrowed(row.id.as_str()) };
            let valid_account = row
                .password_account
                .as_ref()
                .is_none_or(|account| file.password_accounts.contains(account) && accounts.insert(account));
            if !report_keys.insert(report_key(&id)) || !ids.insert(id) || !valid_account {
                return Err(self.disputed_id());
            }
        }
        if let Some(reservation) = &file.new_connection_reservation {
            validate_name(&reservation.id)?;
            if ids.contains(reservation.id.as_str())
                || report_keys.contains(&report_key(&reservation.id))
                || accounts.contains(&reservation.account)
                || !file.password_accounts.contains(&reservation.account)
            {
                return Err(self.disputed_id());
            }
        }
        Ok(())
    }

    /// Validate the complete store without selecting a connection.
    pub fn check_integrity(&self) -> Result<()> {
        self.load().map(drop)
    }

    fn disputed_id(&self) -> Error {
        Error::invalid(culprit_core::t!(
            "engine.store.file_invalid",
            file = self.file.display().to_string(),
            why = std::io::Error::from(std::io::ErrorKind::AlreadyExists).to_string(),
        ))
        .with_hint(culprit_core::message!("engine.store.disputed_id_hint"))
    }

    pub fn list(&self) -> Result<Vec<(String, StoredConnection)>> {
        Ok(self.load()?.connections.into_iter().collect())
    }

    pub fn get(&self, name: &str) -> Result<StoredConnection> {
        self.load()?.connections.remove(name).ok_or_else(|| connection_not_found(name))
    }

    pub fn get_optional(&self, name: &str) -> Result<Option<StoredConnection>> {
        Ok(self.load()?.connections.remove(name))
    }

    pub fn put(&self, name: &str, mut connection: StoredConnection) -> Result<()> {
        let _lock = private_fs::lock(&self.file).map_err(|e| io_error(&self.file, e))?;
        validate_name(name)?;
        if connection.id.is_empty() {
            connection.id = new_connection_id();
        } else {
            validate_name(&connection.id)?;
        }
        let mut file = self.load()?;
        if connection.password_account.as_ref().is_some_and(|account| {
            !file
                .connections
                .get(name)
                .is_some_and(|old| old.id == connection.id && old.password_account.as_ref() == Some(account))
        }) {
            return Err(culprit_core::SessionActionTarget::changed());
        }
        file.connections.insert(name.to_string(), connection);
        self.save(&file)
    }

    pub(crate) fn insert_or_replace(
        &self,
        name: &str,
        mut connection: StoredConnection,
        replace: bool,
    ) -> Result<Option<StoredConnection>> {
        let _lock = private_fs::lock(&self.file).map_err(|e| io_error(&self.file, e))?;
        validate_name(name)?;
        if connection.id.is_empty() {
            connection.id = new_connection_id();
        } else {
            validate_name(&connection.id)?;
        }
        let mut file = self.load()?;
        if !replace && file.connections.contains_key(name) {
            return Err(Error::invalid(culprit_core::t!("engine.connection.name_taken", name = name))
                .with_hint(culprit_core::t!("engine.connection.replace_hint")));
        }
        if let Some(reservation) = &file.new_connection_reservation
            && reservation.id == connection.id
            && connection.password_account.as_ref() == Some(&reservation.account)
        {
            file.new_connection_reservation = None;
        }
        let previous = file.connections.insert(name.to_string(), connection);
        self.save(&file)?;
        Ok(previous)
    }

    pub(crate) fn insert_batch(
        &self,
        mut rows: Vec<(String, StoredConnection)>,
    ) -> Result<Vec<(String, StoredConnection)>> {
        if rows.is_empty() {
            return Ok(rows);
        }
        let _lock = private_fs::lock(&self.file).map_err(|e| io_error(&self.file, e))?;
        let mut file = self.load()?;
        for (name, connection) in &mut rows {
            validate_name(name)?;
            if file.connections.contains_key(name) {
                return Err(Error::invalid(culprit_core::t!("engine.connection.name_taken", name = name.as_str()))
                    .with_hint(culprit_core::t!("engine.connection.name_taken_hint")));
            }
            if connection.id.is_empty() {
                connection.id = new_connection_id();
            } else {
                validate_name(&connection.id)?;
            }
            file.connections.insert(name.clone(), connection.clone());
        }
        self.save(&file)?;
        Ok(rows)
    }

    pub fn update(&self, name: &str, edit: impl FnOnce(&mut StoredConnection)) -> Result<()> {
        self.try_update(name, |stored| {
            let account = stored.password_account.clone();
            let id = stored.id.clone();
            edit(stored);
            if stored.password_account.is_some() && (stored.password_account != account || stored.id != id) {
                return Err(culprit_core::SessionActionTarget::changed());
            }
            Ok(())
        })
    }

    pub(crate) fn try_update<T>(&self, name: &str, edit: impl FnOnce(&mut StoredConnection) -> Result<T>) -> Result<T> {
        let _lock = private_fs::lock(&self.file).map_err(|e| io_error(&self.file, e))?;
        let mut file = self.load()?;
        let stored = file
            .connections
            .get_mut(name)
            .ok_or_else(|| Error::not_found(culprit_core::t!("engine.store.not_found", name = name)))?;
        let result = edit(stored)?;
        self.save(&file)?;
        Ok(result)
    }

    /// Serialize keychain staging and cleanup independently of the connection metadata's writer lock.
    pub(crate) fn lock_password_edits(&self) -> Result<std::fs::File> {
        let path = self.file.with_extension("password-edits");
        private_fs::lock(&path).map_err(|error| io_error(&path, error))
    }

    pub(crate) fn try_lock_password_edits(&self) -> Result<Option<std::fs::File>> {
        let path = self.file.with_extension("password-edits");
        private_fs::try_lock(&path).map_err(|error| io_error(&path, error))
    }

    #[cfg(test)]
    pub(crate) fn stage_password_account(&self) -> Result<String> {
        self.stage_password_account_for(None)
    }

    pub(crate) fn stage_password_account_for(&self, new_id: Option<&str>) -> Result<String> {
        let _lock = private_fs::lock(&self.file).map_err(|error| io_error(&self.file, error))?;
        let mut file = self.load()?;
        let account = format!("password-{}", new_connection_id());
        if !file.password_accounts.insert(account.clone()) {
            return Err(culprit_core::SessionActionTarget::changed());
        }
        file.new_connection_reservation =
            new_id.map(|id| NewConnectionReservation { id: id.into(), account: account.clone() });
        self.save(&file)?;
        Ok(account)
    }

    pub(crate) fn unclaimed_password_accounts(&self) -> Result<Vec<String>> {
        let file = self.load()?;
        let claimed =
            file.connections.values().filter_map(|row| row.password_account.as_ref()).collect::<BTreeSet<_>>();
        Ok(file.password_accounts.iter().filter(|account| !claimed.contains(account)).cloned().collect())
    }

    pub(crate) fn finish_password_cleanup(&self, account: &str) -> Result<()> {
        let _lock = private_fs::lock(&self.file).map_err(|error| io_error(&self.file, error))?;
        let mut file = self.load()?;
        if file.connections.values().any(|row| row.password_account.as_deref() == Some(account)) {
            return Err(culprit_core::SessionActionTarget::changed());
        }
        if file.password_accounts.remove(account) {
            if file.new_connection_reservation.as_ref().is_some_and(|reserved| reserved.account == account) {
                file.new_connection_reservation = None;
            }
            self.save(&file)?;
        }
        Ok(())
    }

    pub fn rename(&self, old: &str, new: &str) -> Result<()> {
        let _lock = private_fs::lock(&self.file).map_err(|e| io_error(&self.file, e))?;
        validate_name(new)?;
        let mut file = self.load()?;
        if file.connections.contains_key(new) {
            return Err(Error::invalid(culprit_core::t!("engine.store.exists", name = new)));
        }
        let connection = file
            .connections
            .remove(old)
            .ok_or_else(|| Error::not_found(culprit_core::t!("engine.store.not_found", name = old)))?;
        file.connections.insert(new.to_string(), connection);
        self.save(&file)
    }

    pub fn remove(&self, name: &str) -> Result<StoredConnection> {
        let _lock = private_fs::lock(&self.file).map_err(|e| io_error(&self.file, e))?;
        let mut file = self.load()?;
        let removed = file.connections.remove(name).ok_or_else(|| connection_not_found(name))?;
        self.save(&file)?;
        Ok(removed)
    }
}

fn io_error(path: &Path, error: std::io::Error) -> Error {
    Error::internal(format!("{}: {error}", path.display()))
}

#[cfg(test)]
mod name_tests {
    use super::{safe_file_name, validate_name};

    #[test]
    fn names_never_leave_the_reports_folder() {
        for bad in [".", "..", ".hidden", "", "a/b", "a\\b"] {
            assert!(validate_name(bad).is_err(), "{bad:?}");
        }
        assert!(validate_name("shop-staging.eu").is_ok());
        // Whatever the platform's extra rules, a folder name is never empty and never starts with a dot.
        for name in ["..", ".", "", "../x", ".hidden"] {
            let safe = safe_file_name(name);
            assert!(!safe.is_empty() && !safe.starts_with('.') && !safe.contains('/'), "{name:?} -> {safe:?}");
        }
        assert_eq!(safe_file_name("shop-staging"), "shop-staging");
    }
}

#[cfg(test)]
mod windows_names {
    use super::windows_safe;

    #[test]
    fn device_names_and_trailing_dots_get_a_safe_spelling() {
        for (name, safe) in [
            ("con", "_con"),
            ("NUL.json", "_NUL.json"),
            ("com1", "_com1"),
            ("lpt9.x", "_lpt9.x"),
            ("console", "console"),
            ("com10", "com10"),
            ("shop.", "shop._"),
            ("shop-staging", "shop-staging"),
        ] {
            assert_eq!(windows_safe(name.to_string()), safe, "{name}");
        }
    }
}

#[cfg(test)]
mod identity_tests {
    use super::*;
    use culprit_core::ErrorCode;

    const ROW: &str = "id = 'shared-id'\nengine = 'sqlite'\nenvironment = 'local'\nhost = ''\n";

    #[test]
    fn loading_duplicate_connection_ids_refuses_the_file_without_rewriting_it() {
        let directory = tempfile::tempdir().unwrap();
        let store = Store { file: directory.path().join("connections.toml") };
        let original = format!("[connections.first]\n{ROW}[connections.second]\n{ROW}");
        fs::write(&store.file, &original).unwrap();

        assert_eq!(store.list().unwrap_err().code, ErrorCode::InvalidInput);
        assert_eq!(fs::read_to_string(&store.file).unwrap(), original);
    }

    #[test]
    fn putting_a_duplicate_connection_id_preserves_the_original_file() {
        let directory = tempfile::tempdir().unwrap();
        let store = Store { file: directory.path().join("connections.toml") };
        let original: StoredConnection = toml::from_str(ROW).unwrap();
        store.put("first", original.clone()).unwrap();
        let before = fs::read(&store.file).unwrap();

        assert_eq!(store.put("second", original.clone()).unwrap_err().code, ErrorCode::InvalidInput);
        assert_eq!(fs::read(&store.file).unwrap(), before);

        let updated = StoredConnection { environment: Environment::Production, ..original };
        store.put("first", updated).unwrap();
        let rows = store.list().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].1.environment, Environment::Production);
    }
    #[test]
    fn report_directory_keys_are_unique_on_load_and_save() {
        for (first, second) in [("Shared-id", "shared-id"), ("NUL", "_NUL"), ("orders.", "orders._")] {
            let directory = tempfile::tempdir().unwrap();
            let store = Store { file: directory.path().join("connections.toml") };
            let row = |id: &str| -> StoredConnection { toml::from_str(&ROW.replace("shared-id", id)).unwrap() };
            store.put("first", row(first)).unwrap();
            store.put("independent", row("other-id")).unwrap();
            let before = fs::read(&store.file).unwrap();

            let rejected = store.put("second", row(second));
            assert!(rejected.is_err(), "{first} and {second} claimed one report directory");
            assert_eq!(rejected.unwrap_err().code, ErrorCode::InvalidInput);
            assert_eq!(fs::read(&store.file).unwrap(), before);

            let conflicting = format!(
                "[connections.first]\n{}[connections.second]\n{}",
                ROW.replace("shared-id", first),
                ROW.replace("shared-id", second)
            );
            fs::write(&store.file, &conflicting).unwrap();
            assert_eq!(store.list().unwrap_err().code, ErrorCode::InvalidInput);
            assert_eq!(fs::read_to_string(&store.file).unwrap(), conflicting);
        }
    }
    #[test]
    fn a_disputed_identity_tells_the_local_owner_how_to_recover() {
        let home = tempfile::tempdir().unwrap();
        let store = Store { file: home.path().join("connections.toml") };
        let original = format!("[connections.first]\n{ROW}[connections.second]\n{ROW}");
        fs::write(&store.file, &original).unwrap();
        let error = culprit_core::i18n::scope("en", || store.list().unwrap_err());
        assert_eq!(error.code, ErrorCode::InvalidInput);
        assert_eq!(
            error.hint.as_deref(),
            Some(
                "Back up the connections file, then repair or restore it offline. Culprit has left the disputed connection’s reports and passwords untouched."
            )
        );
        assert_eq!(fs::read_to_string(&store.file).unwrap(), original);
    }
}

#[cfg(test)]
mod concurrent_tests {
    use super::*;
    use std::sync::{Arc, Barrier};

    #[test]
    fn public_metadata_writes_cannot_publish_a_staged_account() {
        let home = tempfile::tempdir().unwrap();
        let file = home.path().join("connections.toml");
        let store = Store { file };
        let row: StoredConnection =
            toml::from_str("engine='postgres'\nhost='fixture.invalid'\nenvironment='local'\n").unwrap();
        store.put("orders", row).unwrap();
        let account = store.stage_password_account().unwrap();
        let original = store.get("orders").unwrap();
        let mut altered = original.clone();
        altered.password_account = Some(account.clone());
        assert!(store.put("orders", altered).is_err());
        assert!(store.update("orders", |row| row.password_account = Some(account.clone())).is_err());
        assert!(store.get("orders").unwrap().password_account.is_none());
        assert_eq!(store.unclaimed_password_accounts().unwrap(), [account]);
    }

    #[test]
    fn independent_stores_do_not_lose_concurrent_updates() {
        let root = std::env::temp_dir().join(format!("culprit-stores-{}", std::process::id()));
        private_fs::create_dir(&root).unwrap();
        let file = root.join("connections.toml");
        let barrier = Arc::new(Barrier::new(8));
        let workers: Vec<_> = (0..8)
            .map(|i| {
                let (file, barrier) = (file.clone(), barrier.clone());
                std::thread::spawn(move || {
                    let store = Store { file };
                    barrier.wait();
                    for n in 0..8 {
                        let connection = toml::from_str("engine='sqlite'\nenvironment='local'\nhost=''\n").unwrap();
                        store.put(&format!("c{i}-{n}"), connection).unwrap();
                    }
                    store.update(&format!("c{i}-0"), |c| c.environment = Environment::Production).unwrap();
                })
            })
            .collect();
        for worker in workers {
            worker.join().unwrap();
        }
        let store = Store { file };
        assert_eq!(store.list().unwrap().len(), 64);
        for i in 0..8 {
            assert_eq!(store.get(&format!("c{i}-0")).unwrap().environment, Environment::Production);
        }
        fs::remove_dir_all(root).unwrap();
    }
}

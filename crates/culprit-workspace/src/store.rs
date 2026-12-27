//! Saved connections: metadata in `connections.toml`. Secrets live in a `secrets::SecretStore` (the OS keychain).

use crate::private_fs::io_error;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use culprit_model::{
    AuthKind, EngineId, Environment,
    error::{Error, Result},
};
use culprit_protocol::connection::ConnectionSpec;
use serde::{Deserialize, Serialize};

use crate::private_fs;

const MAX_CONNECTIONS_BYTES: u64 = 4 * 1024 * 1024;

mod generations;
use generations::Generations;
mod password_accounts;
use password_accounts::PasswordAccounts;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct StoredConnection {
    /// Connection identity for report directories and saved-route checks. Declarative rows can omit it to use the alias.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub id: String,
    /// Assigned by the workspace's authority state, separate from the declarative connection file.
    #[serde(skip)]
    pub generation: String,
    pub engine: EngineId,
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
    pub ssh: Option<culprit_protocol::connection::SshConfig>,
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
    /// Metadata edits compare the complete saved row, including its generation. Collector
    /// qualifications govern live reads and cannot prevent a local access revocation.
    pub(crate) fn require_unchanged(&self, selected: &Self) -> Result<()> {
        if self != selected {
            return Err(culprit_protocol::SessionActionTarget::changed());
        }
        Ok(())
    }

    /// Declarative connections can retain an ID when retargeted. Include the logical endpoint
    /// and login, leaving alias, credentials, permissions and display settings out of the key.
    pub(crate) fn preference_scope(&self) -> String {
        let target = serde_json::json!([
            "culprit.preferences.v1",
            self.id,
            self.engine,
            self.host,
            self.port,
            self.database,
            self.user,
            self.ssh.as_ref().map(|ssh| (&ssh.destination, ssh.port)),
        ]);
        culprit_model::Digest::sha256(target.to_string().as_bytes()).into_string()
    }

    pub(crate) fn require_scope(&self, expected: &str) -> Result<()> {
        if self.preference_scope() != expected {
            return Err(culprit_model::error_detail::CollectionStop::SourceChanged.error());
        }
        Ok(())
    }

    pub fn spec(&self) -> ConnectionSpec {
        ConnectionSpec {
            engine: Some(self.engine.clone()),
            host: self.host.clone(),
            port: self.port,
            database: self.database.clone(),
            user: self.user.clone(),
            auth: self.auth.clone(),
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
#[serde(deny_unknown_fields)]
struct ConnectionsFile {
    // The local bytes this write would replace. The declaration itself never carries the witness.
    #[serde(skip)]
    observed: Option<String>,
    #[serde(default)]
    connections: BTreeMap<String, StoredConnection>,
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
        return fallback().ok_or_else(|| Error::internal(culprit_model::t!("engine.store.no_data_dir")));
    }
    dirs::home_dir()
        .map(|h| h.join(unix_default))
        .ok_or_else(|| Error::internal(culprit_model::t!("engine.store.no_home_dir")))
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

pub fn new_connection_id() -> Result<String> {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut bytes = [0u8; 16];
    #[cfg(test)]
    if DENY_ID_RANDOMNESS.get() {
        return Err(Error::internal(culprit_model::t!("engine.agent.no_randomness")));
    }
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| Error::internal(culprit_model::t!("engine.agent.no_randomness")))?;
    let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    Ok(format!("conn-{hex}"))
}

#[cfg(test)]
thread_local! {
    pub(crate) static DENY_ID_RANDOMNESS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    pub(crate) static FAIL_NEXT_DECLARATION_SYNC: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static BEFORE_DECLARATION_PUBLISH: std::cell::Cell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::Cell::new(None) };
}

pub fn validate_name(name: &str) -> Result<()> {
    culprit_model::ConnectionName::parse(name).map(|_| ())
}

pub struct Store {
    file: PathBuf,
}

/// Publication is irreversible from the caller's perspective. A later directory sync
/// failure leaves the new declaration visible, with durability still unconfirmed.
pub(crate) struct Published<T> {
    pub value: T,
    pub directory_sync: std::io::Result<()>,
}

impl Published<()> {
    fn with_value<T>(self, value: T) -> Published<T> {
        Published { value, directory_sync: self.directory_sync }
    }
}

impl<T> Published<T> {
    fn require_sync(self, path: &Path) -> Result<T> {
        self.directory_sync
            .map_err(|error| io_error(path, error).with_hint(culprit_model::t!("engine.store.sync_unconfirmed")))?;
        Ok(self.value)
    }
}

fn declaration_sync(result: std::io::Result<()>) -> std::io::Result<()> {
    #[cfg(test)]
    if FAIL_NEXT_DECLARATION_SYNC.replace(false) {
        return Err(std::io::ErrorKind::Other.into());
    }
    result
}

#[doc(hidden)]
pub fn connection_store_failure(error: Error) -> Error {
    let error = error.with_detail(culprit_model::ErrorDetail::ConnectionStoreUnreadable);
    culprit_model::locate_error!(error, "workspace.connection_store.read")
}

/// A required saved-row read failed, independently of the requested alias or operation.
pub fn is_connection_store_failure(error: &Error) -> bool {
    error.detail == Some(culprit_model::ErrorDetail::ConnectionStoreUnreadable)
}

/// Counts how often a saved connection is found by its name. Work that finds it twice can reach two different servers,
/// because the name may have moved in between.
#[cfg(any(test, feature = "test-support"))]
pub mod name_lookups {
    use super::{Path, PathBuf, Paths};
    use std::{collections::BTreeMap, sync::Mutex};

    static LOOKUPS: Mutex<BTreeMap<(PathBuf, String), usize>> = Mutex::new(BTreeMap::new());

    pub(super) fn record(file: &Path, name: &str) {
        *LOOKUPS.lock().unwrap().entry((file.to_owned(), name.to_owned())).or_default() += 1;
    }

    /// The lookups of `name` since the last call, in the workspace kept in `directory`.
    pub fn take(directory: &Path, name: &str) -> usize {
        let paths = Paths { config: directory.to_owned(), data: directory.to_owned() };
        LOOKUPS.lock().unwrap().remove(&(paths.connections_file(), name.to_owned())).unwrap_or(0)
    }
}

pub(crate) fn connection_not_found(name: &str) -> Error {
    Error::not_found(culprit_model::t!("engine.store.not_found", name = name))
        .with_hint(culprit_model::t!("engine.store.not_found_hint"))
        .with_detail(culprit_model::ErrorDetail::ConnectionNotFound)
}

/// Also when the name belongs to another connection by now, or to one that the caller may not read. A caller that
/// wasn't told more can't learn it here.
pub(crate) fn is_connection_not_found(error: &Error) -> bool {
    error.detail == Some(culprit_model::ErrorDetail::ConnectionNotFound)
}

impl Store {
    pub fn new(paths: &Paths) -> Store {
        Store { file: paths.connections_file() }
    }

    fn load(&self) -> Result<ConnectionsFile> {
        let (mut file, digest) = self.load_declaration()?;
        if Generations::beside(&self.file).attach_unchanged(&mut file.connections, &digest)? {
            return Ok(file);
        }
        let _lock = private_fs::lock(&self.file).map_err(|e| io_error(&self.file, e))?;
        self.load_locked()
    }

    fn load_locked(&self) -> Result<ConnectionsFile> {
        let (mut file, digest) = self.load_declaration()?;
        Generations::beside(&self.file).reconcile(&mut file.connections, &digest, &BTreeSet::new())?;
        Ok(file)
    }

    fn load_declaration(&self) -> Result<(ConnectionsFile, String)> {
        self.read_declaration().map_err(connection_store_failure)
    }

    fn read_declaration(&self) -> Result<(ConnectionsFile, String)> {
        let text = match private_fs::read_regular_string_bounded(&self.file, MAX_CONNECTIONS_BYTES) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                if !PasswordAccounts::load(self)?.is_empty() {
                    return Err(self.disputed_id());
                }
                return Ok((ConnectionsFile::default(), culprit_model::plan::digest(b"")));
            }
            Err(error) => {
                if fs::symlink_metadata(&self.file).is_ok_and(|meta| meta.file_type().is_symlink())
                    && fs::metadata(&self.file).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
                {
                    return Err(Error::invalid(culprit_model::t!(
                        "engine.store.dangling_symlink",
                        file = self.file.display().to_string(),
                    )));
                }
                return Err(io_error(&self.file, error));
            }
        };
        let mut parsed: ConnectionsFile = toml::from_str(&text).map_err(|e| {
            // message() is the reason, without the source line. A rejected value is still quoted inside that reason.
            Error::invalid(culprit_model::t!(
                "engine.store.file_invalid",
                file = self.file.display().to_string(),
                why = toml_reason(&e)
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
        let digest = culprit_model::plan::digest(text.as_bytes());
        parsed.observed = Some(digest.clone());
        Ok((parsed, digest))
    }

    fn save(&self, file: &mut ConnectionsFile, written: BTreeSet<&str>) -> Result<()> {
        self.publish(file, written)?.require_sync(&self.file)
    }

    fn publish(&self, file: &mut ConnectionsFile, written: BTreeSet<&str>) -> Result<Published<()>> {
        self.validate_bindings(file)?;
        if let Some(dir) = self.file.parent() {
            private_fs::create_dir(dir).map_err(|e| io_error(dir, e))?;
        }
        let text =
            toml::to_string_pretty(file).map_err(|_| io_error(&self.file, std::io::ErrorKind::InvalidData.into()))?;
        if text.len() as u64 > MAX_CONNECTIONS_BYTES {
            return Err(io_error(&self.file, std::io::ErrorKind::FileTooLarge.into()));
        }
        let digest = culprit_model::plan::digest(text.as_bytes());
        Generations::beside(&self.file).reconcile(&mut file.connections, &digest, &written)?;
        #[cfg(test)]
        BEFORE_DECLARATION_PUBLISH.with(|hook| {
            if let Some(hook) = hook.take() {
                hook();
            }
        });
        let result = match &file.observed {
            None => private_fs::publish_new(&self.file, text.as_bytes()),
            Some(expected) => private_fs::replace_checked(&self.file, text.as_bytes(), || {
                let current = private_fs::read_regular_bounded(&self.file, MAX_CONNECTIONS_BYTES)?;
                if culprit_model::plan::digest(&current) != *expected {
                    return Err(std::io::ErrorKind::AlreadyExists.into());
                }
                Ok(())
            }),
        };
        let entry = result.map_err(|error| io_error(&self.file, error))?;
        file.observed = Some(digest);
        Ok(Published { value: (), directory_sync: declaration_sync(entry.sync_parent()) })
    }

    fn validate_bindings(&self, file: &ConnectionsFile) -> Result<()> {
        let passwords = PasswordAccounts::load(self)?;
        self.validate_password_bindings(file, &passwords)
    }

    fn validate_password_bindings(&self, file: &ConnectionsFile, passwords: &PasswordAccounts) -> Result<()> {
        let mut ids = BTreeSet::new();
        let mut report_keys = BTreeSet::new();
        let mut accounts = BTreeSet::new();
        for (alias, row) in &file.connections {
            let id = if row.id.is_empty() { Cow::Owned(safe_file_name(alias)) } else { Cow::Borrowed(row.id.as_str()) };
            let valid_account = row
                .password_account
                .as_ref()
                .is_none_or(|account| passwords.allows(account, &id) && accounts.insert(account));
            if !report_keys.insert(report_key(&id)) || !ids.insert(id) || !valid_account {
                return Err(self.disputed_id());
            }
        }
        if let Some(reservation) = &file.new_connection_reservation {
            validate_name(&reservation.id)?;
            if ids.contains(reservation.id.as_str())
                || report_keys.contains(&report_key(&reservation.id))
                || accounts.contains(&reservation.account)
                || !passwords.allows(&reservation.account, &reservation.id)
            {
                return Err(self.disputed_id());
            }
        }
        Ok(())
    }

    /// Validate the complete store without selecting a connection.
    pub fn check_integrity(&self) -> Result<()> {
        self.load_declaration().map(drop)
    }

    /// Decide visibility from one complete declaration, before deriving a route for any selected row.
    pub(crate) fn capture_agent_rows(
        &self,
        select: impl FnOnce(&BTreeMap<String, StoredConnection>) -> Vec<String>,
    ) -> Result<Vec<(String, StoredConnection)>> {
        let (mut file, declaration) = self.load_declaration()?;
        let selected = select(&file.connections);
        if selected.is_empty() {
            return Ok(Vec::new());
        }
        let generations = Generations::beside(&self.file);
        if !generations.attach_unchanged(&mut file.connections, &declaration)? {
            let _lock = private_fs::lock(&self.file).map_err(|error| io_error(&self.file, error))?;
            if self.load_declaration()?.1 != declaration {
                return Ok(Vec::new());
            }
            generations.reconcile(&mut file.connections, &declaration, &BTreeSet::new())?;
        }
        Ok(selected.into_iter().filter_map(|name| file.connections.remove(&name).map(|row| (name, row))).collect())
    }

    fn disputed_id(&self) -> Error {
        Error::invalid(culprit_model::t!(
            "engine.store.file_invalid",
            file = self.file.display().to_string(),
            why = std::io::Error::from(std::io::ErrorKind::AlreadyExists).to_string(),
        ))
        .with_hint(culprit_model::message!("engine.store.disputed_id_hint"))
    }

    pub(crate) fn snapshot_rows(&self) -> Result<BTreeMap<String, StoredConnection>> {
        Ok(self.load()?.connections)
    }

    pub fn list(&self) -> Result<Vec<(String, StoredConnection)>> {
        Ok(self.load()?.connections.into_iter().collect())
    }

    pub(crate) fn list_locked(&self) -> Result<Vec<(String, StoredConnection)>> {
        Ok(self.load_locked()?.connections.into_iter().collect())
    }

    pub(crate) fn find_by_id(&self, id: &str) -> Result<Option<(String, StoredConnection)>> {
        Ok(self.load()?.connections.into_iter().find(|(_, row)| row.id == id))
    }

    pub(crate) fn find_route_owner(&self, name: &str, id: &str) -> Result<Option<(String, StoredConnection)>> {
        let saved = self.load()?.connections;
        // Name presence only distinguishes a vacant alias from a changed route. The owner is selected by id.
        if !saved.contains_key(name) {
            return Err(connection_not_found(name));
        }
        Ok(saved.into_iter().find(|(_, row)| row.id == id))
    }

    pub(crate) fn find_by_id_locked(&self, id: &str) -> Result<Option<(String, StoredConnection)>> {
        Ok(self.load_locked()?.connections.into_iter().find(|(_, row)| row.id == id))
    }

    pub(crate) fn find_granted_by_id_locked(
        &self,
        alias: &str,
        id: &str,
        required: crate::AgentAccess,
    ) -> Result<Option<(String, StoredConnection)>> {
        self.find_visible_granted_by_id_locked(alias, id, required, |_, _| true)
    }

    pub(crate) fn find_visible_granted_by_id_locked(
        &self,
        alias: &str,
        id: &str,
        required: crate::AgentAccess,
        visible: impl FnOnce(&str, crate::AgentAccess) -> bool,
    ) -> Result<Option<(String, StoredConnection)>> {
        let (mut file, declaration) = self.load_declaration()?;
        let eligible = file.connections.get(alias).is_some_and(|row| {
            let access = row.agent.unwrap_or_default();
            row.id == id && required.allows(access) && visible(alias, access)
        });
        if !eligible {
            return Ok(None);
        }
        Generations::beside(&self.file).reconcile(&mut file.connections, &declaration, &BTreeSet::new())?;
        Ok(file.connections.remove(alias).map(|row| (alias.to_owned(), row)))
    }

    pub(crate) fn find_agent_route(
        &self,
        route: &crate::connection::SavedRoute,
    ) -> Result<Option<(String, StoredConnection)>> {
        let required = route.agent_requirement().ok_or_else(|| route.changed_error())?;
        let mut rows = self.capture_agent_rows(|rows| {
            rows.get(&route.name)
                .filter(|row| row.id == route.stored.id && required.allows(row.agent.unwrap_or_default()))
                .map(|_| route.name.clone())
                .into_iter()
                .collect()
        })?;
        let current = rows.pop();
        if current.is_none() {
            self.retire_generation(&route.stored.generation)?;
        }
        Ok(current)
    }

    pub(crate) fn retire_generation(&self, generation: &str) -> Result<()> {
        Generations::beside(&self.file).retire(generation)
    }

    pub(crate) fn lock_current(&self, route: &crate::connection::SavedRoute) -> Result<private_fs::FileLock> {
        let lock = private_fs::lock(&self.file).map_err(|error| io_error(&self.file, error))?;
        let row = match route.agent_requirement() {
            Some(required) => self.find_granted_by_id_locked(&route.name, &route.stored.id, required)?,
            None => self.find_by_id_locked(&route.stored.id)?,
        };
        if !row.is_some_and(|(alias, row)| route.matches_row(&alias, &row)) {
            self.retire_generation(&route.stored.generation)?;
            return Err(route.changed_error());
        }
        Ok(lock)
    }

    pub fn get(&self, name: &str) -> Result<StoredConnection> {
        self.get_optional(name)?.ok_or_else(|| connection_not_found(name))
    }

    #[cfg(feature = "collector")]
    pub(crate) fn get_declared(&self, name: &str) -> Result<StoredConnection> {
        self.load_declaration()?.0.connections.remove(name).ok_or_else(|| connection_not_found(name))
    }

    pub fn get_optional(&self, name: &str) -> Result<Option<StoredConnection>> {
        #[cfg(any(test, feature = "test-support"))]
        self.record_name_lookup(name);
        Ok(self.load()?.connections.remove(name))
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn record_name_lookup(&self, name: &str) {
        name_lookups::record(&self.file, name);
    }

    pub fn put(&self, name: &str, mut connection: StoredConnection) -> Result<()> {
        let _lock = private_fs::lock(&self.file).map_err(|e| io_error(&self.file, e))?;
        validate_name(name)?;
        if connection.id.is_empty() {
            connection.id = new_connection_id()?;
        } else {
            validate_name(&connection.id)?;
        }
        let mut file = self.load_locked()?;
        if connection.password_account.as_ref().is_some_and(|account| {
            !file
                .connections
                .get(name)
                .is_some_and(|old| old.id == connection.id && old.password_account.as_ref() == Some(account))
        }) {
            return Err(culprit_protocol::SessionActionTarget::changed());
        }
        let written_id = connection.id.clone();
        file.connections.insert(name.to_string(), connection);
        self.save(&mut file, BTreeSet::from([written_id.as_str()]))
    }

    pub(crate) fn insert_or_replace(
        &self,
        name: &str,
        mut connection: StoredConnection,
        replace: bool,
    ) -> Result<Published<Option<StoredConnection>>> {
        let _lock = private_fs::lock(&self.file).map_err(|e| io_error(&self.file, e))?;
        validate_name(name)?;
        if connection.id.is_empty() {
            connection.id = new_connection_id()?;
        } else {
            validate_name(&connection.id)?;
        }
        let mut file = self.load_locked()?;
        if !replace && file.connections.contains_key(name) {
            return Err(Error::invalid(culprit_model::t!("engine.connection.name_taken", name = name))
                .with_hint(culprit_model::t!("engine.connection.replace_hint")));
        }
        if let Some(reservation) = &file.new_connection_reservation
            && reservation.id == connection.id
            && connection.password_account.as_ref() == Some(&reservation.account)
        {
            file.new_connection_reservation = None;
        }
        let written_id = connection.id.clone();
        let previous = file.connections.insert(name.to_string(), connection);
        Ok(self.publish(&mut file, BTreeSet::from([written_id.as_str()]))?.with_value(previous))
    }

    pub(crate) fn insert_batch(
        &self,
        mut rows: Vec<(String, StoredConnection)>,
    ) -> Result<Published<Vec<(String, StoredConnection)>>> {
        if rows.is_empty() {
            return Ok(Published { value: rows, directory_sync: Ok(()) });
        }
        let _lock = private_fs::lock(&self.file).map_err(|e| io_error(&self.file, e))?;
        let mut file = self.load_locked()?;
        for (name, connection) in &mut rows {
            validate_name(name)?;
            if file.connections.contains_key(name) {
                return Err(Error::invalid(culprit_model::t!("engine.connection.name_taken", name = name.as_str()))
                    .with_hint(culprit_model::t!("engine.connection.name_taken_hint")));
            }
            if connection.id.is_empty() {
                connection.id = new_connection_id()?;
            } else {
                validate_name(&connection.id)?;
            }
            file.connections.insert(name.clone(), connection.clone());
        }
        let written = rows.iter().map(|(_, row)| row.id.as_str()).collect();
        crate::RequestOperation::begin_commit()?;
        Ok(self.publish(&mut file, written)?.with_value(rows))
    }

    pub fn update(&self, name: &str, edit: impl FnOnce(&mut StoredConnection)) -> Result<()> {
        self.try_update(name, |stored| {
            let account = stored.password_account.clone();
            let id = stored.id.clone();
            edit(stored);
            if stored.password_account.is_some() && (stored.password_account != account || stored.id != id) {
                return Err(culprit_protocol::SessionActionTarget::changed());
            }
            Ok(())
        })
    }

    pub(crate) fn try_update<T>(&self, name: &str, edit: impl FnOnce(&mut StoredConnection) -> Result<T>) -> Result<T> {
        self.publish_update(name, edit)?.require_sync(&self.file).map(|(result, _)| result)
    }

    pub(crate) fn publish_update<T>(
        &self,
        name: &str,
        edit: impl FnOnce(&mut StoredConnection) -> Result<T>,
    ) -> Result<Published<(T, StoredConnection)>> {
        let _lock = private_fs::lock(&self.file).map_err(|e| io_error(&self.file, e))?;
        let mut file = self.load_locked()?;
        let stored = file
            .connections
            .get_mut(name)
            .ok_or_else(|| Error::not_found(culprit_model::t!("engine.store.not_found", name = name)))?;
        let result = edit(stored)?;
        let written_id = stored.id.clone();
        let publication = self.publish(&mut file, BTreeSet::from([written_id.as_str()]))?;
        let row = file.connections.remove(name).ok_or_else(|| connection_not_found(name))?;
        Ok(publication.with_value((result, row)))
    }

    /// Serialize keychain staging and cleanup independently of the connection metadata's writer lock.
    pub(crate) fn lock_password_edits(&self) -> Result<private_fs::FileLock> {
        let path = self.file.with_extension("password-edits");
        private_fs::lock(&path).map_err(|error| io_error(&path, error))
    }

    pub(crate) fn try_lock_password_edits(&self) -> Result<Option<private_fs::FileLock>> {
        let path = self.file.with_extension("password-edits");
        private_fs::try_lock(&path).map_err(|error| io_error(&path, error))
    }

    #[cfg(test)]
    pub(crate) fn stage_password_account(&self, id: &str) -> Result<String> {
        let row = self.find_by_id(id)?.ok_or_else(culprit_protocol::SessionActionTarget::changed)?.1;
        self.stage_password_account_for(id, &password_accounts::destination(&row.spec())?, false)
    }

    pub(crate) fn stage_password_account_for(
        &self,
        id: &str,
        destination: &str,
        reserve_new_id: bool,
    ) -> Result<String> {
        let _lock = private_fs::lock(&self.file).map_err(|error| io_error(&self.file, error))?;
        let mut file = self.load_locked()?;
        if !reserve_new_id && !file.connections.values().any(|row| row.id == id) {
            return Err(culprit_protocol::SessionActionTarget::changed());
        }
        let account = format!("password-{}", new_connection_id()?);
        let mut passwords = PasswordAccounts::load(self)?;
        passwords.issue(self, account.clone(), id, destination)?;
        if reserve_new_id {
            file.new_connection_reservation =
                Some(NewConnectionReservation { id: id.into(), account: account.clone() });
        }
        self.validate_password_bindings(&file, &passwords)?;
        // A first staged password always has an actual empty declaration to recover against.
        // Never reinterpret a missing declaration next to registered accounts as an empty one.
        if fs::symlink_metadata(&self.file).is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound) {
            private_fs::create_empty_file(&self.file).map_err(|error| io_error(&self.file, error))?;
            file.observed = Some(culprit_model::plan::digest(b""));
        }
        passwords.write(self)?;
        if reserve_new_id {
            self.save(&mut file, BTreeSet::new())?;
        }
        Ok(account)
    }

    pub(crate) fn password_destination(spec: &culprit_protocol::connection::ConnectionSpec) -> Result<String> {
        password_accounts::destination(spec)
    }

    pub(crate) fn require_password_destination(&self, row: &StoredConnection, account: &str) -> Result<()> {
        let accounts = PasswordAccounts::load(self)?;
        if !accounts.allows(account, &row.id) {
            return Err(self.disputed_id());
        }
        if !accounts.matches_destination(account, &row.id, &Self::password_destination(&row.spec())?) {
            return Err(Error::new(
                culprit_model::error::ErrorCode::AuthFailed,
                culprit_model::t!("engine.connection.password_destination_changed"),
            ));
        }
        Ok(())
    }

    pub(crate) fn unclaimed_password_accounts(&self) -> Result<Vec<String>> {
        let file = self.load()?;
        let claimed =
            file.connections.values().filter_map(|row| row.password_account.as_ref()).collect::<BTreeSet<_>>();
        Ok(PasswordAccounts::load(self)?.into_accounts().filter(|account| !claimed.contains(account)).collect())
    }

    /// Recheck the declaration and record irrevocable retirement before releasing the lock for keychain I/O.
    pub(crate) fn authorize_password_cleanup(&self, account: &str) -> Result<bool> {
        let _lock = private_fs::lock(&self.file).map_err(|error| io_error(&self.file, error))?;
        let mut file = self.load_locked()?;
        if file.connections.values().any(|row| row.password_account.as_deref() == Some(account)) {
            return Ok(false);
        }
        let mut passwords = PasswordAccounts::load(self)?;
        if file.new_connection_reservation.as_ref().is_some_and(|reserved| reserved.account == account) {
            file.new_connection_reservation = None;
            self.save(&mut file, BTreeSet::new())?;
        }
        // A previous declaration or retirement may be visible after a failed directory sync.
        // Confirm both entries under the writer lock before invalidating the old credential,
        // including a retry that finds an already retired account.
        let parent = self.file.parent().filter(|path| !path.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
        declaration_sync(culprit_admission::durable_fs::sync_directory(parent).map(|_| ()))
            .map_err(|error| io_error(&self.file, error))?;
        passwords.retire(self, account)
    }

    pub(crate) fn finish_password_cleanup(&self, account: &str) -> Result<()> {
        let _lock = private_fs::lock(&self.file).map_err(|error| io_error(&self.file, error))?;
        let _file = self.load_locked()?;
        let mut passwords = PasswordAccounts::load(self)?;
        if passwords.remove(account) {
            passwords.write(self)?;
        }
        Ok(())
    }

    pub fn rename(&self, old: &str, new: &str) -> Result<()> {
        self.rename_if_current(old, new, None)?.require_sync(&self.file)
    }

    pub(crate) fn rename_if_current(
        &self,
        old: &str,
        new: &str,
        expected: Option<&StoredConnection>,
    ) -> Result<Published<()>> {
        let _lock = private_fs::lock(&self.file).map_err(|e| io_error(&self.file, e))?;
        validate_name(new)?;
        let mut file = self.load_locked()?;
        if file.connections.contains_key(new) {
            return Err(Error::invalid(culprit_model::t!("engine.store.exists", name = new)));
        }
        let connection = file
            .connections
            .remove(old)
            .ok_or_else(|| Error::not_found(culprit_model::t!("engine.store.not_found", name = old)))?;
        if let Some(selected) = expected {
            connection.require_unchanged(selected)?;
        }
        let written_id = connection.id.clone();
        file.connections.insert(new.to_string(), connection);
        self.publish(&mut file, BTreeSet::from([written_id.as_str()]))
    }

    pub fn remove(&self, name: &str) -> Result<StoredConnection> {
        self.remove_if_current(name, None)?.require_sync(&self.file)
    }

    pub(crate) fn remove_if_current(
        &self,
        name: &str,
        expected: Option<&StoredConnection>,
    ) -> Result<Published<StoredConnection>> {
        let _lock = private_fs::lock(&self.file).map_err(|e| io_error(&self.file, e))?;
        let mut file = self.load_locked()?;
        let removed = file.connections.remove(name).ok_or_else(|| connection_not_found(name))?;
        if let Some(selected) = expected {
            removed.require_unchanged(selected)?;
        }
        Ok(self.publish(&mut file, BTreeSet::new())?.with_value(removed))
    }
}

/// The parser reason, with each double-quoted value replaced by `?`. Field names stay in backticks.
fn toml_reason(error: &toml::de::Error) -> String {
    let mut reason = String::new();
    let mut rest = error.message();
    while let Some(start) = rest.find('"') {
        reason.push_str(&rest[..start]);
        reason.push('?');
        rest = &rest[start + 1..];
        let mut escaped = false;
        let mut end = None;
        for (index, ch) in rest.char_indices() {
            if escaped {
                escaped = false;
                continue;
            }
            if ch == '\\' {
                escaped = true;
                continue;
            }
            if ch == '"' {
                end = Some(index);
                break;
            }
        }
        rest = end.and_then(|index| rest.get(index + 1..)).unwrap_or("");
    }
    reason.push_str(rest);
    reason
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
    use culprit_model::{AuthKind, Environment};

    use super::*;
    use culprit_model::error::ErrorCode;

    const ROW: &str = "id = 'shared-id'\nengine = 'sqlite'\nenvironment = 'local'\nhost = ''\n";

    #[cfg(unix)]
    #[test]
    fn a_dangling_connections_link_is_refused_and_never_replaced() {
        let directory = tempfile::tempdir().unwrap();
        let store = Store { file: directory.path().join("connections.toml") };
        assert!(store.list().unwrap().is_empty());
        let missing = directory.path().join("absent.toml");
        std::os::unix::fs::symlink(&missing, &store.file).unwrap();

        let expected = culprit_model::t!("engine.store.dangling_symlink", file = store.file.display().to_string());
        assert_eq!(store.list().unwrap_err().message, expected);
        assert_eq!(store.put("first", toml::from_str(ROW).unwrap()).unwrap_err().message, expected);
        assert_eq!(fs::read_link(&store.file).unwrap(), missing);
        assert!(!missing.exists());
    }

    #[test]
    fn first_declaration_save_works_without_hard_links() {
        let directory = tempfile::tempdir().unwrap();
        let store = Store { file: directory.path().join("connections.toml") };
        private_fs::WITHOUT_HARD_LINKS.set(true);
        let made = store.put("fixture", toml::from_str(ROW).unwrap());
        private_fs::WITHOUT_HARD_LINKS.set(false);
        made.unwrap();
        assert_eq!(store.get("fixture").unwrap().id, "shared-id");
    }

    #[test]
    fn a_declaration_created_or_changed_before_publication_is_preserved() {
        for already_exists in [false, true] {
            let directory = tempfile::tempdir().unwrap();
            let store = Store { file: directory.path().join("connections.toml") };
            if already_exists {
                store.put("prior", toml::from_str(ROW).unwrap()).unwrap();
            }
            let edit = format!("[connections.external]\n{ROW}");
            BEFORE_DECLARATION_PUBLISH.set(Some(Box::new({
                let path = store.file.clone();
                let edit = edit.clone();
                move || fs::write(path, edit).unwrap()
            })));
            let attempted = toml::from_str(&ROW.replace("shared-id", "other-id")).unwrap();
            private_fs::WITHOUT_HARD_LINKS.set(true);
            let result = store.put("fixture", attempted);
            private_fs::WITHOUT_HARD_LINKS.set(false);
            assert!(result.is_err());
            assert_eq!(fs::read_to_string(&store.file).unwrap(), edit);
            let rows = store.list().unwrap();
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].0, "external");
        }
    }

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
    fn hidden_and_visible_rows_cannot_share_a_report_directory() {
        use std::cell::Cell;

        for (hidden, visible) in [("orders.", "orders._"), ("Shared-id", "shared-id")] {
            let home = tempfile::tempdir().unwrap();
            let store = Store { file: home.path().join("connections.toml") };
            let conflicting = format!(
                "[connections.hidden]\n{}agent = 'off'\n[connections.visible]\n{}agent = 'stats'\n",
                ROW.replace("shared-id", hidden),
                ROW.replace("shared-id", visible),
            );
            fs::write(&store.file, &conflicting).unwrap();
            let reached = Cell::new(false);
            let error = store
                .capture_agent_rows(|_| {
                    reached.set(true);
                    vec!["visible".into()]
                })
                .unwrap_err();
            assert_eq!(error.code, ErrorCode::InvalidInput);
            assert!(!reached.get(), "visibility cannot exempt a row from store ownership checks");
            assert_eq!(fs::read_to_string(&store.file).unwrap(), conflicting);
        }
    }

    #[test]
    fn declarative_connection_defaults_and_retired_password_field_are_explicit() {
        let home = tempfile::tempdir().unwrap();
        let store = Store { file: home.path().join("connections.toml") };
        fs::write(&store.file, "# An empty declaration\n").unwrap();
        assert!(store.list().unwrap().is_empty());

        let minimal = "[connections.sample]\nengine = 'postgres'\nhost = 'fixture.invalid'\nenvironment = 'local'\n";
        fs::write(&store.file, minimal).unwrap();
        let row = store.get("sample").unwrap();
        assert_eq!(row.id, "sample");
        assert_eq!(row.environment, Environment::Local);
        assert_eq!(row.auth, AuthKind::PASSWORD);
        assert_eq!(row.agent.unwrap_or_default(), crate::AgentAccess::Stats);
        assert_eq!((row.port, row.database, row.user), (None, None, None));
        assert_eq!((row.password_env, row.password_account), (None, None));
        assert!(row.options.is_empty());
        assert!(row.ssh.is_none());
        assert!(row.query_log.is_none());
        assert!(!row.no_query_log);
        assert!(store.load_declaration().unwrap().0.new_connection_reservation.is_none());
        assert_eq!(fs::read_to_string(&store.file).unwrap(), minimal);

        let retired = format!("{minimal}password_saved = true\n");
        fs::write(&store.file, &retired).unwrap();
        let refusal = store.check_integrity().unwrap_err();
        assert_eq!(refusal.code, ErrorCode::InvalidInput);
        assert!(refusal.message.contains("unknown field `password_saved`"));
        assert_eq!(fs::read_to_string(&store.file).unwrap(), retired);
    }
    #[test]
    fn a_disputed_identity_tells_the_local_owner_how_to_recover() {
        let home = tempfile::tempdir().unwrap();
        let store = Store { file: home.path().join("connections.toml") };
        let original = format!("[connections.first]\n{ROW}[connections.second]\n{ROW}");
        fs::write(&store.file, &original).unwrap();
        let error = culprit_model::i18n::scope("en", || store.list().unwrap_err());
        assert_eq!(error.code, ErrorCode::InvalidInput);
        assert_eq!(
            error.hint.as_deref(),
            Some(
                "Back up the connections file, then repair or restore it offline. Culprit has left the disputed connection’s reports and passwords untouched."
            )
        );
        assert_eq!(fs::read_to_string(&store.file).unwrap(), original);
    }

    #[test]
    fn a_broken_connections_file_does_not_repeat_its_text() {
        let directory = tempfile::tempdir().unwrap();
        let store = Store { file: directory.path().join("connections.toml") };
        let canary = "CANARY_CONN_SQL_9f3a";
        fs::write(&store.file, format!("{canary} = [[[\n")).unwrap();
        let error = store.list().unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidInput, "{error}");
        assert!(!error.message.contains(canary), "{error}");
        assert_eq!(fs::read_to_string(&store.file).unwrap(), format!("{canary} = [[[\n"));
    }

    #[test]
    fn a_mistyped_connection_value_does_not_repeat_its_text() {
        let directory = tempfile::tempdir().unwrap();
        let store = Store { file: directory.path().join("connections.toml") };
        let canary = "CANARY_CONN_PORT_9f3a";
        let text = format!(
            "[connections.sample]\nengine = 'postgres'\nhost = 'fixture.invalid'\nenvironment = 'local'\nport = '{canary}'\n"
        );
        fs::write(&store.file, &text).unwrap();
        let error = store.list().unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidInput, "{error}");
        assert!(!error.message.contains(canary), "{error}");
        assert_eq!(fs::read_to_string(&store.file).unwrap(), text);
    }
}

#[cfg(test)]
mod concurrent_tests {
    use culprit_model::Environment;

    use super::*;
    use std::{sync::mpsc, time::Duration};

    #[test]
    fn public_metadata_writes_cannot_publish_a_staged_account() {
        let home = tempfile::tempdir().unwrap();
        let file = home.path().join("connections.toml");
        let store = Store { file };
        let row: StoredConnection =
            toml::from_str("engine='postgres'\nhost='fixture.invalid'\nenvironment='local'\n").unwrap();
        store.put("orders", row).unwrap();
        let original = store.get("orders").unwrap();
        let account = store.stage_password_account(&original.id).unwrap();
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
        const WATCHDOG: Duration = Duration::from_secs(120);
        let (finished, completions) = mpsc::channel();
        let workers: Vec<_> = (0..8)
            .map(|i| {
                let (start, ready) = mpsc::channel();
                let (file, finished) = (file.clone(), finished.clone());
                let worker = std::thread::spawn(move || {
                    private_fs::TEST_LOCK_WATCHDOG.set(Some(WATCHDOG));
                    let store = Store { file };
                    ready.recv_timeout(WATCHDOG).expect("writer was never started");
                    for n in 0..8 {
                        let connection = toml::from_str("engine='sqlite'\nenvironment='local'\nhost=''\n").unwrap();
                        store.put(&format!("c{i}-{n}"), connection).unwrap();
                    }
                    store.update(&format!("c{i}-0"), |c| c.environment = Environment::Production).unwrap();
                    finished.send(i).unwrap();
                });
                (start, worker)
            })
            .collect();
        drop(finished);
        for (start, _) in &workers {
            start.send(()).unwrap();
        }
        for _ in &workers {
            completions.recv_timeout(WATCHDOG).expect("a connection writer did not settle");
        }
        for (_, worker) in workers {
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

#[cfg(test)]
mod generation_tests {
    use culprit_model::Environment;

    use super::*;
    use crate::{AgentAccess, NewConnection, Workspace};
    #[cfg(unix)]
    use std::path::Path;
    use std::sync::Arc;

    fn workspace() -> (tempfile::TempDir, Workspace) {
        let home = tempfile::tempdir().unwrap();
        let workspace = Workspace::open_in(home.path(), Arc::new(culprit_portable_roster::builtin_roster()));
        for (alias, host) in [("orders", "first.example.test"), ("billing", "second.example.test")] {
            workspace
                .connections()
                .add(NewConnection {
                    name: alias.into(),
                    input: format!("postgres://reader@{host}/store").into(),
                    ..Default::default()
                })
                .unwrap();
        }
        (home, workspace)
    }

    fn generation(workspace: &Workspace, alias: &str) -> String {
        workspace.store.get(alias).unwrap().generation
    }

    fn state_file(workspace: &Workspace) -> PathBuf {
        workspace.paths.connections_file().with_extension("generations.json")
    }

    #[test]
    fn metadata_validation_and_hidden_grants_do_not_reconcile_generations() {
        let (_home, workspace) = workspace();
        let state = state_file(&workspace);
        fs::remove_file(&state).unwrap();

        workspace.store.check_integrity().unwrap();
        assert!(workspace.agent_read_if("orders", |_| false).unwrap().is_none());
        assert!(!state.exists());

        let grant = workspace.agent_read_if("orders", |_| true).unwrap().unwrap();
        assert!(state.is_file());
        assert!(grant.current_grant().unwrap().is_some());
    }

    #[test]
    fn publication_of_a_revoked_grant_never_enters_generation_derivation() {
        let (_home, workspace) = workspace();
        let grant = workspace.agent_read("orders").unwrap();
        workspace.set_agent_access("orders", AgentAccess::Off).unwrap();
        let state = state_file(&workspace);
        fs::remove_file(&state).unwrap();
        let before = generations::RECONCILE_ENTRIES.get();
        assert!(grant.current_grant().unwrap().is_none());
        assert_eq!(generations::RECONCILE_ENTRIES.get(), before);
        assert!(!state.exists());

        let visible = workspace.agent_read("billing").unwrap();
        assert!(generations::RECONCILE_ENTRIES.get() > before);
        assert!(visible.current_grant().unwrap().is_some());
    }

    #[test]
    fn edits_reverts_alias_round_trips_and_preferences_invalidate_captured_grants() {
        let (_home, workspace) = workspace();
        let fresh = || workspace.agent_read("orders").unwrap();
        let retained = fresh();
        let old = workspace.store.get("orders").unwrap();
        workspace.store.update("orders", |row| row.environment = Environment::Production).unwrap();
        workspace.store.put("orders", old).unwrap();
        assert!(retained.current_grant().unwrap().is_none());

        let before_rename = fresh();
        workspace.store.rename("orders", "renamed").unwrap();
        workspace.store.rename("renamed", "orders").unwrap();
        assert!(before_rename.current_grant().unwrap().is_none());

        let before_grant = fresh();
        workspace.set_agent_access("orders", AgentAccess::Query).unwrap();
        assert!(before_grant.current_grant().unwrap().is_none());
        assert_eq!(fresh().current_grant().unwrap().unwrap().agent_access, AgentAccess::Query);

        let before_log = fresh();
        workspace.store.update("orders", |row| row.no_query_log = true).unwrap();
        assert!(before_log.current_grant().unwrap().is_none());
        assert!(fresh().current_grant().unwrap().is_some());
    }

    #[test]
    fn identical_application_writes_revoke_only_the_row_that_was_written() {
        let (home, workspace) = workspace();
        let second_writer = Workspace::open_in(home.path(), Arc::new(culprit_portable_roster::builtin_roster()));
        let billing = workspace.agent_read("billing").unwrap();
        let declaration = workspace.paths.connections_file();
        let before = fs::read(&declaration).unwrap();
        let orders = workspace.agent_read("orders").unwrap();
        let original = second_writer.store.get("orders").unwrap();

        second_writer.store.update("orders", |row| row.environment = original.environment).unwrap();
        assert!(orders.current_grant().unwrap().is_none());
        let updated = workspace.agent_read("orders").unwrap();
        assert!(updated.current_grant().unwrap().is_some());
        assert_eq!(fs::read(&declaration).unwrap(), before);

        second_writer.store.put("orders", original).unwrap();
        assert!(updated.current_grant().unwrap().is_none());
        assert!(workspace.agent_read("orders").unwrap().current_grant().unwrap().is_some());
        assert!(billing.current_grant().unwrap().is_some());
        assert_eq!(fs::read(&declaration).unwrap(), before);
    }

    #[test]
    fn external_replacements_only_revoke_changed_rows_and_identical_bytes_leave_state_alone() {
        let (_home, workspace) = workspace();
        let path = workspace.paths.connections_file();
        let state = state_file(&workspace);
        let original = fs::read_to_string(&path).unwrap();
        let original_state = fs::read(&state).unwrap();
        let orders = workspace.agent_read("orders").unwrap();
        let billing = workspace.agent_read("billing").unwrap();
        private_fs::write_atomic(&path, original.as_bytes()).unwrap();
        assert!(orders.current_grant().unwrap().is_some());
        assert_eq!(fs::read(&state).unwrap(), original_state);
        assert!(!original.contains("generation"));

        let reformatted = format!("# Same declaration\n{original}");
        private_fs::write_atomic(&path, reformatted.as_bytes()).unwrap();
        assert!(orders.current_grant().unwrap().is_some());
        assert!(billing.current_grant().unwrap().is_some());

        let changed = original.replace("first.example.test", "edited.example.test");
        private_fs::write_atomic(&path, changed.as_bytes()).unwrap();
        assert!(orders.current_grant().unwrap().is_none());
        assert!(billing.current_grant().unwrap().is_some());
        assert!(workspace.agent_read("orders").unwrap().current_grant().unwrap().is_some());
        assert_eq!(fs::read_to_string(&path).unwrap(), changed);
    }

    #[test]
    fn generation_loss_and_corruption_issue_new_authority() {
        let (_home, workspace) = workspace();
        for corrupt in [false, true] {
            let orders = workspace.agent_read("orders").unwrap();
            let billing = workspace.agent_read("billing").unwrap();
            let previous = generation(&workspace, "orders");
            if corrupt {
                private_fs::write_atomic(&state_file(&workspace), b"corrupt").unwrap();
            } else {
                fs::remove_file(state_file(&workspace)).unwrap();
            }
            assert!(orders.current_grant().unwrap().is_none());
            assert!(billing.current_grant().unwrap().is_none());
            assert_ne!(generation(&workspace, "orders"), previous);
            assert!(workspace.agent_read("orders").unwrap().current_grant().unwrap().is_some());
        }
    }

    #[test]
    fn each_half_written_update_changes_only_the_affected_rows_generation() {
        for state_first in [false, true] {
            let (_home, workspace) = workspace();
            let path = workspace.paths.connections_file();
            let state = state_file(&workspace);
            let declaration_before = fs::read(&path).unwrap();
            let state_before = fs::read(&state).unwrap();
            let original_orders = workspace.agent_read("orders").unwrap();
            let original_billing = workspace.agent_read("billing").unwrap();
            workspace.store.update("orders", |row| row.host = "edited.example.test".into()).unwrap();
            if state_first {
                private_fs::write_atomic(&path, &declaration_before).unwrap();
            } else {
                private_fs::write_atomic(&state, &state_before).unwrap();
            }
            assert!(original_orders.current_grant().unwrap().is_none());
            assert!(original_billing.current_grant().unwrap().is_some());
            assert!(workspace.agent_read("orders").unwrap().current_grant().unwrap().is_some());
        }
    }
    #[test]
    fn restored_generation_files_cannot_revive_a_grant_or_repeat_an_issued_token() {
        let (_home, workspace) = workspace();
        workspace.connections().set_environment("orders", Environment::Production).unwrap();
        let sql = "UPDATE orders SET status = 1";
        let approval = workspace
            .execution()
            .prepare_run_approval(&workspace.connections().select("orders").unwrap(), &[sql.into()])
            .unwrap()
            .unwrap();
        let original = workspace.agent_read("orders").unwrap();
        let original_generation = original.local_capture_route().generation.to_owned();
        let state = state_file(&workspace);
        let backup = fs::read(&state).unwrap();
        let conn = workspace.paths.connections_file();
        let declaration = fs::read(&conn).unwrap();
        workspace.store.update("orders", |row| row.no_query_log = true).unwrap();
        let intervening = generation(&workspace, "orders");
        assert!(original.current_grant().unwrap().is_none());

        private_fs::write_atomic(&conn, &declaration).unwrap();
        private_fs::write_atomic(&state, &backup).unwrap();
        let restored = generation(&workspace, "orders");
        assert_ne!(restored, original_generation);
        assert_ne!(restored, intervening);
        // The restored counter did repeat, so the new nonce is the part that prevents reuse.
        assert_eq!(restored.rsplit_once('-').unwrap().1, intervening.rsplit_once('-').unwrap().1);
        assert!(original.current_grant().unwrap().is_none());
        let current = workspace.connections().saved_route("orders").unwrap();
        assert!(workspace.run_approvals.consume(&current, &approval, sql).is_err());
    }
    #[test]
    fn ineligible_agent_routes_stop_before_generation_reconciliation() {
        let (_home, workspace) = workspace();
        let state = state_file(&workspace);
        workspace.set_agent_access("orders", AgentAccess::Query).unwrap();
        let mut query = workspace.connections().agent_route("orders").unwrap();
        query.require_query();
        let capture = workspace.agent_read("orders").unwrap();
        let operation = culprit_model::limits::OperationGuard::new(std::time::Duration::from_secs(30)).unwrap();
        let request =
            capture.local_capture_request("fixture", crate::LocalCaptureAnalysisKind::Blocking, operation.handle());
        workspace.set_agent_access("orders", AgentAccess::Stats).unwrap();
        fs::remove_file(&state).unwrap();
        let before = generations::RECONCILE_ENTRIES.get();
        assert!(workspace.connections().require_current_route(&query).is_err());
        assert_eq!(generations::RECONCILE_ENTRIES.get(), before);
        assert!(!state.exists());
        workspace.set_agent_access("orders", AgentAccess::Off).unwrap();
        fs::remove_file(&state).unwrap();
        let before = generations::RECONCILE_ENTRIES.get();
        assert!((request.authority.check)().is_err());
        assert_eq!(generations::RECONCILE_ENTRIES.get(), before);
        assert!(!state.exists());
    }

    #[cfg(unix)]
    fn make_fifo(path: &Path) {
        use std::os::unix::ffi::OsStrExt;
        let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0, "mkfifo: {}", std::io::Error::last_os_error());
    }

    #[cfg(unix)]
    fn call_nonblocking<T>(fifo: &Path, f: impl FnOnce() -> T) -> T {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };
        let done = Arc::new(AtomicBool::new(false));
        let timed_out = Arc::new(AtomicBool::new(false));
        let (done_bg, timed_out_bg, fifo_bg) = (done.clone(), timed_out.clone(), fifo.to_path_buf());
        let watchdog = std::thread::spawn(move || {
            for _ in 0..40 {
                if done_bg.load(Ordering::Acquire) {
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            if !done_bg.load(Ordering::Acquire) {
                timed_out_bg.store(true, Ordering::Release);
                let _ = fs::OpenOptions::new().read(true).write(true).open(&fifo_bg);
            }
        });
        let val = f();
        done.store(true, Ordering::Release);
        let _ = watchdog.join();
        assert!(!timed_out.load(Ordering::Acquire), "store read blocked on FIFO {}", fifo.display());
        val
    }

    #[cfg(unix)]
    #[test]
    fn generations_and_connections_refuse_symlinks_fifos_and_oversized_files_without_touching_them() {
        use std::os::unix::fs::symlink;

        // 1. generations.json replaced with a symlink -> typed Err, no grant honoured, symlink and target untouched.
        let (_home, ws) = workspace();
        let orders = ws.agent_read("orders").unwrap();
        let state = state_file(&ws);
        let victim = ws.paths.config.join("victim-gen.txt");
        fs::write(&victim, b"CANARY_GEN_VICTIM").unwrap();
        fs::remove_file(&state).unwrap();
        symlink(&victim, &state).unwrap();
        assert!(ws.store.list().is_err(), "symlinked generations.json must return Err");
        assert!(orders.current_grant().is_err(), "symlinked generations.json must not honour any grant");
        assert!(fs::symlink_metadata(&state).unwrap().file_type().is_symlink(), "symlink must stay untouched");
        assert_eq!(fs::read(&victim).unwrap(), b"CANARY_GEN_VICTIM", "symlink target must stay untouched");

        // 2. generations.json replaced with a FIFO -> typed Err without blocking, FIFO untouched.
        let (_home2, ws2) = workspace();
        let orders2 = ws2.agent_read("orders").unwrap();
        let state2 = state_file(&ws2);
        fs::remove_file(&state2).unwrap();
        make_fifo(&state2);
        let store2 = Store::new(ws2.paths());
        assert!(
            call_nonblocking(&state2, move || store2.list()).is_err(),
            "FIFO generations.json must return Err without blocking"
        );
        assert!(
            call_nonblocking(&state2, move || orders2.current_grant()).is_err(),
            "FIFO generations.json must not honour any grant"
        );
        assert!(!fs::symlink_metadata(&state2).unwrap().file_type().is_file(), "FIFO must remain untouched");

        // 3. Oversized generations.json (> 4 MiB) -> typed Err, no grant honoured, file untouched.
        let (_home3, ws3) = workspace();
        let orders3 = ws3.agent_read("orders").unwrap();
        let state3 = state_file(&ws3);
        let big = vec![b' '; 4 * 1024 * 1024 + 16];
        fs::write(&state3, &big).unwrap();
        assert!(ws3.store.list().is_err(), "oversized generations.json must return Err");
        assert!(orders3.current_grant().is_err(), "oversized generations.json must not honour any grant");
        assert_eq!(fs::metadata(&state3).unwrap().len(), big.len() as u64, "oversized file must remain untouched");

        // 4. Live symlink and FIFO at connections.toml -> refused without following or blocking.
        let dir = tempfile::tempdir().unwrap();
        let real_conn = dir.path().join("real.toml");
        fs::write(&real_conn, "").unwrap();
        let conn_link = dir.path().join("connections.toml");
        symlink(&real_conn, &conn_link).unwrap();
        let store_link = Store { file: conn_link };
        assert!(store_link.list().is_err(), "live symlink at connections.toml must be refused");

        let fifo_conn = dir.path().join("connections-fifo.toml");
        make_fifo(&fifo_conn);
        let store_fifo = Store { file: fifo_conn.clone() };
        assert!(
            call_nonblocking(&fifo_conn, move || store_fifo.list()).is_err(),
            "FIFO at connections.toml must be refused without blocking"
        );
    }
}

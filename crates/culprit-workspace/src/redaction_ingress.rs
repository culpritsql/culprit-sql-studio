//! The key behind the audit log's fingerprints of statements. Nothing that Culprit shows or shares depends on it.

use std::{
    fmt::Write,
    fs,
    io::Read,
    path::{Path, PathBuf},
};

use culprit_model::{
    Secret,
    error::{Error, ErrorCode},
};
use ring::rand::{SecureRandom, SystemRandom};
use sha2::{Digest, Sha256};

use crate::{
    authentication_tag::HmacSha256Key,
    private_fs,
    secrets::SecretStore,
    store::{Paths, StoredConnection},
};

const KEY_BYTES: usize = 32;
const KEY_ID_BYTES: usize = 12;
const KEY_ID_DOMAIN: &[u8] = b"culprit:redaction:key-id\0";
const CONNECTION_DOMAIN: &[u8] = b"culprit:redaction:connection\0";
const UNRESOLVED_AUDIT_DOMAIN: &[u8] = b"culprit:redaction:unresolved-audit\0";
const AUDIT_SQL_DOMAIN: &[u8] = b"culprit:redaction:audit-sql\0";

/// No usable key is bound to this workspace, so a statement for the audit log is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RedactionKeyUnavailable;

type KeyResult<T> = Result<T, RedactionKeyUnavailable>;

impl From<RedactionKeyUnavailable> for Error {
    fn from(_: RedactionKeyUnavailable) -> Self {
        Self::new(ErrorCode::PermissionDenied, culprit_model::message!("engine.secrets.redaction_key_unavailable"))
    }
}

pub(crate) struct RedactionIngress {
    key: HmacSha256Key,
}

culprit_model::never_implements!(RedactionIngress: std::fmt::Debug);
culprit_model::never_implements!(RedactionIngress: Clone);
culprit_model::never_implements!(RedactionIngress: serde::Serialize);
culprit_model::never_implements!(RedactionIngress: serde::de::DeserializeOwned);

impl RedactionIngress {
    /// Explicit provisioning for a new workspace, before configuration or reports are written.
    /// The caller supplies the workspace's durable secret store.
    pub(crate) fn initialize_new(paths: &Paths, store: &dyn SecretStore) -> KeyResult<Self> {
        if paths.data != paths.config
            && !matches!(paths.data.symlink_metadata(), Err(error) if error.kind() == std::io::ErrorKind::NotFound)
        {
            return Err(RedactionKeyUnavailable);
        }
        // Reserve the config directory exclusively. Existing workspaces cannot provision a replacement,
        // even if both the marker and secret have been lost.
        let parent = paths.config.parent().filter(|path| !path.as_os_str().is_empty()).unwrap_or(Path::new("."));
        if !parent.is_dir() {
            private_fs::create_dir(parent).map_err(|_| RedactionKeyUnavailable)?;
        }
        let mut directory = fs::DirBuilder::new();
        directory.recursive(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            directory.mode(0o700);
        }
        directory.create(&paths.config).map_err(|_| RedactionKeyUnavailable)?;

        let (marker, account) = location(&paths.config)?;
        let _lock = private_fs::lock(&marker).map_err(|_| RedactionKeyUnavailable)?;
        if store.get(&account).map_err(|_| RedactionKeyUnavailable)?.is_some() {
            return Err(RedactionKeyUnavailable);
        }
        let mut raw = culprit_model::Zeroizing::new([0u8; KEY_BYTES]);
        SystemRandom::new().fill(raw.as_mut()).map_err(|_| RedactionKeyUnavailable)?;
        let mut hex_buf = culprit_model::Zeroizing::new(String::with_capacity(KEY_BYTES * 2));
        write_hex(raw.as_ref(), &mut hex_buf);
        let ingress = Self::from_key_bytes(hex_buf.as_bytes());
        let material = Secret::new(std::mem::take(&mut *hex_buf));
        store.set(&account, &material).map_err(|_| RedactionKeyUnavailable)?;
        // The marker is the last publication. If it fails, loading refuses the incomplete workspace.
        private_fs::write_new(&marker, ingress.key_id().as_bytes()).map_err(|_| RedactionKeyUnavailable)?;
        Ok(ingress)
    }

    /// Loading does not create files or secrets. Both the marker and the corresponding key must exist.
    fn load(config: &Path, store: &dyn SecretStore) -> KeyResult<Self> {
        let (marker, account) = location(config)?;
        let file = private_fs::open_private_regular(&marker).map_err(|_| RedactionKeyUnavailable)?;
        let mut recorded = Vec::new();
        file.take((KEY_ID_BYTES * 2 + 1) as u64).read_to_end(&mut recorded).map_err(|_| RedactionKeyUnavailable)?;
        let material = store.get(&account).map_err(|_| RedactionKeyUnavailable)?.ok_or(RedactionKeyUnavailable)?;
        let ingress = Self::from_secret(&material)?;
        let expected_id = ingress.key_id();
        if recorded != expected_id.as_bytes() {
            return Err(RedactionKeyUnavailable);
        }
        Ok(ingress)
    }

    /// Use the same identity as saved report ownership. It follows a rename and changes when
    /// a declarative alias points to another endpoint. Snapshot labels cannot select a saved key.
    pub(crate) fn for_connection(config: &Path, store: &dyn SecretStore, row: &StoredConnection) -> KeyResult<Self> {
        if row.id.is_empty() {
            return Err(RedactionKeyUnavailable);
        }
        let identity = crate::reports::report_route(row).map_err(|_| RedactionKeyUnavailable)?;
        Self::derive(config, store, CONNECTION_DOMAIN, identity.as_bytes())
    }

    /// Keep a fingerprint for denied operations whose supplied alias has no saved row, without
    /// ever producing a fingerprint from a saved connection's key.
    pub(crate) fn for_unresolved_audit(config: &Path, store: &dyn SecretStore, alias: Option<&str>) -> KeyResult<Self> {
        Self::derive(config, store, UNRESOLVED_AUDIT_DOMAIN, alias.unwrap_or_default().as_bytes())
    }

    pub(crate) fn audit_sql_fingerprint(&self, sql: &str) -> String {
        let mac = self.key.sign(&[AUDIT_SQL_DOMAIN, sql.as_bytes()]);
        format!("redacted-{}", hex(&mac))
    }

    fn derive(config: &Path, store: &dyn SecretStore, domain: &[u8], identity: &[u8]) -> KeyResult<Self> {
        let workspace = Self::load(config, store)?;
        let key = workspace.key.sign(&[domain, identity]);
        Ok(Self::from_key_bytes(&key))
    }

    fn from_secret(material: &Secret) -> KeyResult<Self> {
        let bytes = material.expose_secret().as_bytes();
        if bytes.len() != KEY_BYTES * 2
            || !bytes.iter().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte))
        {
            return Err(RedactionKeyUnavailable);
        }
        Ok(Self::from_key_bytes(bytes))
    }

    fn from_key_bytes(bytes: &[u8]) -> Self {
        Self { key: HmacSha256Key::new(bytes) }
    }

    fn key_id(&self) -> String {
        let mac = self.key.sign(&[KEY_ID_DOMAIN]);
        hex(&mac[..KEY_ID_BYTES])
    }
}

fn location(config: &Path) -> KeyResult<(PathBuf, String)> {
    let canonical = config.canonicalize().map_err(|_| RedactionKeyUnavailable)?;
    let directory = Sha256::digest(canonical.as_os_str().as_encoded_bytes());
    let account = format!("workspace-redaction:{}", hex(directory.as_slice()));
    Ok((canonical.join(".redaction/key-id"), account))
}

fn write_hex(bytes: &[u8], out: &mut String) {
    for byte in bytes {
        write!(out, "{byte:02x}").expect("writing to a String cannot fail");
    }
}

fn hex(bytes: &[u8]) -> String {
    let mut result = String::with_capacity(bytes.len() * 2);
    write_hex(bytes, &mut result);
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secrets::Memory;

    fn workspace_path(root: &Path, label: &str) -> Paths {
        let config = root.join(label);
        Paths { data: config.clone(), config }
    }

    #[test]
    fn only_a_new_workspace_can_initialize_and_reopen_its_key() {
        let parent = tempfile::tempdir().unwrap();
        let first = workspace_path(parent.path(), "first");
        let second = workspace_path(parent.path(), "second");
        let store = Memory::default();
        assert_eq!(RedactionIngress::load(&first.config, &store).err(), Some(RedactionKeyUnavailable));
        assert!(!first.config.exists());

        let fingerprint = |key: RedactionIngress| key.audit_sql_fingerprint("SELECT 1");
        let a = fingerprint(RedactionIngress::initialize_new(&first, &store).unwrap());
        let b = fingerprint(RedactionIngress::initialize_new(&second, &store).unwrap());
        assert_eq!(a, fingerprint(RedactionIngress::load(&first.config, &store).unwrap()));
        assert_ne!(a, b);
        assert_eq!(RedactionIngress::initialize_new(&first, &store).err(), Some(RedactionKeyUnavailable));

        let (marker, account) = location(&first.config).unwrap();
        let original_marker = fs::read(&marker).unwrap();
        store.delete(&account).unwrap();
        assert_eq!(RedactionIngress::load(&first.config, &store).err(), Some(RedactionKeyUnavailable));
        assert_eq!(fs::read(&marker).unwrap(), original_marker);
        assert!(store.get(&account).unwrap().is_none());

        // Losing both artifacts still cannot reset the equality key of an existing workspace.
        fs::remove_dir_all(marker.parent().unwrap()).unwrap();
        assert_eq!(RedactionIngress::load(&first.config, &store).err(), Some(RedactionKeyUnavailable));
        assert_eq!(RedactionIngress::initialize_new(&first, &store).err(), Some(RedactionKeyUnavailable));
        assert!(!marker.exists());
        assert!(store.get(&account).unwrap().is_none());
    }

    #[test]
    fn a_missing_marker_or_another_key_in_the_store_is_refused() {
        let parent = tempfile::tempdir().unwrap();
        let home = workspace_path(parent.path(), "workspace");
        let store = Memory::default();
        RedactionIngress::initialize_new(&home, &store).unwrap();
        let (marker, account) = location(&home.config).unwrap();
        let original = store.get(&account).unwrap().unwrap();
        let other = Secret::new("0".repeat(KEY_BYTES * 2));
        store.set(&account, &other).unwrap();
        assert_eq!(RedactionIngress::load(&home.config, &store).err(), Some(RedactionKeyUnavailable));
        store.set(&account, &original).unwrap();
        // Tampered marker bytes (first byte, last byte, truncated, extended) must also fail closed.
        let valid_marker = fs::read(&marker).unwrap();
        let flip = |byte: u8| if byte == b'0' { b'1' } else { b'0' };
        let mut first_flipped = valid_marker.clone();
        first_flipped[0] = flip(first_flipped[0]);
        let mut last_flipped = valid_marker.clone();
        *last_flipped.last_mut().unwrap() = flip(*last_flipped.last().unwrap());
        let mut truncated = valid_marker.clone();
        truncated.pop();
        let mut extended = valid_marker.clone();
        extended.push(b'0');
        for tampered in [first_flipped, last_flipped, truncated, extended] {
            fs::write(&marker, tampered).unwrap();
            assert_eq!(RedactionIngress::load(&home.config, &store).err(), Some(RedactionKeyUnavailable));
        }
        fs::write(&marker, &valid_marker).unwrap();
        assert!(RedactionIngress::load(&home.config, &store).is_ok());
        fs::remove_file(&marker).unwrap();
        assert_eq!(RedactionIngress::load(&home.config, &store).err(), Some(RedactionKeyUnavailable));
        assert!(!marker.exists());
    }

    #[test]
    fn concurrent_initialization_reserves_a_single_key() {
        let parent = tempfile::tempdir().unwrap();
        let paths = workspace_path(parent.path(), "workspace");
        let store = Memory::default();
        let fingerprint = |key: RedactionIngress| key.audit_sql_fingerprint("SELECT 1");
        let (first, second) = std::thread::scope(|scope| {
            let first = scope.spawn(|| RedactionIngress::initialize_new(&paths, &store).map(fingerprint));
            let second = RedactionIngress::initialize_new(&paths, &store).map(fingerprint);
            (first.join().unwrap(), second)
        });
        let winner = match (first, second) {
            (Ok(only), Err(RedactionKeyUnavailable)) | (Err(RedactionKeyUnavailable), Ok(only)) => only,
            _ => panic!("expected exactly one workspace creation"),
        };
        assert_eq!(fingerprint(RedactionIngress::load(&paths.config, &store).unwrap()), winner);
    }

    #[test]
    fn surviving_data_prevents_initialization_after_configuration_loss() {
        let parent = tempfile::tempdir().unwrap();
        let paths = Paths { config: parent.path().join("config"), data: parent.path().join("data") };
        private_fs::create_dir(&paths.data).unwrap();
        let store = Memory::default();
        assert_eq!(RedactionIngress::initialize_new(&paths, &store).err(), Some(RedactionKeyUnavailable));
        assert!(!paths.config.exists());
    }

    #[test]
    fn redaction_ingress_zeroizes_on_drop_and_matches_rfc2104_hmac_sha256() {
        assert!(
            std::mem::needs_drop::<RedactionIngress>(),
            "RedactionIngress must own zeroizing key material instead of non-Drop ring::hmac::Key"
        );
        let key_hex = "a9b8c7d6e5f40312a9b8c7d6e5f40312a9b8c7d6e5f40312a9b8c7d6e5f40312";
        let ingress = RedactionIngress::from_secret(&Secret::new(key_hex.to_owned())).unwrap();
        let reference_key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key_hex.as_bytes());
        let expected_key_id = hex(&ring::hmac::sign(&reference_key, KEY_ID_DOMAIN).as_ref()[..KEY_ID_BYTES]);
        assert_eq!(ingress.key_id(), expected_key_id);

        for sql in ["SELECT * FROM shop.orders WHERE id = 804512", ""] {
            let mut ctx = ring::hmac::Context::with_key(&reference_key);
            ctx.update(AUDIT_SQL_DOMAIN);
            ctx.update(sql.as_bytes());
            assert_eq!(ingress.audit_sql_fingerprint(sql), format!("redacted-{}", hex(ctx.sign().as_ref())));
        }
    }
}

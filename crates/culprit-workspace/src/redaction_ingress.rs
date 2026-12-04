//! Stamp sensitive labels on qualified copies entering workspace analysis.

use std::{
    fmt::Write,
    fs,
    io::Read,
    path::{Path, PathBuf},
};

use culprit_core::{Error, ErrorCode, Secret, SnapshotDraft};
use culprit_model::{RedactionToken, SensitiveValue};
use ring::{digest, hmac, rand::SystemRandom};

use crate::{private_fs, secrets::SecretStore, store::Paths};

const KEY_BYTES: usize = 32;
const KEY_ID_BYTES: usize = 12;
const KEY_ID_DOMAIN: &[u8] = b"culprit:redaction:key-id\0";
const TOKEN_DOMAIN: &[u8] = b"culprit:redaction:token\0";

/// No usable key is bound to this workspace. The caller must refuse intake.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RedactionKeyUnavailable;

type KeyResult<T> = Result<T, RedactionKeyUnavailable>;

impl From<RedactionKeyUnavailable> for Error {
    fn from(_: RedactionKeyUnavailable) -> Self {
        Self::new(ErrorCode::PermissionDenied, culprit_core::t!("engine.secrets.redaction_key_unavailable"))
    }
}

pub(crate) fn stamp_snapshot(
    snapshot: &mut SnapshotDraft,
    config: &Path,
    store: &dyn SecretStore,
) -> culprit_core::Result<()> {
    let Some(pressure) = &mut snapshot.pressure else { return Ok(()) };
    if pressure.files.is_empty() {
        return Ok(());
    }
    let ingress = RedactionIngress::load(config, store)?;
    for file in &mut pressure.files {
        file.name_token = ingress.stamp(file.name.clone()).token;
    }
    Ok(())
}

pub(crate) fn detach_snapshot(snapshot: &mut SnapshotDraft) {
    if let Some(pressure) = &mut snapshot.pressure {
        for file in &mut pressure.files {
            file.name_token = None;
        }
    }
}

pub(crate) struct RedactionIngress {
    key: hmac::Key,
}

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
        let material =
            ring::rand::generate::<[u8; KEY_BYTES]>(&SystemRandom::new()).map_err(|_| RedactionKeyUnavailable)?;
        let material = Secret::from(hex(&material.expose()));
        let ingress = Self::from_secret(&material)?;
        store.set(&account, &material).map_err(|_| RedactionKeyUnavailable)?;
        // The marker is the last publication. If it fails, loading refuses the incomplete workspace.
        private_fs::write_new(&marker, ingress.key_id().as_bytes()).map_err(|_| RedactionKeyUnavailable)?;
        Ok(ingress)
    }

    /// Loading does not create files or secrets. Both the marker and the corresponding key must exist.
    pub(crate) fn load(config: &Path, store: &dyn SecretStore) -> KeyResult<Self> {
        let (marker, account) = location(config)?;
        let file = private_fs::open_private_regular(&marker).map_err(|_| RedactionKeyUnavailable)?;
        let mut recorded = Vec::new();
        file.take((KEY_ID_BYTES * 2 + 1) as u64).read_to_end(&mut recorded).map_err(|_| RedactionKeyUnavailable)?;
        let material = store.get(&account).map_err(|_| RedactionKeyUnavailable)?.ok_or(RedactionKeyUnavailable)?;
        let ingress = Self::from_secret(&material)?;
        if recorded.as_slice() != ingress.key_id().as_bytes() {
            return Err(RedactionKeyUnavailable);
        }
        Ok(ingress)
    }

    /// Consume the raw label from a qualified input. A token-shaped raw label is still raw.
    pub(crate) fn stamp(&self, raw: String) -> SensitiveValue {
        let mut mac = hmac::Context::with_key(&self.key);
        mac.update(TOKEN_DOMAIN);
        mac.update(raw.as_bytes());
        let token = RedactionToken::try_from(format!("redacted-{}", hex(mac.sign().as_ref())))
            .expect("HMAC-SHA256 produces a canonical redaction token");
        SensitiveValue { token: Some(token), plain: Some(raw) }
    }

    fn from_secret(material: &Secret) -> KeyResult<Self> {
        let bytes = material.expose_secret().as_bytes();
        if bytes.len() != KEY_BYTES * 2
            || !bytes.iter().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte))
        {
            return Err(RedactionKeyUnavailable);
        }
        Ok(Self { key: hmac::Key::new(hmac::HMAC_SHA256, bytes) })
    }

    fn key_id(&self) -> String {
        hex(&hmac::sign(&self.key, KEY_ID_DOMAIN).as_ref()[..KEY_ID_BYTES])
    }
}

fn location(config: &Path) -> KeyResult<(PathBuf, String)> {
    let canonical = config.canonicalize().map_err(|_| RedactionKeyUnavailable)?;
    let directory = digest::digest(&digest::SHA256, canonical.as_os_str().as_encoded_bytes());
    let account = format!("workspace-redaction:{}", hex(directory.as_ref()));
    Ok((canonical.join(".redaction/key-id"), account))
}

fn hex(bytes: &[u8]) -> String {
    let mut result = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(result, "{byte:02x}").expect("writing to a String cannot fail");
    }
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
    fn qualified_projection_keeps_the_original_bytes_and_detaches_unbound_tokens() {
        let home = tempfile::tempdir().unwrap();
        let paths = workspace_path(home.path(), "workspace");
        let store = Memory::default();
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../../../fixtures/mssql-demo.report.json")).unwrap();
        let original: SnapshotDraft = serde_json::from_value(fixture["snapshot"].clone()).unwrap();
        let bytes = serde_json::to_vec(&original).unwrap();
        let mut projection = original.clone();
        let raw = projection.pressure.as_ref().unwrap().files[0].name.clone();

        assert!(stamp_snapshot(&mut projection, &paths.config, &store).is_err());
        RedactionIngress::initialize_new(&paths, &store).unwrap();
        stamp_snapshot(&mut projection, &paths.config, &store).unwrap();
        let file = &projection.pressure.as_ref().unwrap().files[0];
        assert_eq!(file.name, raw);
        assert!(file.name_token.is_some());
        assert_eq!(serde_json::to_vec(&original).unwrap(), bytes);

        detach_snapshot(&mut projection);
        assert!(projection.pressure.as_ref().unwrap().files[0].name_token.is_none());
    }

    #[test]
    fn only_a_new_workspace_can_initialize_and_reopen_its_key() {
        let parent = tempfile::tempdir().unwrap();
        let first = workspace_path(parent.path(), "first");
        let second = workspace_path(parent.path(), "second");
        let store = Memory::default();
        assert_eq!(RedactionIngress::load(&first.config, &store).err(), Some(RedactionKeyUnavailable));
        assert!(!first.config.exists());

        let a = RedactionIngress::initialize_new(&first, &store).unwrap().stamp("/volume/data.db".into());
        let b = RedactionIngress::initialize_new(&second, &store).unwrap().stamp("/volume/data.db".into());
        let reopened = RedactionIngress::load(&first.config, &store).unwrap().stamp("/volume/data.db".into());
        assert_eq!(a.token, reopened.token);
        assert_ne!(a.token, b.token);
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
    fn missing_marker_and_mismatched_store_material_refuse_to_stamp() {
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
        fs::remove_file(&marker).unwrap();
        assert_eq!(RedactionIngress::load(&home.config, &store).err(), Some(RedactionKeyUnavailable));
        assert!(!marker.exists());
    }

    #[test]
    fn concurrent_initialization_reserves_a_single_key() {
        let parent = tempfile::tempdir().unwrap();
        let paths = workspace_path(parent.path(), "workspace");
        let store = Memory::default();
        let stamp = |ingress: RedactionIngress| ingress.stamp("label".into()).token;
        let (first, second) = std::thread::scope(|scope| {
            let first = scope.spawn(|| RedactionIngress::initialize_new(&paths, &store).map(stamp));
            let second = RedactionIngress::initialize_new(&paths, &store).map(stamp);
            (first.join().unwrap(), second)
        });
        let winner = match (first, second) {
            (Ok(token), Err(RedactionKeyUnavailable)) | (Err(RedactionKeyUnavailable), Ok(token)) => token,
            _ => panic!("expected exactly one workspace creation"),
        };
        assert_eq!(stamp(RedactionIngress::load(&paths.config, &store).unwrap()), winner);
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
    fn stamp_uses_the_token_domain_and_authenticates_token_shaped_input() {
        let ingress = RedactionIngress::from_secret(&Secret::new("1".repeat(64))).unwrap();
        let private = ingress.stamp("/volume/data.db".into());
        let token = private.token.as_ref().unwrap();
        assert_eq!(token.as_str(), "redacted-cc78db53843cea477db2365052c1540dd05b6cf0fb12bf0c1306421429e186bd");
        let shared = private.clone().into_shared();
        assert!(private.matches_token_in_same_workspace(&shared));
        assert!(shared.plain.is_none());

        let shaped = ingress.stamp(token.as_str().into());
        assert_eq!(shaped.plain.as_deref(), Some(token.as_str()));
        assert_ne!(shaped.token.as_ref().unwrap(), token);
    }
}

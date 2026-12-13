//! Stamp sensitive labels on qualified copies entering workspace analysis.

use std::{
    collections::BTreeMap,
    fmt::Write,
    fs,
    io::Read,
    path::{Path, PathBuf},
};

use culprit_core::SnapshotDraft;
#[cfg(test)]
use culprit_model::SensitiveValue;
use culprit_model::{RedactionStamps, RedactionToken, SensitiveKind, redaction_token::constant_time_eq};
use culprit_model::{
    Secret,
    error::{Error, ErrorCode},
    identity::BaselineReference,
};
use ring::rand::{SecureRandom, SystemRandom};
use sha2::{Digest, Sha256};

use crate::{
    private_fs,
    secrets::SecretStore,
    store::{Paths, StoredConnection},
};

const KEY_BYTES: usize = 32;
const HMAC_BLOCK_BYTES: usize = 64;
const KEY_ID_BYTES: usize = 12;
const KEY_ID_DOMAIN: &[u8] = b"culprit:redaction:key-id\0";
const CONNECTION_DOMAIN: &[u8] = b"culprit:redaction:connection\0";
const DETACHED_DIGEST_DOMAIN: &[u8] = b"culprit:redaction:detached-digest\0";
const UNRESOLVED_AUDIT_DOMAIN: &[u8] = b"culprit:redaction:unresolved-audit\0";
const AUDIT_SQL_DOMAIN: &[u8] = b"culprit:redaction:audit-sql\0";
const TOKEN_DOMAIN: &[u8] = b"culprit:redaction:token\0";

/// No usable key is bound to this workspace. The caller must refuse intake.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RedactionKeyUnavailable;

type KeyResult<T> = Result<T, RedactionKeyUnavailable>;

impl From<RedactionKeyUnavailable> for Error {
    fn from(_: RedactionKeyUnavailable) -> Self {
        Self::new(ErrorCode::PermissionDenied, culprit_model::message!("engine.secrets.redaction_key_unavailable"))
    }
}

#[cfg(test)]
pub(crate) fn stamp_snapshot(
    snapshot: &mut SnapshotDraft,
    config: &Path,
    store: &dyn SecretStore,
) -> culprit_model::error::Result<()> {
    let ingress = RedactionIngress::for_detached_digest(config, store, config)?;
    stamp_snapshot_with(snapshot, &ingress);
    Ok(())
}

#[cfg(test)]
pub(crate) fn stamp_snapshot_with(snapshot: &mut SnapshotDraft, ingress: &RedactionIngress) {
    stamp_input(snapshot, &mut [], ingress);
}

/// Stamp the complete prepared input once. Provider labels and retained baselines can share
/// the same identity, but each wire value keeps only the entries it needs when detached.
pub(crate) fn stamp_input(
    snapshot: &mut SnapshotDraft,
    retained: &mut [BaselineReference],
    ingress: &RedactionIngress,
) {
    stamp_labels(snapshot, retained, |kind, raw| ingress.stamp_kind(kind, raw));
}

fn stamp_labels(
    snapshot: &mut SnapshotDraft,
    retained: &mut [BaselineReference],
    mut issue: impl FnMut(SensitiveKind, &str) -> RedactionToken,
) {
    let mut entries = BTreeMap::new();
    culprit_core::redact::visit_snapshot_sensitive(snapshot, &mut |kind, raw| {
        entries.entry((kind, raw.to_owned())).or_insert_with(|| issue(kind, raw));
    });
    let stamps = RedactionStamps::from_entries(entries);
    let issued = stamps.lookup();
    if let Some(pressure) = &mut snapshot.pressure {
        for file in &mut pressure.files {
            file.name_token = issued.token(SensitiveKind::FilePath, &file.name).cloned();
        }
    }
    let path_token = |name: &str| {
        if name.contains(['/', '\\']) { issued.token(SensitiveKind::FilePath, name).cloned() } else { None }
    };
    for space in snapshot.spaces_mut() {
        space.name_token = path_token(&space.name);
        for part in &mut space.parts {
            part.name_token = path_token(&part.name);
        }
    }

    // Workload and index-age references can outlive the snapshot. Each carries its own
    // subset. Labels unique to retained history stay out of the current snapshot.
    let workload = snapshot.workload.iter_mut().flat_map(|workload| &mut workload.history_inputs);
    let mut history = BTreeMap::new();
    for reference in workload.chain(retained) {
        let mut subset = BTreeMap::new();
        culprit_model::redact::visit_baseline_sensitive(reference, &mut |kind, raw| {
            let key = (kind, raw.to_owned());
            let token = issued
                .token(kind, raw)
                .cloned()
                .unwrap_or_else(|| history.entry(key.clone()).or_insert_with(|| issue(kind, raw)).clone());
            subset.insert(key, token);
        });
        reference.redaction_stamps = Some(RedactionStamps::from_entries(subset));
    }
    snapshot.redaction_stamps = Some(stamps);
}

/// Only the completed analysis can introduce new finding and job links. Caller-supplied
/// selectors are never added. Source labels already stamped at intake keep their tokens.
pub(crate) fn stamp_report_ids(report: &mut culprit_core::Report, ingress: &RedactionIngress) {
    let Some(stamps) = report.snapshot.redaction_stamps.as_mut() else { return };
    if stamps.is_already_shared() {
        return;
    }
    let issued = stamps.lookup();
    let mut derived = BTreeMap::new();
    let mut record = |kind, raw: &str| {
        if !raw.is_empty() && issued.token(kind, raw).is_none() {
            derived.entry((kind, raw.to_owned())).or_insert_with(|| ingress.stamp_kind(kind, raw));
        }
    };
    for (_, raw) in report.findings.iter().filter_map(crate::presentation::mask::finding_mask_input) {
        record(SensitiveKind::NativeIdentity, raw);
    }
    if let Some(jobs) = report.sections.jobs() {
        for row in &jobs.rows {
            record(SensitiveKind::ObservationId, &row.observation_key);
            if let Some(job) = &row.job_id {
                record(SensitiveKind::NativeIdentity, job);
            }
        }
    }
    stamps.extend_derived(derived);
}

pub(crate) fn detach_snapshot(snapshot: &mut SnapshotDraft) {
    snapshot.redaction_stamps = None;
    if let Some(pressure) = &mut snapshot.pressure {
        for file in &mut pressure.files {
            file.name_token = None;
        }
    }
    for space in snapshot.spaces_mut() {
        space.name_token = None;
        for part in &mut space.parts {
            part.name_token = None;
        }
    }
    if let Some(workload) = &mut snapshot.workload {
        for reference in &mut workload.history_inputs {
            detach_baseline(reference);
        }
    }
}

pub(crate) fn detach_baseline(reference: &mut BaselineReference) {
    reference.redaction_stamps = None;
}

pub(crate) struct RedactionIngress {
    ipad: Secret<Box<[u8]>>,
    opad: Secret<Box<[u8]>>,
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
        let mut raw = Secret::new(vec![0u8; KEY_BYTES].into_boxed_slice());
        SystemRandom::new().fill(raw.expose_value_mut()).map_err(|_| RedactionKeyUnavailable)?;
        let mut material = Secret::new(String::with_capacity(KEY_BYTES * 2));
        write_hex(raw.expose_value(), material.expose_value_mut());
        let ingress = Self::from_secret(&material)?;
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
        if !constant_time_eq(recorded.as_slice(), expected_id.as_bytes()) {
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

    /// Explicit files and unclaimed history have no saved route. Keep the two sides of one digest
    /// comparable without granting an imported connection name access to any saved token domain.
    pub(crate) fn for_detached_digest(config: &Path, store: &dyn SecretStore, source: &Path) -> KeyResult<Self> {
        Self::derive(config, store, DETACHED_DIGEST_DOMAIN, source.as_os_str().as_encoded_bytes())
    }

    /// Keep a fingerprint for denied operations whose supplied alias has no saved row, without
    /// ever producing a fingerprint from a saved connection's key.
    pub(crate) fn for_unresolved_audit(config: &Path, store: &dyn SecretStore, alias: Option<&str>) -> KeyResult<Self> {
        Self::derive(config, store, UNRESOLVED_AUDIT_DOMAIN, alias.unwrap_or_default().as_bytes())
    }

    pub(crate) fn audit_sql_fingerprint(&self, sql: &str) -> String {
        let mac = self.hmac_sha256(&[AUDIT_SQL_DOMAIN, sql.as_bytes()]);
        format!("redacted-{}", hex(&mac))
    }

    fn derive(config: &Path, store: &dyn SecretStore, domain: &[u8], identity: &[u8]) -> KeyResult<Self> {
        let workspace = Self::load(config, store)?;
        let key = workspace.hmac_sha256(&[domain, identity]);
        Ok(Self::from_key_bytes(&key))
    }

    /// Compute the domain-separated HMAC-SHA-256 redaction token for a raw label of `kind`.
    /// A token-shaped raw label is still treated as raw input and hashed under its domain.
    pub(crate) fn stamp_kind(&self, kind: SensitiveKind, raw: &str) -> RedactionToken {
        let mac = self.hmac_sha256(&[TOKEN_DOMAIN, kind.domain_tag().as_bytes(), b"\0", raw.as_bytes()]);
        RedactionToken::try_from(format!("redacted-{}", hex(&mac)))
            .expect("HMAC-SHA256 produces a canonical redaction token")
    }

    /// Consume the raw label from a qualified input. A token-shaped raw label is still raw.
    #[cfg(test)]
    pub(crate) fn stamp(&self, kind: SensitiveKind, raw: String) -> SensitiveValue {
        let token = self.stamp_kind(kind, &raw);
        SensitiveValue { token: Some(token), plain: Some(raw) }
    }

    #[cfg(test)]
    pub(crate) fn from_test_secret(material: &Secret) -> KeyResult<Self> {
        Self::from_secret(material)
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
        // RFC 2104 pads over the 64-byte hex workspace key or a 32-byte derived key.
        // Heap-boxed slices never reallocate and never copy key bytes across stack frames on move.
        let mut ipad = Secret::new(vec![0x36u8; HMAC_BLOCK_BYTES].into_boxed_slice());
        let mut opad = Secret::new(vec![0x5cu8; HMAC_BLOCK_BYTES].into_boxed_slice());
        for (i, &byte) in bytes.iter().enumerate() {
            ipad.expose_value_mut()[i] ^= byte;
            opad.expose_value_mut()[i] ^= byte;
        }
        Self { ipad, opad }
    }

    fn key_id(&self) -> String {
        let mac = self.hmac_sha256(&[KEY_ID_DOMAIN]);
        hex(&mac[..KEY_ID_BYTES])
    }

    fn hmac_sha256(&self, parts: &[&[u8]]) -> culprit_model::Zeroizing<Box<[u8]>> {
        let mut inner = Sha256::new();
        inner.update(self.ipad.expose_value());
        for part in parts {
            inner.update(part);
        }
        let mut inner_digest = culprit_model::Zeroizing::new(vec![0u8; 32].into_boxed_slice());
        inner.finalize_into((&mut inner_digest[..]).try_into().expect("32-byte SHA-256 digest"));
        let mut outer = Sha256::new();
        outer.update(self.opad.expose_value());
        outer.update(inner_digest.as_ref());
        let mut mac = culprit_model::Zeroizing::new(vec![0u8; 32].into_boxed_slice());
        outer.finalize_into((&mut mac[..]).try_into().expect("32-byte SHA-256 digest"));
        mac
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
    use culprit_model::{Secret, error::ErrorCode, identity::BaselineReference};

    use super::*;
    use crate::secrets::Memory;

    fn workspace_path(root: &Path, label: &str) -> Paths {
        let config = root.join(label);
        Paths { data: config.clone(), config }
    }

    #[test]
    fn one_issuance_covers_snapshot_workload_and_retained_baselines_without_grafting_history() {
        let ingress = RedactionIngress::from_secret(&Secret::new("7".repeat(64))).unwrap();
        let mut snapshot: SnapshotDraft =
            serde_json::from_str(include_str!("../../../fixtures/postgres-demo.json")).unwrap();
        let database = snapshot.server.database.clone();
        let mut previous = culprit_model::identity::ScanReference::from(&snapshot);
        previous.id = Some("previous-scan".into());
        let baseline = BaselineReference {
            purpose: culprit_model::identity::BaselinePurpose::WorkloadTrend,
            scan: previous,
            measurement: snapshot.identified_measurement(),
            redaction_stamps: Some(RedactionStamps::shared()),
        };
        snapshot.workload.as_mut().unwrap().history_inputs.push(baseline.clone());
        let mut age = baseline;
        age.purpose = culprit_model::identity::BaselinePurpose::IndexAge;
        age.scan.id = Some("age-only".into());
        let mut retained = [age.clone(), age];
        let mut issued = std::collections::BTreeSet::new();
        stamp_labels(&mut snapshot, &mut retained, |kind, raw| {
            assert!(issued.insert((kind, raw.to_owned())), "issued a second token for a {kind:?} label");
            ingress.stamp_kind(kind, raw)
        });
        let stamps = snapshot.redaction_stamps.as_ref().unwrap();
        assert_eq!(stamps.len() + 1, issued.len());
        let current = stamps.lookup();
        assert!(current.token(SensitiveKind::ScanId, "age-only").is_none());
        let database_token = current.token(SensitiveKind::DatabaseName, &database).unwrap();
        let workload = snapshot.workload.as_ref().unwrap().history_inputs.last().unwrap();
        for reference in retained.iter().chain([workload]) {
            let lookup = reference.redaction_stamps.as_ref().unwrap().lookup();
            assert!(!lookup.is_already_shared());
            assert_eq!(lookup.token(SensitiveKind::DatabaseName, &database), Some(database_token));
            assert!(lookup.token(SensitiveKind::ScanId, reference.scan.id.as_deref().unwrap()).is_some());
        }
        let mut published = retained[0].clone();
        culprit_model::redact::redact_baseline(&mut published);
        let once = published.clone();
        culprit_model::redact::redact_baseline(&mut published);
        assert_eq!(published, once);
        assert_eq!(published.scan.database.as_ref().unwrap().database, database_token.as_str());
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

        let err = stamp_snapshot(&mut projection, &paths.config, &store).unwrap_err();
        assert_eq!(err.code, ErrorCode::PermissionDenied);
        RedactionIngress::initialize_new(&paths, &store).unwrap();
        stamp_snapshot(&mut projection, &paths.config, &store).unwrap();
        let file = &projection.pressure.as_ref().unwrap().files[0];
        assert_eq!(file.name, raw);
        assert!(file.name_token.is_some());
        assert!(projection.redaction_stamps.as_ref().is_some_and(|s| !s.is_empty()));
        assert_eq!(serde_json::to_vec(&original).unwrap(), bytes);

        detach_snapshot(&mut projection);
        assert!(projection.pressure.as_ref().unwrap().files[0].name_token.is_none());
        assert!(projection.redaction_stamps.is_none());
    }

    #[test]
    fn only_a_new_workspace_can_initialize_and_reopen_its_key() {
        let parent = tempfile::tempdir().unwrap();
        let first = workspace_path(parent.path(), "first");
        let second = workspace_path(parent.path(), "second");
        let store = Memory::default();
        assert_eq!(RedactionIngress::load(&first.config, &store).err(), Some(RedactionKeyUnavailable));
        assert!(!first.config.exists());

        let a = RedactionIngress::initialize_new(&first, &store)
            .unwrap()
            .stamp(SensitiveKind::FilePath, "/volume/data.db".into());
        let b = RedactionIngress::initialize_new(&second, &store)
            .unwrap()
            .stamp(SensitiveKind::FilePath, "/volume/data.db".into());
        let reopened = RedactionIngress::load(&first.config, &store)
            .unwrap()
            .stamp(SensitiveKind::FilePath, "/volume/data.db".into());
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
        let stamp = |ingress: RedactionIngress| ingress.stamp(SensitiveKind::FilePath, "label".into()).token;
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
    fn stamp_is_domain_separated_by_kind_and_authenticates_token_shaped_input() {
        let key_hex = "1".repeat(64);
        let ingress = RedactionIngress::from_secret(&Secret::new(key_hex)).unwrap();
        let other_key = RedactionIngress::from_secret(&Secret::new("2".repeat(64))).unwrap();

        let file = ingress.stamp(SensitiveKind::FilePath, "/volume/data.db".into());
        let file_token = file.token.as_ref().unwrap();
        assert!(file_token.as_str().starts_with("redacted-"));
        assert_eq!(file_token.as_str().len(), "redacted-".len() + 64);

        // Same key, same string, different kind -> distinct token for every pair of kinds.
        let mut seen = std::collections::BTreeSet::new();
        for kind in SensitiveKind::ALL {
            let token = ingress.stamp_kind(*kind, "shared-canary-label");
            assert!(seen.insert(token.as_str().to_owned()), "domain collision for kind {kind:?}: {}", token.as_str());
        }

        // Same kind, same string, different workspace key -> distinct token.
        assert_ne!(
            ingress.stamp_kind(SensitiveKind::HostEndpoint, "db.internal.invalid:5432"),
            other_key.stamp_kind(SensitiveKind::HostEndpoint, "db.internal.invalid:5432")
        );

        let shared = file.clone().into_shared();
        assert!(file.matches_token_in_same_workspace(&shared));
        assert!(shared.plain.is_none());

        let shaped = ingress.stamp(SensitiveKind::FilePath, file_token.as_str().into());
        assert_eq!(shaped.plain.as_deref(), Some(file_token.as_str()));
        assert_ne!(shaped.token.as_ref().unwrap(), file_token);
    }

    #[test]
    fn missing_key_refuses_even_for_a_snapshot_without_storage_files() {
        let home = tempfile::tempdir().unwrap();
        let paths = workspace_path(home.path(), "unprovisioned");
        let store = Memory::default();
        let mut snapshot: SnapshotDraft =
            serde_json::from_str(include_str!("../../../fixtures/sqlite-demo.json")).unwrap();
        snapshot.pressure = None;

        let err = stamp_snapshot(&mut snapshot, &paths.config, &store).unwrap_err();
        assert_eq!(err.code, ErrorCode::PermissionDenied);
        assert!(snapshot.redaction_stamps.is_none());
        assert!(!paths.config.exists());
    }

    #[test]
    fn redacted_snapshot_and_report_contain_zero_cleartext_identities_and_zero_key_bytes() {
        use culprit_portable_roster::engine_ids;
        let key_hex = "a9b8c7d6e5f40312a9b8c7d6e5f40312a9b8c7d6e5f40312a9b8c7d6e5f40312";
        let ingress = RedactionIngress::from_secret(&Secret::new(key_hex.to_owned())).unwrap();
        let other_ingress = RedactionIngress::from_secret(&Secret::new("f".repeat(64))).unwrap();

        let mut snapshot: SnapshotDraft =
            serde_json::from_str(include_str!("../../../fixtures/mssql-demo.json")).unwrap();
        snapshot.identity = Some(culprit_model::identity::DatabaseIdentity {
            engine: engine_ids::MSSQL,
            database: snapshot.server.database.clone(),
            location: culprit_model::identity::DatabaseLocation::Server {
                host: "canary-host.private.invalid".into(),
                port: 14333,
                instance: Some("CANARY_INSTANCE_01".into()),
            },
            incarnation: Some("canary-incarnation-991".into()),
        });
        snapshot.pressure.get_or_insert_default().files.push(culprit_model::resources::FileIo {
            context: culprit_model::resources::FileIoContext::STORAGE,
            name: "/canary/private-mount/orders.mdf".into(),
            name_token: None,
            kind: culprit_model::FileKind::Data,
            database: Some(snapshot.server.database.clone()),
            reads: 100.0,
            read_ms: Some(250.0),
            read_bytes: Some(819_200.0),
            writes: 0.0,
            write_ms: Some(0.0),
            write_bytes: Some(0.0),
            scope: Some(culprit_model::resources::FileScope::Database),
            stats_reset: None,
            queued_read_ms: None,
            queued_write_ms: None,
            logical_size: None,
            maximum_size: None,
            write_operation: None,
        });
        let mut replica = culprit_model::resources::Replica::new(
            "canary-replica-east.invalid",
            culprit_model::resources::ReplicaRole::Replica,
        );
        replica.state = Some("SYNCHRONIZED".into());
        replica.lag_seconds = Some(0.5);
        replica.error = Some("private socket error".into());
        snapshot.pressure.as_mut().unwrap().replicas.push(replica);

        let mut same_workspace_second = snapshot.clone();
        let mut other_workspace = snapshot.clone();
        stamp_snapshot_with(&mut snapshot, &ingress);
        stamp_snapshot_with(&mut same_workspace_second, &ingress);
        stamp_snapshot_with(&mut other_workspace, &other_ingress);

        let roster = culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL]).unwrap();
        let owner = roster.require(&engine_ids::MSSQL).unwrap();
        let shared_a = shared_from_input(snapshot.into(), &[], &roster, owner).unwrap();
        let shared_b = shared_from_input(same_workspace_second.into(), &[], &roster, owner).unwrap();
        let shared_other = shared_from_input(other_workspace.into(), &[], &roster, owner).unwrap();

        // Same workspace key produces identical tokens across scans.
        assert_eq!(shared_a.snapshot.identity, shared_b.snapshot.identity);
        // Different workspace key produces different tokens.
        assert_ne!(shared_a.snapshot.identity, shared_other.snapshot.identity);

        // Redacted output preserves comparison within the same workspace and refuses across workspaces.
        assert!(shared_a.snapshot.report_comparison(&shared_b.snapshot).allows_comparison());
        assert!(!shared_a.snapshot.report_comparison(&shared_other.snapshot).allows_comparison());

        // Serialized shared report & snapshot contain zero cleartext identities and zero key bytes.
        let serialized_report = serde_json::to_string(&shared_a).unwrap();
        let serialized_snapshot = serde_json::to_string(&shared_a.snapshot).unwrap();
        for needle in [
            "canary-host.private.invalid",
            "CANARY_INSTANCE_01",
            "canary-incarnation-991",
            "/canary/private-mount/orders.mdf",
            "canary-replica-east.invalid",
            "private socket error",
            key_hex,
            &key_hex[..16],
            &key_hex[16..32],
        ] {
            assert!(!serialized_report.contains(needle), "leaked {needle} into shared report");
            assert!(!serialized_snapshot.contains(needle), "leaked {needle} into shared snapshot");
        }
        assert!(shared_a.snapshot.redaction_stamps.as_ref().is_some_and(RedactionStamps::is_already_shared));
        assert_eq!(shared_a.snapshot.redaction_stamps.as_ref().map(RedactionStamps::len), Some(0));

        // Repeat redaction of an already-shared snapshot is idempotent.
        let again = culprit_core::redact::redact_snapshot_in(
            &culprit_core::ResolvedSnapshot::open(&shared_a.snapshot, &roster, owner).unwrap(),
        )
        .unwrap();
        assert_eq!(again.identity, shared_a.snapshot.identity);
        assert_eq!(
            again.pressure.as_ref().unwrap().files.last().unwrap().name,
            shared_a.snapshot.pressure.as_ref().unwrap().files.last().unwrap().name
        );
    }

    fn shared_from_input(
        input: crate::analysis::Input,
        extra: &[std::sync::Arc<dyn culprit_core::Check>],
        roster: &culprit_model::Roster,
        owner: culprit_model::ResolvedEngine,
    ) -> culprit_model::error::Result<culprit_core::Report> {
        let report = crate::analysis::digest_source(input, extra, roster, owner)?;
        crate::presentation::disclosure::report(&crate::resolve_report(&report, roster)?)
    }

    #[test]
    fn nested_plan_redaction_stays_fail_closed_under_keyed_ingress() {
        use culprit_portable_roster::engine_ids;
        let ingress = RedactionIngress::from_secret(&Secret::new("3".repeat(64))).unwrap();
        let mut snapshot: SnapshotDraft =
            serde_json::from_str(include_str!("../../../fixtures/mssql-demo.json")).unwrap();
        let pg_plan = crate::plan_io::read(
            r#"{"Plan":{"Node Type":"Seq Scan","Relation Name":"orders","Filter":"(status = 'secret-val')"}}"#,
            &culprit_portable_roster::builtin_roster(),
        )
        .unwrap();
        snapshot.workload.as_mut().unwrap().queries[0].plan = Some(pg_plan);
        stamp_snapshot_with(&mut snapshot, &ingress);

        // An excluded plan owner still fails closed even after workspace stamping.
        let mssql_only = culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL]).unwrap();
        let owner = mssql_only.require(&engine_ids::MSSQL).unwrap();
        let err = shared_from_input(snapshot.clone().into(), &[], &mssql_only, owner).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidInput);
        assert_eq!(err.hint.as_deref(), Some("postgres"));

        // With both owners admitted, nested plan literals and statement text are redacted.
        let both = culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL, engine_ids::POSTGRES]).unwrap();
        let owner = both.require(&engine_ids::MSSQL).unwrap();
        let shared = shared_from_input(snapshot.into(), &[], &both, owner).unwrap();
        let wire = serde_json::to_string(&shared).unwrap();
        assert!(!wire.contains("secret-val"));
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

        for (kind, raw) in [
            (SensitiveKind::FilePath, "/volume/data.db"),
            (SensitiveKind::HostEndpoint, "db.internal.invalid:5432"),
            (SensitiveKind::Incarnation, "incarnation-991"),
            (SensitiveKind::Node, ""),
            (SensitiveKind::Replica, "replica-east-01"),
        ] {
            let mut ctx = ring::hmac::Context::with_key(&reference_key);
            ctx.update(TOKEN_DOMAIN);
            ctx.update(kind.domain_tag().as_bytes());
            ctx.update(b"\0");
            ctx.update(raw.as_bytes());
            let expected = format!("redacted-{}", hex(ctx.sign().as_ref()));
            assert_eq!(ingress.stamp_kind(kind, raw).as_str(), expected);
        }
    }

    #[test]
    fn redaction_ingress_and_sha2_state_zeroize_on_drop_without_stack_pad_copies_or_leaking_traits() {
        use std::marker::PhantomData;

        trait FallbackTraits {
            fn is_debug(&self) -> bool {
                false
            }
            fn is_clone(&self) -> bool {
                false
            }
            fn is_serialize(&self) -> bool {
                false
            }
            fn is_deserialize(&self) -> bool {
                false
            }
            fn is_zeroize_on_drop(&self) -> bool {
                false
            }
        }
        impl<T: ?Sized> FallbackTraits for T {}

        struct TraitProbe<T: ?Sized>(PhantomData<T>);
        impl<T: ?Sized> TraitProbe<T> {
            fn new() -> Self {
                Self(PhantomData)
            }
        }
        impl<T: std::fmt::Debug + ?Sized> TraitProbe<T> {
            fn is_debug(&self) -> bool {
                true
            }
        }
        impl<T: Clone> TraitProbe<T> {
            fn is_clone(&self) -> bool {
                true
            }
        }
        impl<T: serde::Serialize + ?Sized> TraitProbe<T> {
            fn is_serialize(&self) -> bool {
                true
            }
        }
        impl<'de, T: serde::Deserialize<'de>> TraitProbe<T> {
            fn is_deserialize(&self) -> bool {
                true
            }
        }
        impl<T: culprit_model::ZeroizeOnDrop + ?Sized> TraitProbe<T> {
            fn is_zeroize_on_drop(&self) -> bool {
                true
            }
        }

        // Positive controls proving TraitProbe detects implemented traits.
        assert!(TraitProbe::<String>::new().is_debug());
        assert!(TraitProbe::<String>::new().is_clone());
        assert!(TraitProbe::<String>::new().is_serialize());
        assert!(TraitProbe::<String>::new().is_deserialize());
        assert!(TraitProbe::<culprit_model::Zeroizing<Box<[u8]>>>::new().is_zeroize_on_drop());

        // Sha256 must zeroize its internal state and block buffer on drop via sha2's zeroize feature.
        assert!(
            TraitProbe::<Sha256>::new().is_zeroize_on_drop(),
            "sha2 must enable its zeroize feature so Sha256 implements ZeroizeOnDrop"
        );
        assert!(std::mem::needs_drop::<Sha256>(), "Sha256 must run Drop to wipe its internal state and block buffer");

        // Every field of RedactionIngress must be a ZeroizeOnDrop holder (exhaustive destructure; no `..`),
        // and the pads must stay heap-boxed (never inline 64-byte arrays).
        fn assert_zeroize_on_drop<T: culprit_model::ZeroizeOnDrop>(_: &T) {}
        let ingress = RedactionIngress::from_secret(&Secret::new("a".repeat(64))).unwrap();
        let RedactionIngress { ref ipad, ref opad } = ingress;
        assert_zeroize_on_drop(ipad);
        assert_zeroize_on_drop(opad);
        assert!(
            TraitProbe::<Secret<Box<[u8]>>>::new().is_zeroize_on_drop(),
            "boxed pad holder must implement ZeroizeOnDrop"
        );
        assert_eq!(
            std::mem::size_of::<RedactionIngress>(),
            2 * std::mem::size_of::<Secret<Box<[u8]>>>(),
            "RedactionIngress pads must be heap-boxed slices rather than inline stack arrays"
        );

        // Neither RedactionIngress nor its boxed pad holder may implement Debug, Clone, Serialize, or Deserialize.
        assert!(!TraitProbe::<RedactionIngress>::new().is_debug());
        assert!(!TraitProbe::<RedactionIngress>::new().is_clone());
        assert!(!TraitProbe::<RedactionIngress>::new().is_serialize());
        assert!(!TraitProbe::<RedactionIngress>::new().is_deserialize());
        assert!(!TraitProbe::<Secret<Box<[u8]>>>::new().is_debug());
        assert!(!TraitProbe::<Secret<Box<[u8]>>>::new().is_clone());
        assert!(!TraitProbe::<Secret<Box<[u8]>>>::new().is_serialize());
        assert!(!TraitProbe::<Secret<Box<[u8]>>>::new().is_deserialize());
    }
}

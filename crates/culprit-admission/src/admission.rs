//! Durable source admission scoped to a saved connection or to draft probes. Authentication may be cancelled; native work stays blocked until explicitly settled.
mod gate;
use crate::durable_fs;
use culprit_model::{Error, ErrorCode, Result, error_detail::CollectionStop, identity::CaptureIdentity};
use culprit_protocol::{
    CollectionAdmissionRecord, CollectionAdmissionStatus, SavedAdmissionTarget, SourceAdmissionStart,
};
pub use gate::{SourceGate, SourcePermit};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{ErrorKind, Read},
    path::{Path, PathBuf},
    sync::Arc,
};
use tokio::sync::Mutex;

/// A new observation is distinct from retries of retained evidence.
pub fn observation_identity() -> Result<CaptureIdentity> {
    Ok(CaptureIdentity { observation_id: durable_fs::random_id()?, revision: None })
}

const FORMAT: u32 = 5;
const MAX_STATE_BYTES: usize = 16 * 1024;
const STATE_FILE: &str = "state.json";
const LOCK_FILE: &str = "owner.lock";

/// Saved scopes use the stable connection ID, independently of aliases or route revisions.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct SourceAdmissionScope(String);

impl SourceAdmissionScope {
    pub fn saved(id: &str) -> Self {
        Self(format!("saved-{}", culprit_model::plan::digest(id.as_bytes())))
    }

    pub fn unsaved() -> Self {
        Self("unsaved".into())
    }

    pub fn directory(&self, root: &Path) -> PathBuf {
        root.join(&self.0)
    }

    fn from_directory(entry: &fs::DirEntry) -> Result<Self> {
        let name = entry.file_name().into_string().map_err(|_| storage())?;
        if !entry.file_type().map_err(|_| storage())?.is_dir()
            || (name != "unsaved" && !name.strip_prefix("saved-").is_some_and(culprit_model::valid_digest))
        {
            return Err(storage());
        }
        Ok(Self(name))
    }

    fn matches(&self, start: &SourceAdmissionStart, observation_id: &str) -> bool {
        valid_observation(observation_id)
            && start.matches_observation(observation_id)
            && start
                .saved_target()
                .map_or_else(|| self.0 == "unsaved", |target| *self == Self::saved(&target.route.connection_id))
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "kebab-case", deny_unknown_fields)]
enum Work {
    Quiet {},
    Started { observation_id: String, start: Box<SourceAdmissionStart> },
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Stored {
    format: u32,
    scope: String,
    work: Work,
}
struct Record {
    work: Work,
    written_at: Option<std::time::SystemTime>,
}
struct Journal {
    root: PathBuf,
    scope: SourceAdmissionScope,
    work: Work,
    _owner: durable_fs::ExclusiveFile,
}
#[derive(Clone)]
pub struct SourceAdmission {
    journal: Arc<Mutex<Journal>>,
}

impl SourceAdmission {
    pub async fn acquire(root: PathBuf, scope: SourceAdmissionScope) -> Result<Self> {
        let guard = Self::open(root, scope).await?;
        if guard.status().await.source_quiescence_required {
            return Err(unconfirmed());
        }
        Ok(guard)
    }
    async fn open(root: PathBuf, scope: SourceAdmissionScope) -> Result<Self> {
        let journal =
            tokio::task::spawn_blocking(move || Journal::open(&root, scope)).await.map_err(|_| storage())??;
        Ok(Self { journal: Arc::new(Mutex::new(journal)) })
    }
    pub async fn started(&self, observation_id: String, start: SourceAdmissionStart) -> Result<()> {
        let mut journal = self.journal.clone().lock_owned().await;
        if !journal.scope.matches(&start, &observation_id) {
            return Err(storage());
        }
        tokio::task::spawn_blocking(move || {
            if matches!(journal.work, Work::Started { .. }) {
                return Err(unconfirmed());
            }
            journal.write(Work::Started { observation_id, start: Box::new(start) })
        })
        .await
        .map_err(|_| storage())?
    }
    /// Only the native owner's confirmed closure permits this transition; dropping a guard never clears debt.
    pub async fn confirmed_quiet(&self) -> Result<()> {
        self.write(Work::Quiet {}).await
    }
    async fn write(&self, work: Work) -> Result<()> {
        // Hold the mutation lock before dispatch, so a cancelled write cannot race a later quiet acknowledgement.
        let mut journal = self.journal.clone().lock_owned().await;
        tokio::task::spawn_blocking(move || journal.write(work)).await.map_err(|_| storage())?
    }
    pub async fn status(&self) -> CollectionAdmissionStatus {
        status(&self.journal.lock().await.work)
    }
    pub async fn inspect(root: PathBuf) -> Result<CollectionAdmissionStatus> {
        Ok(Self::pending_records(root).await?.into_iter().next().map_or_else(|| status(&Work::Quiet {}), |r| r.status))
    }
    /// The workspace summary includes pending observations on removed routes.
    pub async fn pending_records(root: PathBuf) -> Result<Vec<CollectionAdmissionRecord>> {
        tokio::task::spawn_blocking(move || {
            let mut records = pending(&root)?;
            records.sort_by_key(|(_, record)| record.written_at);
            Ok(records.into_iter().map(|(_, record)| record.public()).collect())
        })
        .await
        .map_err(|_| storage())?
    }

    pub async fn inspect_scope(root: PathBuf, scope: SourceAdmissionScope) -> Result<CollectionAdmissionRecord> {
        tokio::task::spawn_blocking(move || {
            check_root(&root)?;
            match fs::symlink_metadata(scope.directory(&root)) {
                Err(error) if error.kind() == ErrorKind::NotFound => Ok(Record::quiet().public()),
                Ok(metadata) if metadata.is_dir() => Ok(read(&root, &scope)?.public()),
                _ => Err(storage()),
            }
        })
        .await
        .map_err(|_| storage())?
    }

    /// The operator has verified this observation. Select its journal, then check it again under its owner lock.
    pub async fn acknowledge(
        root: PathBuf,
        observation_id: &str,
        gate_for_scope: impl FnOnce(&SourceAdmissionScope) -> Option<Arc<SourceGate>>,
    ) -> Result<()> {
        if !valid_observation(observation_id) {
            return Err(wrong_observation());
        }
        let id = observation_id.to_owned();
        let root_for_search = root.clone();
        let (scope, start) = tokio::task::spawn_blocking(move || {
            let mut matching = pending(&root_for_search)?.into_iter().filter_map(|(scope, record)| match record.work {
                Work::Started { observation_id, start } if observation_id == id => Some((scope, start)),
                _ => None,
            });
            let matched = matching.next().ok_or_else(wrong_observation)?;
            if matching.next().is_some() {
                return Err(storage());
            }
            Ok(matched)
        })
        .await
        .map_err(|_| storage())??;
        Self::acknowledge_start(root, scope, observation_id, |pending| pending == start.as_ref(), gate_for_scope).await
    }

    /// Only the selected route's owner lock can authorize clearing its observation.
    pub async fn acknowledge_saved_start(
        root: PathBuf,
        original: &SavedAdmissionTarget,
        observation_id: &str,
        gate_for_scope: impl FnOnce(&SourceAdmissionScope) -> Option<Arc<SourceGate>>,
    ) -> Result<()> {
        Self::acknowledge_start(
            root,
            SourceAdmissionScope::saved(&original.route.connection_id),
            observation_id,
            |start| start.saved_target() == Some(original),
            gate_for_scope,
        )
        .await
    }

    async fn acknowledge_start(
        root: PathBuf,
        scope: SourceAdmissionScope,
        observation_id: &str,
        matches_start: impl FnOnce(&SourceAdmissionStart) -> bool,
        gate_for_scope: impl FnOnce(&SourceAdmissionScope) -> Option<Arc<SourceGate>>,
    ) -> Result<()> {
        if !valid_observation(observation_id) {
            return Err(wrong_observation());
        }
        let owner = Self::open(root, scope).await?;
        let mut journal = owner.journal.lock_owned().await;
        let Work::Started { observation_id: pending, start } = &journal.work else {
            return Err(wrong_observation());
        };
        if pending != observation_id || !matches_start(start) {
            return Err(wrong_observation());
        }
        let gate = gate_for_scope(&journal.scope);
        // One worker owns both transitions even if the command is dropped during publication.
        tokio::task::spawn_blocking(move || {
            journal.write(Work::Quiet {})?;
            if let Some(gate) = gate {
                gate.resume();
            }
            Ok(())
        })
        .await
        .map_err(|_| storage())?
    }
}

impl Record {
    fn quiet() -> Self {
        Self { work: Work::Quiet {}, written_at: None }
    }

    fn public(self) -> CollectionAdmissionRecord {
        let status = status(&self.work);
        let recorded_at_unix_seconds = self
            .written_at
            .filter(|_| status.source_quiescence_required)
            .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|duration| duration.as_secs());
        let original_target = match self.work {
            Work::Quiet {} => None,
            Work::Started { start, .. } => match *start {
                SourceAdmissionStart::Saved { target, .. } => Some(target),
                SourceAdmissionStart::Draft { .. } => None,
            },
        };
        CollectionAdmissionRecord { status, original_target, recorded_at_unix_seconds }
    }
}

fn check_root(root: &Path) -> Result<bool> {
    match fs::symlink_metadata(root) {
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(false),
        Ok(metadata) if metadata.is_dir() => {}
        _ => return Err(storage()),
    }
    // The workspace-wide layout put its owner and state directly in this directory.
    // A lock alone may mean native work has started. Never inspect or replace either artifact.
    for file in [LOCK_FILE, STATE_FILE, ".state.json.new"] {
        match fs::symlink_metadata(root.join(file)) {
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Ok(_) => return Err(storage().with_hint(culprit_model::t!("collection.admission.unsupported_layout"))),
            Err(_) => return Err(storage()),
        }
    }
    Ok(true)
}

fn pending(root: &Path) -> Result<Vec<(SourceAdmissionScope, Record)>> {
    if !check_root(root)? {
        return Ok(Vec::new());
    }
    let mut records = Vec::new();
    for entry in fs::read_dir(root).map_err(|_| storage())? {
        let scope = SourceAdmissionScope::from_directory(&entry.map_err(|_| storage())?)?;
        let record = read(root, &scope)?;
        if matches!(record.work, Work::Started { .. }) {
            records.push((scope, record));
        }
    }
    records.sort_by(|(left, _), (right, _)| left.cmp(right));
    Ok(records)
}

fn wrong_observation() -> Error {
    Error::invalid(culprit_model::t!("collection.admission.wrong_observation"))
}

impl Journal {
    fn open(root: &Path, scope: SourceAdmissionScope) -> Result<Self> {
        check_root(root)?;
        create_directory(root)?;
        let directory = scope.directory(root);
        create_directory(&directory)?;
        // A concurrent first owner may have created either directory before syncing its parent.
        durable_fs::sync_directory(parent_directory(root)).map_err(|_| storage())?;
        durable_fs::sync_directory(root).map_err(|_| storage())?;
        match durable_fs::create_file(&directory.join(LOCK_FILE)) {
            Ok(file) => file.sync_all().map_err(|_| storage())?,
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
            Err(_) => return Err(storage()),
        }
        durable_fs::sync_directory(&directory).map_err(|_| storage())?;
        let owner = durable_fs::own_file(&directory.join(LOCK_FILE)).map_err(|error| match error {
            durable_fs::OwnershipError::Contended => {
                Error::new(ErrorCode::QueryFailed, culprit_model::t!("collection.admission.busy"))
                    .with_detail(culprit_model::ErrorDetail::SourceAdmissionBusy)
            }
            _ => storage(),
        })?;
        check_root(root)?;
        let work = read(root, &scope)?.work;
        Ok(Self { root: directory, scope, work, _owner: owner })
    }
    fn write(&mut self, work: Work) -> Result<()> {
        check_root(parent_directory(&self.root))?;
        let path = self.root.join(STATE_FILE);
        let temporary = path.with_file_name(format!(".{STATE_FILE}.new"));
        // Exclusive ownership makes an abandoned publication temporary safe to remove. Never recover its contents.
        match fs::symlink_metadata(&temporary) {
            Ok(metadata) if metadata.file_type().is_file() => fs::remove_file(&temporary).map_err(|_| storage())?,
            Ok(_) => return Err(storage()),
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(_) => return Err(storage()),
        }
        let bytes = durable_fs::json_bytes(
            &Stored { format: FORMAT, scope: self.scope.0.clone(), work: work.clone() },
            MAX_STATE_BYTES,
        )
        .map_err(|_| storage())?;
        durable_fs::publish(&path, &bytes).map_err(|_| storage())?;
        self.work = work;
        Ok(())
    }
}
fn read(root: &Path, scope: &SourceAdmissionScope) -> Result<Record> {
    let path = scope.directory(root).join(STATE_FILE);
    match fs::symlink_metadata(&path) {
        Err(error) if error.kind() == ErrorKind::NotFound => {
            return Ok(Record::quiet());
        }
        Ok(metadata) if metadata.file_type().is_file() => {}
        _ => return Err(storage()),
    }
    let mut bytes = Vec::new();
    let file = durable_fs::regular_file(&path).map_err(|_| storage())?;
    let written_at = file.metadata().and_then(|metadata| metadata.modified()).ok();
    file.take((MAX_STATE_BYTES + 1) as u64).read_to_end(&mut bytes).map_err(|_| storage())?;
    if bytes.len() > MAX_STATE_BYTES {
        return Err(storage());
    }
    let Stored { format, scope: bound, work } = serde_json::from_slice(&bytes).map_err(|_| storage())?;
    if format != FORMAT || bound != scope.0 {
        return Err(storage());
    }
    if let Work::Started { observation_id, start } = &work
        && !scope.matches(start, observation_id)
    {
        return Err(storage());
    }
    Ok(Record { work, written_at })
}
fn create_directory(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_dir() => return Ok(()),
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        _ => return Err(storage()),
    }
    create_directory(parent_directory(path))?;
    match durable_fs::create_directory(path) {
        Ok(()) => Ok(()),
        Err(error)
            if error.kind() == ErrorKind::AlreadyExists
                && fs::symlink_metadata(path).is_ok_and(|metadata| metadata.file_type().is_dir()) =>
        {
            Ok(())
        }
        Err(_) => Err(storage()),
    }
}
fn parent_directory(path: &Path) -> &Path {
    path.parent().filter(|parent| !parent.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."))
}
fn status(work: &Work) -> CollectionAdmissionStatus {
    match work {
        Work::Quiet {} => {
            CollectionAdmissionStatus { observation_id: None, route: None, source_quiescence_required: false }
        }
        Work::Started { observation_id, start } => CollectionAdmissionStatus {
            observation_id: Some(observation_id.clone()),
            route: Some(start.association()),
            source_quiescence_required: true,
        },
    }
}
fn valid_observation(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}
fn storage() -> Error {
    Error::new(ErrorCode::QueryFailed, culprit_model::t!("collection.admission.storage"))
        .with_hint(culprit_model::t!("collection.admission.storage_hint"))
        .with_detail(culprit_model::ErrorDetail::CollectionStopped(CollectionStop::StorageFailed))
}
fn unconfirmed() -> Error {
    CollectionStop::CancellationUnconfirmed.error().with_hint(culprit_model::t!("collection.admission.recover_hint"))
}

#[cfg(test)]
mod tests;

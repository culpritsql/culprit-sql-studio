//! Durable source admission scoped to a saved connection or to draft probes. Authentication may be cancelled; native work stays blocked until explicitly settled.
mod gate;
mod sessions;
use crate::durable_fs;
use culprit_model::{Error, ErrorCode, Result, error_detail::CollectionStop, identity::CaptureIdentity};
use culprit_protocol::{
    CollectionAdmissionRecord, CollectionAdmissionStatus, SavedAdmissionTarget, SourceAdmissionStart,
    lost_read::RecordedSessions,
};
pub use gate::{SourceGate, SourcePermit};
use serde::{Deserialize, Serialize};
pub use sessions::EqualLogins;
use std::{
    fs,
    io::{ErrorKind, Read},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use tokio::sync::Mutex;

/// A new observation is distinct from retries of retained evidence.
pub fn observation_identity() -> Result<CaptureIdentity> {
    Ok(CaptureIdentity { observation_id: durable_fs::random_id()?, revision: None })
}

const FORMAT: u32 = 7;
const MAX_STATE_BYTES: usize = 32 * 1024;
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

    pub fn record_file(&self, root: &Path) -> PathBuf {
        self.directory(root).join(STATE_FILE)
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
    Started {
        observation_id: String,
        start: Box<SourceAdmissionStart>,
        sessions: RecordedSessions,
        /// Unix seconds. The time of the file changes with each session that is written down.
        since: u64,
    },
}

impl Work {
    fn since(&self) -> Option<u64> {
        match self {
            Self::Quiet {} => None,
            Self::Started { since, .. } => Some(*since),
        }
    }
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
}
struct Journal {
    root: PathBuf,
    scope: SourceAdmissionScope,
    work: Work,
    _owner: durable_fs::FileLock,
}
pub struct UnfinishedRecord {
    pub record: CollectionAdmissionRecord,
    pub sessions: RecordedSessions,
    /// The read's own operation is still running, or somebody only looks at the record.
    pub owned: bool,
}
/// Nobody can tell whether a read still runs behind this file. It refuses its own connection, and no other one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnreadableFile {
    /// Without one, the file is no record at all.
    pub scope: Option<SourceAdmissionScope>,
    pub path: PathBuf,
}
pub struct Unfinished {
    pub records: Vec<UnfinishedRecord>,
    pub unreadable: Vec<UnreadableFile>,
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
        let journal = crate::disk::run(move || Journal::open(&root, scope)).await.map_err(|_| storage())??;
        Ok(Self { journal: Arc::new(Mutex::new(journal)) })
    }
    /// For an operation that doesn't write its sessions down, so nobody can ask the server about them later.
    pub async fn started(&self, observation_id: String, start: SourceAdmissionStart) -> Result<()> {
        self.begin(observation_id, start, RecordedSessions::unnamed()).await
    }
    async fn begin(
        &self,
        observation_id: String,
        start: SourceAdmissionStart,
        sessions: RecordedSessions,
    ) -> Result<()> {
        let mut journal = self.journal.clone().lock_owned().await;
        if !journal.scope.matches(&start, &observation_id) {
            return Err(storage());
        }
        let since = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs();
        crate::disk::run(move || {
            if matches!(journal.work, Work::Started { .. }) {
                return Err(unconfirmed());
            }
            journal.write(Work::Started { observation_id, start: Box::new(start), sessions, since })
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
        crate::disk::run(move || journal.write(work)).await.map_err(|_| storage())?
    }
    pub async fn status(&self) -> CollectionAdmissionStatus {
        status(&self.journal.lock().await.work)
    }
    pub async fn inspect(root: PathBuf) -> Result<CollectionAdmissionStatus> {
        Ok(Self::pending_records(root).await?.into_iter().next().map_or_else(|| status(&Work::Quiet {}), |r| r.status))
    }
    /// The workspace summary includes pending observations on removed routes.
    pub async fn pending_records(root: PathBuf) -> Result<Vec<CollectionAdmissionRecord>> {
        crate::disk::run(move || {
            let mut records = pending(&root)?;
            records.sort_by_key(|(_, record)| record.work.since());
            Ok(records.into_iter().map(|(_, record)| record.public()).collect())
        })
        .await
        .map_err(|_| storage())?
    }

    /// Every pending record, and whether somebody owns it right now. One bad file doesn't hide the others.
    pub async fn unfinished_records(root: PathBuf) -> Result<Unfinished> {
        crate::disk::run(move || {
            let (started, mut unreadable) = scan(&root)?;
            let mut records = Vec::new();
            for (scope, _) in started {
                let owned = match Journal::open(&root, scope.clone()) {
                    Ok(_owner) => Ok(false),
                    Err(error) if error.detail == Some(culprit_model::ErrorDetail::SourceAdmissionBusy) => Ok(true),
                    Err(error) => Err(error),
                };
                match owned.and_then(|owned| Ok((owned, read(&root, &scope)?))) {
                    Ok((owned, record)) => {
                        let sessions = match &record.work {
                            Work::Started { sessions, .. } => sessions.clone(),
                            Work::Quiet {} => RecordedSessions::default(),
                        };
                        records.push(UnfinishedRecord { record: record.public(), sessions, owned });
                    }
                    Err(_) => {
                        let path = scope.record_file(&root);
                        unreadable.push(UnreadableFile { scope: Some(scope), path });
                    }
                }
            }
            // An operation that ended in between has left its record quiet.
            records.retain(|unfinished| unfinished.record.status.source_quiescence_required);
            Ok(Unfinished { records, unreadable })
        })
        .await
        .map_err(|_| storage())?
    }

    /// Whether a connection ever had a record. One that is missing proves nothing about an earlier read.
    pub async fn is_recorded(root: PathBuf, scope: SourceAdmissionScope) -> Result<bool> {
        crate::disk::run(move || {
            check_root(&root)?;
            scope.record_file(&root).try_exists().map_err(|_| storage())
        })
        .await
        .map_err(|_| storage())?
    }

    pub async fn inspect_scope(root: PathBuf, scope: SourceAdmissionScope) -> Result<CollectionAdmissionRecord> {
        crate::disk::run(move || {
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
        let (scope, start) = crate::disk::run(move || {
            let (started, unreadable) = scan(&root_for_search)?;
            let mut matching = started.into_iter().filter_map(|(scope, record)| match record.work {
                Work::Started { observation_id, start, .. } if observation_id == id => Some((scope, start)),
                _ => None,
            });
            // The bad file of another connection is no reason to refuse this one.
            let missing = || if unreadable.is_empty() { wrong_observation() } else { storage() };
            let matched = matching.next().ok_or_else(missing)?;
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
        let Work::Started { observation_id: pending, start, .. } = &journal.work else {
            return Err(wrong_observation());
        };
        if pending != observation_id || !matches_start(start) {
            return Err(wrong_observation());
        }
        let gate = gate_for_scope(&journal.scope);
        // One worker owns both transitions even if the command is dropped during publication.
        crate::disk::run(move || {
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
        Self { work: Work::Quiet {} }
    }

    fn public(self) -> CollectionAdmissionRecord {
        let status = status(&self.work);
        let recorded_at_unix_seconds = self.work.since();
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

type StartedRead = (SourceAdmissionScope, Record);

/// A complete answer about every connection, or none.
fn pending(root: &Path) -> Result<Vec<StartedRead>> {
    let (started, unreadable) = scan(root)?;
    if unreadable.is_empty() { Ok(started) } else { Err(storage()) }
}

/// The records of started reads, and the files that nobody can read.
fn scan(root: &Path) -> Result<(Vec<StartedRead>, Vec<UnreadableFile>)> {
    let (mut started, mut unreadable) = (Vec::new(), Vec::new());
    if !check_root(root)? {
        return Ok((started, unreadable));
    }
    for entry in fs::read_dir(root).map_err(|_| storage())? {
        let entry = entry.map_err(|_| storage())?;
        let Ok(scope) = SourceAdmissionScope::from_directory(&entry) else {
            unreadable.push(UnreadableFile { scope: None, path: entry.path() });
            continue;
        };
        match read(root, &scope) {
            Ok(record) if matches!(record.work, Work::Started { .. }) => started.push((scope, record)),
            Ok(_) => {}
            Err(_) => {
                let path = scope.record_file(root);
                unreadable.push(UnreadableFile { scope: Some(scope), path });
            }
        }
    }
    started.sort_by(|(left, _), (right, _)| left.cmp(right));
    unreadable.sort_by(|left, right| left.path.cmp(&right.path));
    Ok((started, unreadable))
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
        crate::disk::written();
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
        crate::disk::written();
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
    file.take((MAX_STATE_BYTES + 1) as u64).read_to_end(&mut bytes).map_err(|_| storage())?;
    if bytes.len() > MAX_STATE_BYTES {
        return Err(storage());
    }
    let Stored { format, scope: bound, work } = serde_json::from_slice(&bytes).map_err(|_| storage())?;
    if format != FORMAT || bound != scope.0 {
        return Err(storage());
    }
    if let Work::Started { observation_id, start, sessions, .. } = &work
        && !(scope.matches(start, observation_id) && sessions.is_valid())
    {
        return Err(storage());
    }
    Ok(Record { work })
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
        Work::Started { observation_id, start, .. } => CollectionAdmissionStatus {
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

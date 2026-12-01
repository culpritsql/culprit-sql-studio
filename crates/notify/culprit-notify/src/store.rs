use culprit_core::{Error, Result, t};
use culprit_read::durable_fs;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    io::Read,
    path::{Path, PathBuf},
    sync::Mutex,
};

const STATE_FILE: &str = "notify-dedup.json";
const MAX_STATE_FILE_BYTES: usize = 8 * 1024 * 1024;
pub(super) const MAX_TRACKED_KEYS: usize = 16_384;
const MAX_PENDING_DELIVERIES: usize = 4_096;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EpisodeAlertStatus {
    Triggered,
    Resolved,
    SuppressedBackfill,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrackedEpisode {
    pub dedup_key: String,
    pub status: EpisodeAlertStatus,
    pub first_observed_at: String,
    pub updated_at: String,
    pub resource_alias: String,
    pub database_name: Option<String>,
    pub environment: Option<String>,
    pub headline: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrackedFinding {
    pub consecutive_windows: u32,
    pub last_window_until: String,
    pub alerted: bool,
    pub resource_alias: String,
    pub database_name: Option<String>,
    pub environment: Option<String>,
    pub headline: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrackedAvailability {
    pub dedup_key: String,
    pub degraded: bool,
    pub last_state: String,
    pub updated_at: String,
    pub resource_alias: String,
    pub database_name: Option<String>,
    pub environment: Option<String>,
}

pub type PendingRouteDelivery = journal::RouteDelivery<crate::SanitizedAlertEvent>;
pub type DeduplicationState = journal::State<crate::SanitizedAlertEvent>;

pub(crate) use journal::JournalDecoder;

pub(crate) fn valid_history_key(key: &str) -> bool {
    !key.is_empty() && !key.contains(char::is_control)
}

/// Resource ID → finding or regression ID → tracked record.
pub type ResourceHistory<T> = BTreeMap<String, BTreeMap<String, T>>;

fn record_count<T>(history: &ResourceHistory<T>) -> usize {
    history.values().map(BTreeMap::len).sum()
}

fn valid_resource_history<T>(history: &ResourceHistory<T>, valid_record: impl Fn(&T) -> bool) -> bool {
    record_count(history) <= MAX_TRACKED_KEYS
        && history.iter().all(|(resource, records)| {
            valid_history_key(resource)
                && !records.is_empty()
                && records.iter().all(|(id, record)| valid_history_key(id) && valid_record(record))
        })
}

// Only the private journal decoder instantiates these records with fields awaiting validation.
mod journal {
    use super::*;

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct RouteDelivery<Event> {
        pub route: String,
        pub queued_at: String,
        pub event: Event,
    }

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct State<Event> {
        pub episodes: BTreeMap<String, TrackedEpisode>,
        pub findings: ResourceHistory<TrackedFinding>,
        pub regressions: ResourceHistory<String>,
        pub availability: BTreeMap<String, TrackedAvailability>,
        pub pending_deliveries: Vec<RouteDelivery<Event>>,
    }
    impl<Event> State<Event> {
        pub(super) fn valid_metadata(&self) -> bool {
            self.episodes.len() <= MAX_TRACKED_KEYS
                && self.availability.len() <= MAX_TRACKED_KEYS
                && self.pending_deliveries.len() <= MAX_PENDING_DELIVERIES
                && self.pending_deliveries.iter().all(|delivery| {
                    crate::valid_route_name(&delivery.route) && crate::valid_queue_timestamp(&delivery.queued_at)
                })
                && self.episodes.iter().all(|(key, episode)| {
                    valid_history_key(key)
                        && crate::evaluator::parse_utc(&episode.first_observed_at).is_ok()
                        && !episode.updated_at.contains(char::is_control)
                        && !episode.dedup_key.contains(char::is_control)
                })
                && valid_resource_history(&self.findings, |finding| {
                    (finding.last_window_until.is_empty() && finding.consecutive_windows == 0)
                        || crate::evaluator::parse_utc(&finding.last_window_until).is_ok()
                })
                && valid_resource_history(&self.regressions, |stamp| crate::evaluator::parse_utc(stamp).is_ok())
                && self.availability.iter().all(|(key, item)| {
                    valid_history_key(key)
                        && !item.updated_at.contains(char::is_control)
                        && !item.dedup_key.contains(char::is_control)
                })
        }
    }

    pub(crate) struct JournalDecoder(());
    #[derive(Serialize, Deserialize)]
    #[serde(tag = "format", content = "state", deny_unknown_fields)]
    pub(super) enum Journal<State> {
        #[serde(rename = "culprit.notify.v3")]
        V3(State),
    }

    pub(super) fn decode(bytes: &[u8]) -> Option<DeduplicationState> {
        let Journal::V3(state): Journal<journal::State<crate::RedactedAlertEvent>> =
            serde_json::from_slice(bytes).ok()?;
        if !state.valid_metadata() {
            return None;
        }
        // The private journal owns already-redacted SQL. Validate structural bounds without reinterpreting escaped text.
        let pending_deliveries = state
            .pending_deliveries
            .into_iter()
            .map(|delivery| {
                Some(PendingRouteDelivery {
                    route: delivery.route,
                    queued_at: delivery.queued_at,
                    event: delivery.event.restore_from_journal(&JournalDecoder(()))?,
                })
            })
            .collect::<Option<_>>()?;
        Some(DeduplicationState {
            episodes: state.episodes,
            findings: state.findings,
            regressions: state.regressions,
            availability: state.availability,
            pending_deliveries,
        })
    }
}

impl Default for DeduplicationState {
    fn default() -> Self {
        Self {
            episodes: BTreeMap::new(),
            findings: BTreeMap::new(),
            regressions: BTreeMap::new(),
            availability: BTreeMap::new(),
            pending_deliveries: Vec::new(),
        }
    }
}

impl DeduplicationState {
    /// Enforce bounded state growth by evicting the oldest entries if capacity is reached.
    pub fn enforce_bounds(&mut self) {
        trim_map(&mut self.episodes, |entry| &entry.updated_at);
        trim_resource_history(&mut self.findings, |entry| &entry.last_window_until);
        trim_resource_history(&mut self.regressions, String::as_str);
        trim_map(&mut self.availability, |entry| &entry.updated_at);
        if self.pending_deliveries.len() > MAX_PENDING_DELIVERIES {
            let drop_count = self.pending_deliveries.len() - MAX_PENDING_DELIVERIES;
            self.pending_deliveries.drain(..drop_count);
        }
    }
}

fn trim_map<T>(map: &mut BTreeMap<String, T>, timestamp: impl Fn(&T) -> &str) {
    let entries = map.iter().map(|(key, record)| (timestamp(record), key));
    let Some((time, key)) = eviction_cutoff(map.len(), entries) else { return };
    let cutoff = (time.to_owned(), key.clone());
    map.retain(|key, record| (timestamp(record), key) > (cutoff.0.as_str(), &cutoff.1));
}

fn trim_resource_history<T>(history: &mut ResourceHistory<T>, timestamp: impl Fn(&T) -> &str) {
    let timestamp = &timestamp;
    let entries = history
        .iter()
        .flat_map(|(resource, records)| records.iter().map(move |(id, record)| (timestamp(record), resource, id)));
    let Some((time, resource, id)) = eviction_cutoff(record_count(history), entries) else { return };
    let cutoff = (time.to_owned(), resource.clone(), id.clone());
    history.retain(|resource, records| {
        records.retain(|id, record| (timestamp(record), resource, id) > (cutoff.0.as_str(), &cutoff.1, &cutoff.2));
        !records.is_empty()
    });
}

/// The last record to evict, ordered by timestamp and then by its unique identity.
fn eviction_cutoff<K: Ord>(count: usize, entries: impl Iterator<Item = K>) -> Option<K> {
    if count <= MAX_TRACKED_KEYS {
        return None;
    }
    let mut by_age: Vec<_> = entries.collect();
    let last_evicted = count - MAX_TRACKED_KEYS - 1;
    by_age.select_nth_unstable(last_evicted);
    Some(by_age.swap_remove(last_evicted))
}

/// The outcome of opening the journal for a real evaluation and delivery run.
pub struct LoadedJournal {
    pub state: DeduplicationState,
    pub discarded: bool,
}

pub trait DeduplicationStore: Send + Sync {
    fn load(&self) -> Result<LoadedJournal>;
    fn save(&self, state: &DeduplicationState) -> Result<()>;
}

#[derive(Default)]
pub struct MemoryDeduplicationStore {
    state: Mutex<DeduplicationState>,
}

impl MemoryDeduplicationStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl DeduplicationStore for MemoryDeduplicationStore {
    fn load(&self) -> Result<LoadedJournal> {
        Ok(LoadedJournal {
            state: self.state.lock().map_err(|_| Error::internal(t!("notify.store.failed")))?.clone(),
            discarded: false,
        })
    }

    fn save(&self, state: &DeduplicationState) -> Result<()> {
        let mut next = state.clone();
        next.enforce_bounds();
        *self.state.lock().map_err(|_| Error::internal(t!("notify.store.failed")))? = next;
        Ok(())
    }
}

/// Atomic file-backed deduplication journal guarded by an exclusive lock file (`culprit_read::durable_fs`).
pub struct DurableFileDeduplicationStore {
    state_path: PathBuf,
    _owner: durable_fs::ExclusiveFile,
}

impl DurableFileDeduplicationStore {
    pub fn open(directory: &Path) -> Result<Self> {
        if !directory.exists() {
            durable_fs::create_directory(directory).map_err(|_| Error::internal(t!("notify.store.failed")))?;
        }
        let lock_path = directory.join("notify-dedup.lock");
        if !lock_path.exists() {
            let _ = durable_fs::create_file(&lock_path);
        }
        let owner = durable_fs::own_file(&lock_path).map_err(|err| match err {
            durable_fs::OwnershipError::Contended => Error::invalid(t!("notify.store.contended")),
            _ => Error::internal(t!("notify.store.failed")),
        })?;
        Ok(Self { state_path: directory.join(STATE_FILE), _owner: owner })
    }

    /// Dry runs read an atomic snapshot without creating the directory, lock, or journal.
    pub fn preview(directory: &Path) -> DeduplicationState {
        read_journal(&directory.join(STATE_FILE)).ok().flatten().unwrap_or_default()
    }

    fn replace_journal(&self, state: &DeduplicationState) -> Result<durable_fs::ReplacedFile<'_>> {
        let mut next = state.clone();
        next.enforce_bounds();
        if !next.valid_metadata() {
            return Err(Error::internal(t!("notify.store.failed")));
        }
        let bytes = durable_fs::json_bytes(&journal::Journal::V3(next), MAX_STATE_FILE_BYTES)
            .map_err(|_| Error::internal(t!("notify.store.failed")))?;
        let _ = std::fs::remove_file(self.state_path.with_file_name(".notify-dedup.json.new"));
        durable_fs::replace_file(&self.state_path, &bytes).map_err(|_| Error::internal(t!("notify.store.failed")))
    }
}

impl DeduplicationStore for DurableFileDeduplicationStore {
    fn load(&self) -> Result<LoadedJournal> {
        if let Some(state) = read_journal(&self.state_path)? {
            return Ok(LoadedJournal { state, discarded: false });
        }
        let state = DeduplicationState::default();
        let replaced = self.replace_journal(&state)?;
        replaced
            .sync_parent()
            .map_err(|_| Error::internal(t!("notify.store.failed")).with_hint(t!("notify.store.discarded")))?;
        Ok(LoadedJournal { state, discarded: true })
    }

    fn save(&self, state: &DeduplicationState) -> Result<()> {
        self.replace_journal(state)?.sync_parent().map_err(|_| Error::internal(t!("notify.store.failed")))
    }
}

fn read_journal(path: &Path) -> Result<Option<DeduplicationState>> {
    let file = match durable_fs::regular_file(path) {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Some(DeduplicationState::default())),
        Err(_) => return Err(Error::internal(t!("notify.store.failed"))),
    };
    let mut bytes = Vec::new();
    file.take((MAX_STATE_FILE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::internal(t!("notify.store.failed")))?;
    if bytes.len() > MAX_STATE_FILE_BYTES {
        return Ok(None);
    }
    Ok(journal::decode(&bytes))
}

use crate::{
    AlertEvaluator,
    evaluator::{AlertDisclosure, parse_utc, timestamp},
};
use chrono::{DateTime, Utc};
use culprit_admission::durable_fs;
use culprit_model::{Error, Result, format, t};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::Mutex,
};
mod episodes;
mod lifecycle;
mod limits;
mod unique;
pub use episodes::IncidentIdentity;

const STATE_FILE: &str = "notify-dedup.json";
const MAX_STATE_FILE_BYTES: usize = 8 * 1024 * 1024;
pub(super) const MAX_TRACKED_KEYS: usize = 16_384;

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
    pub delivered: bool,
    pub status: EpisodeAlertStatus,
    pub first_observed_at: String,
    pub updated_at: String,
    pub resource_alias: String,
    pub database_name: Option<String>,
    pub environment: Option<String>,
    pub headline: String,
    /// The incident that followed this one while its alert was out. The alert of that one says so.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub goes_on_in: Option<String>,
}

/// How often the trouble of an incident had happened when a batch showed it last.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeenMoments {
    pub times: u32,
    pub until: String,
}

impl SeenMoments {
    pub(crate) fn none(until: DateTime<Utc>) -> Self {
        Self { times: 0, until: timestamp(until) }
    }
}

/// A trouble that was over at once each time. The same one can have an incident for each time.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToldTrouble {
    /// `None` as long as each of its times was too old for a message.
    pub told_at: Option<String>,
    /// How often it happened after that.
    pub since: u32,
    pub until: String,
}

impl ToldTrouble {
    pub(crate) fn never(until: DateTime<Utc>) -> Self {
        Self { told_at: None, since: 0, until: timestamp(until) }
    }

    pub(crate) fn happened(&mut self, times: u32, until: DateTime<Utc>) -> Result<()> {
        self.since = self.since.saturating_add(times);
        if parse_utc(&self.until)? < until {
            self.until = timestamp(until);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrackedFinding {
    pub delivered: bool,
    pub consecutive_windows: u32,
    pub last_window_until: String,
    pub alerted: bool,
    pub engine: culprit_model::EngineId,
    pub resource_alias: String,
    pub database_name: Option<String>,
    pub environment: Option<String>,
    pub headline: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrackedAvailability {
    pub delivered: bool,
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
    history.iter().all(|(resource, records)| {
        valid_history_key(resource)
            && !records.is_empty()
            && records.iter().all(|(id, record)| valid_history_key(id) && valid_record(record))
    })
}

// Only the private journal decoder instantiates these records with fields awaiting validation.
mod journal {
    use super::{
        AlertDisclosure, DeduplicationState, EpisodeAlertStatus, IncidentIdentity, PendingRouteDelivery,
        ResourceHistory, SeenMoments, ToldTrouble, TrackedAvailability, TrackedEpisode, TrackedFinding, episodes,
        unique, valid_history_key, valid_resource_history,
    };
    use crate::evaluator::parse_utc;
    use culprit_model::{Error, Result, t};
    use serde::{Deserialize, Serialize};
    use std::collections::BTreeMap;

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct RouteDelivery<Event> {
        pub route: String,
        pub queued_at: String,
        /// A queued message keeps its own category and sink key for retry. Its list position carries no identity.
        pub event: Event,
        /// This trigger belongs to a closed opening, which FIFO position cannot show when its recovery matched no route.
        /// The validator refuses a malformed or self-contradictory journal; it cannot detect a consistent journal edited to say something false.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        pub opening_ended: bool,
    }

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct State<Event> {
        #[serde(with = "episodes")]
        pub episodes: BTreeMap<IncidentIdentity, TrackedEpisode>,
        /// The incidents that were over at once.
        #[serde(with = "episodes")]
        pub moments: BTreeMap<IncidentIdentity, SeenMoments>,
        /// By the key of their messages.
        #[serde(deserialize_with = "unique::flat")]
        pub troubles: BTreeMap<String, ToldTrouble>,
        #[serde(deserialize_with = "unique::nested")]
        pub findings: ResourceHistory<TrackedFinding>,
        /// A complete assessment still owns its time after its last finding has resolved.
        #[serde(deserialize_with = "unique::flat")]
        pub assessed_until: BTreeMap<String, chrono::DateTime<chrono::Utc>>,
        #[serde(deserialize_with = "unique::nested")]
        pub regressions: ResourceHistory<String>,
        #[serde(deserialize_with = "unique::flat")]
        pub availability: BTreeMap<String, TrackedAvailability>,
        pub pending_deliveries: Vec<RouteDelivery<Event>>,
    }
    impl DeduplicationState {
        pub(super) fn validate_metadata(&self) -> Result<()> {
            self.check_capacity()?;
            let valid = self.pending_deliveries.iter().all(|delivery| {
                crate::valid_route_name(&delivery.route)
                    && crate::valid_queue_timestamp(&delivery.queued_at)
                    && crate::valid_queue_timestamp(&delivery.event.observed_at)
                    && (delivery.event.engine.is_some()
                        || delivery.event.category == crate::AlertCategory::EvidenceAvailability)
                    && (!delivery.opening_ended || delivery.event.opens_tracked_lifecycle())
            }) && self.episodes.iter().all(|(key, episode)| {
                key.valid()
                    && parse_utc(&episode.first_observed_at).is_ok()
                    && parse_utc(&episode.updated_at).is_ok()
                    && (!episode.delivered || episode.status == EpisodeAlertStatus::Triggered)
            }) && self.moments.iter().all(|(key, seen)| key.valid() && parse_utc(&seen.until).is_ok())
                && self.troubles.iter().all(|(key, trouble)| {
                    valid_history_key(key)
                        && parse_utc(&trouble.until).is_ok()
                        && trouble.told_at.as_deref().is_none_or(|told| parse_utc(told).is_ok())
                })
                && valid_resource_history(&self.findings, |finding| {
                    valid_history_key(finding.engine.as_str())
                        && finding.consecutive_windows > 0
                        && parse_utc(&finding.last_window_until).is_ok()
                        && (!finding.delivered || finding.alerted)
                })
                && self.assessed_until.keys().all(|key| valid_history_key(key))
                && valid_resource_history(&self.regressions, |stamp| parse_utc(stamp).is_ok())
                && self.availability.iter().all(|(key, item)| {
                    valid_history_key(key) && parse_utc(&item.updated_at).is_ok() && (!item.delivered || item.degraded)
                });
            (valid && self.valid_pending_openings())
                .then_some(())
                .ok_or_else(|| Error::internal(t!("notify.store.failed")))
        }
    }

    pub(crate) struct JournalDecoder(());
    #[derive(Serialize, Deserialize)]
    #[serde(tag = "format", content = "state", deny_unknown_fields)]
    pub(super) enum Journal<State> {
        #[serde(rename = "culprit.notify.v7")]
        V7(State),
    }

    pub(super) fn decode(bytes: &[u8], disclosure: &AlertDisclosure) -> Result<Option<DeduplicationState>> {
        let Ok(Journal::V7(state)) = serde_json::from_slice::<Journal<State<crate::RedactedAlertEvent>>>(bytes) else {
            return Ok(None);
        };
        let mut pending_deliveries = Vec::with_capacity(state.pending_deliveries.len());
        for delivery in state.pending_deliveries {
            if let Some(engine) = &delivery.event.engine {
                disclosure.require_saved_engine(engine)?;
            }
            let Some(event) = delivery.event.restore_from_journal(
                &JournalDecoder(()),
                &disclosure.roster,
                disclosure.archive_origin.as_deref(),
            ) else {
                return Ok(None);
            };
            pending_deliveries.push(PendingRouteDelivery {
                opening_ended: delivery.opening_ended,
                route: delivery.route,
                queued_at: delivery.queued_at,
                event,
            });
        }
        let state = DeduplicationState {
            episodes: state.episodes,
            moments: state.moments,
            troubles: state.troubles,
            findings: state.findings,
            assessed_until: state.assessed_until,
            regressions: state.regressions,
            availability: state.availability,
            pending_deliveries,
        };
        Ok(state.validate_metadata().is_ok().then_some(state))
    }
}

impl Default for DeduplicationState {
    fn default() -> Self {
        Self {
            episodes: BTreeMap::new(),
            moments: BTreeMap::new(),
            troubles: BTreeMap::new(),
            findings: BTreeMap::new(),
            assessed_until: BTreeMap::new(),
            regressions: BTreeMap::new(),
            availability: BTreeMap::new(),
            pending_deliveries: Vec::new(),
        }
    }
}

/// The outcome of opening the journal for a real evaluation and delivery run.
pub struct LoadedJournal {
    pub state: DeduplicationState,
    /// An incompatible or damaged file still exists. Report the discard only after an accepted replacement.
    pub requires_replacement: bool,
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
            requires_replacement: false,
        })
    }

    fn save(&self, state: &DeduplicationState) -> Result<()> {
        state.validate_for_save()?;
        *self.state.lock().map_err(|_| Error::internal(t!("notify.store.failed")))? = state.clone();
        Ok(())
    }
}

/// Atomic file-backed deduplication journal guarded by an exclusive lock file (`culprit_admission::durable_fs`).
pub struct DurableFileDeduplicationStore {
    state_path: PathBuf,
    _owner: durable_fs::FileLock,
    disclosure: AlertDisclosure,
}

impl DurableFileDeduplicationStore {
    pub fn open(directory: &Path, evaluator: &AlertEvaluator) -> Result<Self> {
        if !directory.exists() {
            durable_fs::create_directory(directory).map_err(|_| Error::internal(t!("notify.store.failed")))?;
        }
        let lock_path = directory.join("notify-dedup.lock");
        match durable_fs::create_file(&lock_path) {
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(_) => return Err(Error::internal(t!("notify.store.failed"))),
        }
        let owner = durable_fs::own_file(&lock_path).map_err(|err| match err {
            durable_fs::OwnershipError::Contended => Error::invalid(t!("notify.store.contended")),
            _ => Error::internal(t!("notify.store.failed")),
        })?;
        Ok(Self { state_path: directory.join(STATE_FILE), _owner: owner, disclosure: evaluator.disclosure.clone() })
    }

    /// Dry runs read an atomic snapshot without creating the directory, lock, or journal.
    pub fn read_snapshot(directory: &Path, evaluator: &AlertEvaluator) -> Result<LoadedJournal> {
        read_journal(&directory.join(STATE_FILE), &evaluator.disclosure)
    }

    /// Announce an accepted discard before writing. The observer chooses whether the result also carries the notice.
    pub fn commit_update(
        &self,
        state: &DeduplicationState,
        replacing: bool,
        announce: impl FnOnce(&str) -> io::Result<bool>,
    ) -> Result<Option<String>> {
        self.commit_using(state, replacing, announce, durable_fs::replace_file)
    }

    pub(super) fn commit_using<'a>(
        &'a self,
        state: &DeduplicationState,
        replacing: bool,
        announce: impl FnOnce(&str) -> io::Result<bool>,
        replace: impl FnOnce(&'a Path, &[u8]) -> io::Result<durable_fs::ReplacedFile<'a>>,
    ) -> Result<Option<String>> {
        let preserve = |error: Error| if replacing { error.with_hint(t!("notify.store.preserved")) } else { error };
        let bytes = state.journal_bytes().map_err(preserve)?;
        let failed = |_| Error::internal(t!("notify.store.failed"));
        let reported = if replacing {
            let notice = t!("notify.store.discarded");
            announce(&notice).map_err(failed).map_err(preserve)?.then_some(notice)
        } else {
            None
        };
        // The atomic writer creates and removes its own exclusive temporary. A predictable legacy
        // pathname cannot be assumed to belong to this journal.
        let replaced = replace(&self.state_path, &bytes).map_err(failed).map_err(preserve)?;
        replaced
            .sync_parent()
            .map_err(failed)
            .map_err(|error| if let Some(notice) = &reported { error.with_hint(notice.clone()) } else { error })?;
        Ok(reported)
    }
}

impl DeduplicationStore for DurableFileDeduplicationStore {
    fn load(&self) -> Result<LoadedJournal> {
        read_journal(&self.state_path, &self.disclosure)
    }

    fn save(&self, state: &DeduplicationState) -> Result<()> {
        self.commit_update(state, false, |_| Ok(false)).map(drop)
    }
}

fn read_journal(path: &Path, disclosure: &AlertDisclosure) -> Result<LoadedJournal> {
    let file = match durable_fs::regular_file(path) {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(LoadedJournal { state: DeduplicationState::default(), requires_replacement: false });
        }
        Err(_) => return Err(Error::internal(t!("notify.store.failed"))),
    };
    let mut bytes = Vec::new();
    file.take((MAX_STATE_FILE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::internal(t!("notify.store.failed")))?;
    let state = if bytes.len() <= MAX_STATE_FILE_BYTES { journal::decode(&bytes, disclosure)? } else { None };
    Ok(LoadedJournal { requires_replacement: state.is_none(), state: state.unwrap_or_default() })
}

// Count the entire encoded file for the refusal, retaining at most the accepted byte budget.
#[derive(Default)]
struct JournalBuffer {
    bytes: Vec<u8>,
    size: usize,
}

impl Write for JournalBuffer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.size += bytes.len();
        if self.size <= MAX_STATE_FILE_BYTES {
            self.bytes.extend_from_slice(bytes);
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl DeduplicationState {
    pub fn validate_for_save(&self) -> Result<()> {
        self.journal_bytes().map(drop)
    }

    fn journal_bytes(&self) -> Result<Vec<u8>> {
        self.validate_metadata()?;
        let mut buffer = JournalBuffer::default();
        serde_json::to_writer_pretty(&mut buffer, &journal::Journal::V7(self))
            .map_err(|_| Error::internal(t!("notify.store.failed")))?;
        buffer.write_all(b"\n").map_err(|_| Error::internal(t!("notify.store.failed")))?;
        if buffer.size > MAX_STATE_FILE_BYTES {
            return Err(Error::invalid(t!(
                "notify.store.byte_limit",
                size = format::digits(buffer.size.to_string()),
                limit = format::digits(MAX_STATE_FILE_BYTES.to_string())
            )));
        }
        Ok(buffer.bytes)
    }
}

#[cfg(all(test, unix))]
mod hardening_tests {
    use super::DurableFileDeduplicationStore;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn durable_dedup_store_open_refuses_symlinked_or_permissive_lock_file() {
        let evaluator = crate::AlertEvaluator::new(crate::AlertEvaluationPolicy::default()).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("lock-victim");
        std::fs::write(&target, b"victim").unwrap();
        let lock = dir.path().join("notify-dedup.lock");
        symlink(&target, &lock).unwrap();
        assert!(DurableFileDeduplicationStore::open(dir.path(), &evaluator).is_err(), "symlinked lock must be refused");
        std::fs::remove_file(&lock).unwrap();

        std::fs::write(&lock, b"").unwrap();
        std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(DurableFileDeduplicationStore::open(dir.path(), &evaluator).is_err(), "0o644 lock must be refused");
    }
}

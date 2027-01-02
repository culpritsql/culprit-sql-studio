//! Side effects have a durable intent committed before any external write.
use super::sink::*;
use crate::delivery::evidence::PreparedRange;
use crate::failing::{Failed, Failing, Fate, SharedFailing, Stage};
use crate::failure::{io_failure, io_failure_at, journal_failure};
use crate::{
    blocking_state::BlockingState,
    durable_fs,
    journal_open::{Writes, other_version},
    quarantine,
};
use culprit_evidence::delivery::contract::*;
use culprit_evidence::delivery::range::{RangeDomain, RangeManifest};
use culprit_evidence::delivery::recovery::CommittedRange;
use culprit_model::Result;
use culprit_model::advice_sql::for_the_store;
use culprit_model::error::NamedRule;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
use culprit_model::plan::digest;
use culprit_protocol::{DeliveryBacklog, DeliveryEntry, DeliveryPhase, DeliveryTimes, QuarantineCounts};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::Arc,
};

const JOURNAL_VERSION: i64 = 7;
const QUARANTINE_PAGE_ROWS: u32 = 32;
const MAX_PENDING: u32 = 100_000;
const JOURNAL_PAGES: u32 = 131_072;
pub(super) const MAX_LOST: usize = 20_000;
// Keep room for mutable proof progress and bounded WAL work while target hydration is backpressured.
#[doc(hidden)]
pub const MAX_IMMUTABLE_BYTES: u64 = JOURNAL_PAGES as u64 * 4096 / 2;
const CURRENT_METADATA_RESERVE: u64 = 2 * MAX_MANIFEST_BYTES as u64;
const CURRENT_RANGE_RESERVE: u32 = 128;

/// Historical hydration cannot consume the capacity reserved for current observations.
#[derive(Clone, Copy)]
pub enum HydrationPriority {
    Historical,
    Current,
}
impl HydrationPriority {
    fn metadata_limit(self) -> u64 {
        match self {
            Self::Historical => MAX_IMMUTABLE_BYTES - CURRENT_METADATA_RESERVE,
            Self::Current => MAX_IMMUTABLE_BYTES,
        }
    }
    fn range_limit(self) -> u32 {
        match self {
            Self::Historical => MAX_PENDING - CURRENT_RANGE_RESERVE,
            Self::Current => MAX_PENDING,
        }
    }
}
const BACKLOG_QUERY: &str = "SELECT phase,count(*),min(captured_at) FROM deliveries GROUP BY phase";
/// Select by the indexed phase, then verify retirement in the saved state before deleting the manifest.
const COMPACT_RETIRED_QUERY: &str = "DELETE FROM delivery_manifests WHERE id IN (
    SELECT id FROM deliveries WHERE phase=json_extract(?1,'$') AND json_extract(state,'$.phase')=phase
    ORDER BY ordinal LIMIT ?2)";
/// Looks at one range of each phase, unless many are being sent again.
const UNSENT_QUERY: &str = "SELECT min((SELECT captured_at FROM deliveries WHERE phase=before.column1 AND json_extract(state,'$.times.dispatched_ms') IS NULL ORDER BY captured_at LIMIT 1)) FROM (VALUES('captured'),('committed'),('dispatch-pending')) AS before";
const LONGEST_DUE_QUERY: &str = "SELECT id,manifest_bytes,json_extract(state,'$.retry_at_ms') FROM deliveries WHERE phase NOT IN ('retired','quarantined') AND json_extract(state,'$.retry_at_ms')<=?1 ORDER BY json_extract(state,'$.retry_at_ms'),ordinal LIMIT ?2";
const NEXT_DUE_QUERY: &str = "SELECT json_extract(state,'$.retry_at_ms') FROM deliveries WHERE phase NOT IN ('retired','quarantined') ORDER BY json_extract(state,'$.retry_at_ms'),ordinal LIMIT 1";
/// Looks at a fixed number of ranges, whatever the size of a backlog. The other query reaches the rest.
const NEWEST_DUE_QUERY: &str = "SELECT id,manifest_bytes,json_extract(state,'$.retry_at_ms') FROM (SELECT ordinal,id,state,manifest_bytes FROM deliveries WHERE phase NOT IN ('retired','quarantined') ORDER BY ordinal DESC LIMIT 128) WHERE json_extract(state,'$.retry_at_ms')<=?1 ORDER BY ordinal DESC LIMIT ?2";
fn storage() -> culprit_model::Error {
    DeliveryProblem::Storage.error()
}
fn integrity() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}
/// A value of the wrong kind is damage to one row. Anything else is a failure of the storage.
fn unreadable(cause: &rusqlite::Error) -> culprit_model::Error {
    use rusqlite::Error::{FromSqlConversionFailure, IntegralValueOutOfRange, InvalidColumnType, Utf8Error};
    match cause {
        FromSqlConversionFailure(..) | IntegralValueOutOfRange(..) | InvalidColumnType(..) | Utf8Error(..) => {
            locate_error!(integrity(), "delivery.journal.columns_read")
        }
        _ => journal_failure(locate_error!(storage()), cause),
    }
}
fn encode(value: &impl Serialize) -> Result<String> {
    for_the_store(|| serde_json::to_string(value))
        .map_err(|_| locate_error!(integrity(), "delivery.journal.record_encodes"))
}
fn decode<T: serde::de::DeserializeOwned>(value: &str) -> Result<T> {
    serde_json::from_str(value).map_err(|_| locate_error!(integrity()))
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct State {
    pub phase: DeliveryPhase,
    pub attempt: Option<DeliveryAttempt>,
    pub retry_at_ms: i64,
    pub retry_failures: u32,
    pub visibility_deadline_ms: Option<i64>,
    pub problem: Option<DeliveryProblem>,
    #[serde(default, deserialize_with = "NamedRule::read")]
    pub quarantine_rule: Option<NamedRule>,
    pub verification: Option<super::verification::VerificationProgress>,
    pub staged: Vec<culprit_evidence::delivery::mutations::StagedBatch>,
    pub dispatched_batches: usize,
    pub times: DeliveryTimes,
}
impl Default for State {
    fn default() -> Self {
        Self {
            phase: DeliveryPhase::Captured,
            attempt: None,
            retry_at_ms: 0,
            retry_failures: 0,
            visibility_deadline_ms: None,
            problem: None,
            quarantine_rule: None,
            verification: None,
            staged: vec![],
            dispatched_batches: 0,
            times: DeliveryTimes::default(),
        }
    }
}
pub struct PendingRange<D: RangeDomain> {
    pub manifest: Arc<RangeManifest<D>>,
    pub manifest_digest: String,
    pub manifest_bytes: usize,
    pub directory: PathBuf,
    pub state: State,
    pub version: i64,
}
impl<D: RangeDomain> PendingRange<D> {
    pub fn id(&self) -> &str {
        &self.manifest.range_id
    }
    pub fn prepared(&self) -> PreparedRange<D> {
        PreparedRange { manifest: self.manifest.clone(), directory: self.directory.clone() }
    }
    pub fn status(&self) -> DeliveryEntry {
        DeliveryEntry {
            range_id: self.id().into(),
            phase: self.state.phase,
            attempt: self.state.attempt.as_ref().map_or(0, |attempt| attempt.ordinal),
            retry_at_ms: self.state.retry_at_ms.to_string(),
            problem: self.state.problem,
            quarantine_rule: self.state.quarantine_rule.clone(),
            times: self.state.times,
        }
    }
}
/// A range of which nothing but the ID is known.
pub(super) fn unread(range_id: &str, phase: DeliveryPhase) -> DeliveryEntry {
    DeliveryEntry {
        range_id: range_id.into(),
        phase,
        attempt: 0,
        retry_at_ms: "0".into(),
        problem: None,
        quarantine_rule: None,
        times: DeliveryTimes::default(),
    }
}
pub(super) struct DueRange {
    pub entry: DeliveryEntry,
    pub due_at_ms: i64,
    pub manifest_bytes: u64,
}
struct Journal {
    contract: Contract,
    connection: Connection,
    writes: Writes,
    _owner: durable_fs::FileLock,
    /// When the oldest committed range was collected that there is no room for yet.
    without_room_ms: Option<i64>,
    /// What the archive lists but can't give back, and the rule that it breaks. A restart looks at each of them again.
    lost: BTreeMap<String, Option<NamedRule>>,
}
impl Journal {
    pub fn create(root: &Path, contract: Contract) -> Result<Self> {
        contract.validate()?;
        durable_fs::create_directory(root).map_err(|io| io_failure_at(locate_error!(storage()), &io, root))?;
        let owner_path = root.join("owner.lock");
        durable_fs::create_file(&owner_path)
            .map_err(|io| io_failure_at(locate_error!(storage()), &io, &owner_path))?
            .sync_all()
            .map_err(|io| io_failure(locate_error!(storage()), &io))?;
        let path = root.join(crate::journal_open::DELIVERY_JOURNAL_FILENAME);
        durable_fs::create_file(&path)
            .map_err(|io| io_failure_at(locate_error!(storage()), &io, &path))?
            .sync_all()
            .map_err(|io| io_failure(locate_error!(storage()), &io))?;
        let owner = own(root)?;
        let (mut connection, writes) = crate::journal_open::open_counted(&path, storage)?;
        configure(&connection)?;
        let tx = connection
            .transaction()
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        tx.execute_batch("CREATE TABLE identity(contract TEXT NOT NULL,store_id TEXT);
          CREATE TABLE failing(state TEXT NOT NULL);
          CREATE TABLE delivery_manifests(id TEXT PRIMARY KEY,manifest TEXT NOT NULL,sha TEXT NOT NULL,bytes INTEGER NOT NULL);
          CREATE INDEX immutable_manifest_bytes ON delivery_manifests(bytes);
          CREATE TABLE deliveries(ordinal INTEGER PRIMARY KEY AUTOINCREMENT,id TEXT UNIQUE NOT NULL REFERENCES delivery_manifests(id) ON DELETE CASCADE,directory TEXT NOT NULL,state TEXT NOT NULL,version INTEGER NOT NULL,captured_at INTEGER NOT NULL,phase TEXT NOT NULL CHECK(phase=json_extract(state,'$.phase')),manifest_bytes INTEGER NOT NULL);
          CREATE INDEX retired_delivery ON deliveries(phase,ordinal);
          CREATE INDEX delivery_backlog ON deliveries(phase,captured_at);
          CREATE INDEX due_delivery ON deliveries(json_extract(state,'$.retry_at_ms'),ordinal) WHERE phase NOT IN ('retired','quarantined');").map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        tx.execute("INSERT INTO identity VALUES(?1,NULL)", [encode(&contract)?])
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        tx.execute("INSERT INTO failing VALUES('{}')", [])
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        tx.pragma_update(None, "user_version", JOURNAL_VERSION)
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        tx.commit().map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        durable_fs::sync_directory(root).map_err(|io| io_failure_at(locate_error!(storage()), &io, root))?;
        Ok(Self { contract, connection, writes, _owner: owner, without_room_ms: None, lost: BTreeMap::new() })
    }
    pub fn open(root: &Path, contract: Contract) -> Result<Self> {
        contract.validate()?;
        let owner = own(root)?;
        let path = root.join(crate::journal_open::DELIVERY_JOURNAL_FILENAME);
        let preflight = crate::journal_open::read_only(&path, true, storage)?;
        let version = preflight
            .pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        if version != JOURNAL_VERSION {
            let problem = DeliveryProblem::UnsupportedSchema;
            let error = problem.error().with_message(other_version(&path, version, JOURNAL_VERSION));
            return Err(locate_error!(error, "delivery.journal.format_supported"));
        }
        drop(preflight);
        let (connection, writes) = crate::journal_open::open_counted(&path, storage)?;
        configure(&connection)?;
        let stored: String = connection
            .query_row("SELECT contract FROM identity", [], |row| row.get(0))
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        if decode::<Contract>(&stored)? != contract {
            return Err(locate_error!(DeliveryProblem::DestinationChanged.error()));
        }
        Ok(Self { contract, connection, writes, _owner: owner, without_room_ms: None, lost: BTreeMap::new() })
    }
    pub fn register<D: RangeDomain>(&mut self, range: &PreparedRange<D>) -> Result<()> {
        self.insert_range(range.manifest(), &range.directory, &State::default(), HydrationPriority::Current)
    }
    /// Whether the journal already belongs to this store. False if it doesn't belong to any yet.
    fn check_store(&self, store_id: &str) -> Result<bool> {
        if !valid_digest(store_id) {
            return Err(locate_error!(DeliveryProblem::InvalidContract.error(), "delivery.journal.store_id"));
        }
        let existing: Option<String> = self
            .connection
            .query_row("SELECT store_id FROM identity", [], |row| row.get(0))
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        if existing.as_deref().is_some_and(|existing| existing != store_id) {
            return Err(locate_error!(DeliveryProblem::DestinationChanged.error()));
        }
        Ok(existing.is_some())
    }
    fn bind_store(&self, store_id: &str) -> Result<()> {
        if self.check_store(store_id)? {
            return Ok(());
        }
        self.connection
            .execute("UPDATE identity SET store_id=?1 WHERE store_id IS NULL", [store_id])
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        Ok(())
    }
    fn restore<D: RangeDomain>(
        &mut self,
        range: &CommittedRange<D>,
        priority: HydrationPriority,
        now: i64,
    ) -> Result<()> {
        if range.manifest().digest()? != range.manifest_digest() {
            return Err(locate_error!(integrity()));
        }
        if range.manifest().contract != self.contract {
            return Err(locate_error!(DeliveryProblem::DestinationChanged.error()));
        }
        self.bind_store(range.store_id())?;
        let times = DeliveryTimes { admitted_ms: Some(now), ..DeliveryTimes::default() };
        let state = State { phase: DeliveryPhase::Committed, times, retry_at_ms: now, ..State::default() };
        let inserted = self.insert_range(range.manifest(), Path::new(""), &state, priority);
        // The historical scan asks for the oldest one first, and again until it gets in.
        if let HydrationPriority::Historical = priority {
            let full = Some(culprit_model::ErrorDetail::Delivery(DeliveryProblem::Capacity));
            match &inserted {
                Ok(()) => self.without_room_ms = None,
                Err(error) if error.detail == full => self.without_room_ms = Some(collected_ms(range.manifest())?),
                Err(_) => (),
            }
        }
        inserted?;
        let existing = self.load::<D>(&range.manifest().range_id)?;
        if existing.state.phase == DeliveryPhase::Captured {
            self.save(existing.id(), &state, existing.version)?;
        }
        Ok(())
    }
    fn insert_range<D: RangeDomain>(
        &mut self,
        manifest: &RangeManifest<D>,
        directory: &Path,
        initial: &State,
        priority: HydrationPriority,
    ) -> Result<()> {
        manifest.validate()?;
        if manifest.contract != self.contract {
            return Err(locate_error!(DeliveryProblem::DestinationChanged.error()));
        }
        let json = encode(manifest)?;
        let sha = digest(json.as_bytes());
        let directory = directory.to_str().ok_or_else(|| locate_error!(integrity()))?;
        if directory.len() > 4096 {
            return Err(locate_error!(DeliveryProblem::Capacity.error()));
        }
        let tx = self
            .connection
            .transaction()
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        let existing: Option<String> = tx
            .query_row("SELECT sha FROM delivery_manifests WHERE id=?1", [&manifest.range_id], |row| row.get(0))
            .optional()
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        if let Some(existing) = existing {
            if existing != sha {
                return Err(locate_error!(integrity()));
            }
            return Ok(());
        }
        let count: i64 = tx
            .query_row("SELECT count(*) FROM deliveries", [], |row| row.get(0))
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        if count >= i64::from(priority.range_limit()) {
            return Err(locate_error!(DeliveryProblem::Capacity.error()));
        }
        let used: i64 = tx
            .query_row("SELECT coalesce(sum(bytes),0) FROM delivery_manifests", [], |row| row.get(0))
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        if u64::try_from(used)
            .map_err(|_| locate_error!(integrity()))?
            .checked_add(json.len() as u64)
            .is_none_or(|total| total > priority.metadata_limit())
        {
            return Err(locate_error!(DeliveryProblem::Capacity.error()));
        }
        tx.execute(
            "INSERT INTO delivery_manifests VALUES(?1,?2,?3,?4)",
            params![manifest.range_id, json, sha, json.len() as i64],
        )
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        tx.execute(
            "INSERT INTO deliveries(id,directory,state,version,captured_at,phase,manifest_bytes) VALUES(?1,?2,?3,0,?4,json_extract(?3,'$.phase'),?5)",
            params![
                manifest.range_id,
                directory,
                encode(initial)?,
                collected_ms(manifest)?,
                json.len() as i64
            ],
        )
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        tx.commit().map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        Ok(())
    }
    pub(crate) fn load<D: RangeDomain>(&self, id: &str) -> Result<PendingRange<D>> {
        if !valid_digest(id) {
            return Err(locate_error!(integrity(), "delivery.journal.range_id"));
        }
        let (json, sha, directory, state, version): (String, String, String, String, i64) = self
            .connection
            .query_row("SELECT m.manifest,m.sha,d.directory,d.state,d.version FROM deliveries d JOIN delivery_manifests m ON m.id=d.id WHERE d.id=?1", [id], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?))
            })
            .optional()
            .map_err(|journal_error| unreadable(&journal_error))?
            .ok_or_else(|| locate_error!(DeliveryProblem::NotReady.error(), "delivery.journal.range_exists"))?;
        if json.len() > MAX_MANIFEST_BYTES || digest(json.as_bytes()) != sha {
            return Err(locate_error!(integrity(), "delivery.journal.manifest_digest"));
        }
        let manifest: RangeManifest<D> =
            decode(&json).map_err(|_| locate_error!(integrity(), "delivery.journal.manifest_decodes"))?;
        manifest.validate().map_err(|invalid| integrity().with_diagnostic_from(&invalid))?;
        if manifest.contract != self.contract || manifest.range_id != id {
            return Err(locate_error!(integrity(), "delivery.journal.manifest_matches"));
        }
        Ok(PendingRange {
            manifest: Arc::new(manifest),
            manifest_digest: sha,
            manifest_bytes: json.len(),
            directory: directory.into(),
            state: decode(&state).map_err(|_| locate_error!(integrity(), "delivery.journal.state_decodes"))?,
            version,
        })
    }
    /// Takes a range off the list that can't be loaded. Whatever is still readable of its state stays.
    fn set_aside(&self, id: &str, error: &culprit_model::Error) -> Result<()> {
        let saved: rusqlite::Result<String> =
            self.connection.query_row("SELECT state FROM deliveries WHERE id=?1", [id], |row| row.get(0));
        let state = State {
            phase: DeliveryPhase::Quarantined,
            retry_at_ms: 0,
            problem: Some(DeliveryProblem::Integrity),
            quarantine_rule: quarantine::code_rule(error),
            ..saved.ok().and_then(|saved| decode(&saved).ok()).unwrap_or_default()
        };
        self.connection
            .execute(
                "UPDATE deliveries SET state=?1,phase=json_extract(?1,'$.phase'),version=version+1 WHERE id=?2",
                params![encode(&state)?, id],
            )
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        Ok(())
    }
    fn failing(&self) -> Result<SharedFailing> {
        let saved: Option<String> = self
            .connection
            .query_row("SELECT CASE WHEN typeof(state)='text' THEN state END FROM failing", [], |row| row.get(0))
            .optional()
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?
            .flatten();
        Ok(SharedFailing::from_json(saved.as_deref().unwrap_or_default()))
    }
    fn save_failing(&self, failing: &SharedFailing) -> Result<()> {
        self.connection
            .execute("UPDATE failing SET state=?1", [failing.to_json()])
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        Ok(())
    }
    fn save(&mut self, id: &str, state: &State, version: i64) -> Result<i64> {
        let next_version =
            version.checked_add(1).ok_or_else(|| locate_error!(integrity(), "delivery.journal.version_advances"))?;
        let changed = self
            .connection
            .execute(
                "UPDATE deliveries SET state=?1,phase=json_extract(?1,'$.phase'),version=version+1 WHERE id=?2 AND version=?3",
                params![encode(state)?, id, version],
            )
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        if changed != 1 {
            return Err(locate_error!(DeliveryProblem::Conflict.error()));
        }
        Ok(next_version)
    }
    fn forget(&mut self, id: &str) -> Result<()> {
        let failed = |journal_error| journal_failure(locate_error!(storage()), &journal_error);
        let tx = self.connection.transaction().map_err(failed)?;
        tx.execute("DELETE FROM deliveries WHERE id=?1", [id]).map_err(failed)?;
        tx.execute("DELETE FROM delivery_manifests WHERE id=?1", [id]).map_err(failed)?;
        tx.commit().map_err(failed)
    }
    fn forget_quarantined(&self) -> Result<u32> {
        let forgotten = self
            .connection
            .execute(
                "DELETE FROM delivery_manifests WHERE id IN (SELECT id FROM deliveries WHERE phase='quarantined')",
                [],
            )
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        u32::try_from(forgotten).map_err(|_| locate_error!(integrity()))
    }
    fn quarantine_counts(&self) -> Result<QuarantineCounts> {
        let mut statement = self.connection.prepare(
            "SELECT CASE WHEN json_type(state,'$.quarantine_rule')='text' THEN json_extract(state,'$.quarantine_rule') END FROM deliveries WHERE phase='quarantined' ORDER BY ordinal",
        ).map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        let mut rows =
            statement.query([]).map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        let mut counts = QuarantineCounts::default();
        while let Some(row) =
            rows.next().map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?
        {
            let rule =
                row.get_ref(0).map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
            quarantine::count_rule(&mut counts, quarantine::read_rule(rule));
        }
        Ok(counts)
    }

    fn backlog(&self) -> Result<DeliveryBacklog> {
        // The covering index keeps this independent of native payload/manifest size.
        let mut statement = self
            .connection
            .prepare(BACKLOG_QUERY)
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        let mut rows =
            statement.query([]).map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        let unsent: Option<i64> = self
            .connection
            .query_row(UNSENT_QUERY, [], |row| row.get(0))
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        let mut result = DeliveryBacklog {
            oldest_pending_collection_ms: self.without_room_ms,
            oldest_unsent_collection_ms: unsent.into_iter().chain(self.without_room_ms).min(),
            ..DeliveryBacklog::default()
        };
        while let Some(row) =
            rows.next().map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?
        {
            let phase: String =
                row.get(0).map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
            let phase: DeliveryPhase =
                serde_json::from_value(serde_json::Value::String(phase)).map_err(|_| locate_error!(integrity()))?;
            let count: u32 =
                row.get(1).map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
            match phase {
                DeliveryPhase::Retired => (),
                DeliveryPhase::Quarantined => result.quarantined = count,
                _ => {
                    result.pending = result.pending.checked_add(count).ok_or_else(|| locate_error!(integrity()))?;
                    if let Some(at) = row
                        .get::<_, Option<i64>>(2)
                        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?
                    {
                        result.oldest_pending_collection_ms =
                            Some(result.oldest_pending_collection_ms.map_or(at, |old| old.min(at)));
                    }
                }
            }
        }
        if result.quarantined != 0 {
            result.quarantine_rules = self.quarantine_counts()?;
        }
        result.quarantined += self.lost.len() as u32;
        self.lost.values().for_each(|rule| quarantine::count_rule(&mut result.quarantine_rules, rule.clone()));
        Ok(result)
    }
    fn entry(&self, id: &str) -> Result<DeliveryEntry> {
        if !valid_digest(id) {
            return Err(locate_error!(integrity()));
        }
        let row = self.connection.query_row(
            "SELECT phase,json_extract(state,'$.attempt.ordinal'),json_extract(state,'$.retry_at_ms'),json_extract(state,'$.problem'),
             CASE WHEN phase='quarantined' AND json_type(state,'$.quarantine_rule')='text' THEN json_extract(state,'$.quarantine_rule') END,
             json_extract(state,'$.times') FROM deliveries WHERE id=?1",
            [id],
            |row| Ok((
                row.get::<_, String>(0)?,
                row.get::<_, Option<u32>>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, Option<String>>(3)?,
                quarantine::read_rule(row.get_ref(4)?),
                row.get::<_, String>(5)?,
            )),
        ).optional().map_err(|journal_error| unreadable(&journal_error))?;
        let (phase, attempt, retry, problem, quarantine_rule, times) =
            row.ok_or_else(|| locate_error!(DeliveryProblem::NotReady.error()))?;
        let decode_enum = |text: String| serde_json::Value::String(text);
        Ok(DeliveryEntry {
            range_id: id.into(),
            phase: serde_json::from_value(decode_enum(phase)).map_err(|_| locate_error!(integrity()))?,
            attempt: attempt.unwrap_or(0),
            retry_at_ms: retry.to_string(),
            quarantine_rule,
            problem: problem
                .map(|value| serde_json::from_value(decode_enum(value)).map_err(|_| locate_error!(integrity())))
                .transpose()?,
            times: decode(&times)?,
        })
    }
    /// False when it was already known, or when no more fit in memory.
    fn pass_over(&mut self, id: String, error: &culprit_model::Error) -> bool {
        self.lost.len() < MAX_LOST && self.lost.insert(id, quarantine::code_rule(error)).is_none()
    }
    fn first_unknown(&self, range_ids: &[String]) -> Result<Option<String>> {
        let mut statement = self
            .connection
            .prepare_cached("SELECT 1 FROM deliveries WHERE id=?1")
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        for id in range_ids {
            if !self.lost.contains_key(id)
                && !statement
                    .exists([id])
                    .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?
            {
                return Ok(Some(id.clone()));
            }
        }
        Ok(None)
    }
    fn quarantine_page(&self, after: i64) -> Result<Vec<(i64, DeliveryEntry)>> {
        let mut statement = self
            .connection
            .prepare(
                "SELECT ordinal,id FROM deliveries WHERE phase='quarantined' AND ordinal>?1 ORDER BY ordinal LIMIT ?2",
            )
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        let mut rows = statement
            .query(params![after, QUARANTINE_PAGE_ROWS])
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        let mut entries = Vec::new();
        while let Some(row) =
            rows.next().map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?
        {
            let ordinal =
                row.get(0).map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
            let id: String =
                row.get(1).map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
            entries.push((ordinal, self.entry(&id)?));
        }
        Ok(entries)
    }

    pub fn pending(&self, after: u64, limit: u32) -> Result<(Vec<String>, Option<u64>)> {
        if limit == 0 || limit > 128 {
            return Err(locate_error!(DeliveryProblem::Capacity.error()));
        }
        let after = i64::try_from(after).map_err(|_| locate_error!(integrity()))?;
        let mut statement = self
            .connection
            .prepare("SELECT ordinal,id FROM deliveries WHERE ordinal>?1 AND phase NOT IN ('retired','quarantined') ORDER BY ordinal LIMIT ?2")
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        let rows = statement
            .query_map(params![after, limit + 1], |row| Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?)))
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        let mut ids = Vec::new();
        let mut last = after;
        let mut next = None;
        for (visited, row) in rows.enumerate() {
            let (ordinal, id) =
                row.map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
            if visited == limit as usize {
                next = Some(u64::try_from(last).map_err(|_| locate_error!(integrity()))?);
                break;
            }
            last = ordinal;
            ids.push(id);
        }
        Ok((ids, next))
    }
    /// The newest half first, then those that have waited longest since they were due. So neither a cold backlog nor a
    /// steady stream of new ranges holds up the other, and a range that isn't due takes nobody's place. A range that is
    /// `held` already has one.
    fn next_due(&self) -> Result<Option<i64>> {
        let failed = |error: rusqlite::Error| journal_failure(locate_error!(storage()), &error);
        let mut next = self.connection.prepare_cached(NEXT_DUE_QUERY).map_err(failed)?;
        next.query_row([], |row| row.get(0)).optional().map_err(failed)
    }
    fn due(&self, now: i64, limit: u32, held: &[String]) -> Result<Vec<DueRange>> {
        if limit == 0 || limit > 128 {
            return Err(locate_error!(DeliveryProblem::Capacity.error()));
        }
        let mut due: Vec<DueRange> = Vec::new();
        for (query, until) in [(NEWEST_DUE_QUERY, limit / 2), (LONGEST_DUE_QUERY, limit)] {
            let mut statement = self
                .connection
                .prepare_cached(query)
                .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
            let rows = statement
                .query_map([now, i64::from(until) + held.len() as i64], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?, row.get::<_, i64>(2)?))
                })
                .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
            for row in rows {
                let (id, manifest_bytes, due_at_ms) =
                    row.map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
                if due.len() < until as usize
                    && !held.contains(&id)
                    && due.iter().all(|range| range.entry.range_id != id)
                {
                    let entry = match self.entry(&id) {
                        // Only its ID is certain. The others don't wait for it, and its own step sets it aside.
                        Err(error)
                            if error.detail
                                == Some(culprit_model::ErrorDetail::Delivery(DeliveryProblem::Integrity)) =>
                        {
                            unread(&id, DeliveryPhase::Committed)
                        }
                        entry => entry?,
                    };
                    let manifest_bytes = u64::try_from(manifest_bytes).unwrap_or(MAX_MANIFEST_BYTES as u64);
                    due.push(DueRange { entry, due_at_ms, manifest_bytes });
                }
            }
        }
        Ok(due)
    }
}
/// Runtime journal I/O is serialized on an owned blocking worker. Retiring an async caller cannot release the
/// file lock or let another state transition pass a transaction whose outcome is still unknown.
pub struct DeliveryJournal {
    state: BlockingState<Journal>,
    writes: Writes,
    failing: SharedFailing,
}
#[derive(Clone)]
pub struct DeliveryHealthReader {
    state: BlockingState<Journal>,
    failing: SharedFailing,
}
impl DeliveryHealthReader {
    /// What this journal rests or has given up.
    pub fn failing(&self) -> Failing {
        self.failing.lock().clone()
    }
    pub async fn backlog(&self) -> Result<DeliveryBacklog> {
        self.state.run(|| |journal| journal.backlog()).await
    }
}
impl DeliveryJournal {
    pub fn health_reader(&self) -> DeliveryHealthReader {
        DeliveryHealthReader { state: self.state.clone(), failing: self.failing.clone() }
    }
    fn from_journal(journal: Journal) -> Result<Self> {
        let (failing, writes) = (journal.failing()?, journal.writes.clone());
        let state = BlockingState::new(journal, || locate_error!(DeliveryProblem::Storage.error()));
        Ok(Self { state, writes, failing })
    }
    pub fn create(root: &Path, contract: Contract) -> Result<Self> {
        Journal::create(root, contract).and_then(Self::from_journal)
    }
    pub fn open(root: &Path, contract: Contract) -> Result<Self> {
        Journal::open(root, contract).and_then(Self::from_journal)
    }
    pub(super) async fn failed(&self, failed: Failed<'_>, error: &culprit_model::Error, now: i64) -> Result<Fate> {
        let fate = self.failing.lock().failed(failed, error, now);
        self.save_failing().await?;
        Ok(fate)
    }
    pub(super) async fn went_well(&self, stage: Stage, piece: &str) -> Result<()> {
        let is_news = self.failing.lock().went_well(stage, piece);
        if is_news { self.save_failing().await } else { Ok(()) }
    }
    pub(super) fn waits(&self, stage: Stage, piece: &str, now: i64) -> bool {
        self.failing.lock().waits(stage, piece, now)
    }
    pub(super) fn stage_waits(&self, stage: Stage, now: i64) -> bool {
        self.failing.lock().stage_waits(stage, now)
    }
    async fn save_failing(&self) -> Result<()> {
        let failing = self.failing.clone();
        self.state.run(|| move |journal| journal.save_failing(&failing)).await
    }
    /// Check the saved namespace while holding the journal lock. Leave an unbound journal
    /// unbound until the host has checked all surviving state for this collection.
    pub fn open_for_store(root: &Path, contract: Contract, store_id: &str) -> Result<Self> {
        let journal = Journal::open(root, contract)?;
        journal.check_store(store_id)?;
        Self::from_journal(journal)
    }
    /// The first of these ranges that this journal doesn't hold, whatever became of the others.
    pub(super) async fn first_unknown(&self, range_ids: Vec<String>) -> Result<Option<String>> {
        self.state.run(|| move |journal| journal.first_unknown(&range_ids)).await
    }
    /// Leaves out a range that the archive can't give back. True when nobody has been told of it yet.
    pub(super) async fn pass_over(&self, id: &str, error: &culprit_model::Error) -> Result<bool> {
        self.state
            .run(|| {
                let (id, error) = (id.to_owned(), error.clone());
                move |journal| Ok(journal.pass_over(id, &error))
            })
            .await
    }
    pub(crate) async fn quarantine_page(&self, after: i64) -> Result<Vec<(i64, DeliveryEntry)>> {
        self.state.run(|| move |journal| journal.quarantine_page(after)).await
    }

    pub async fn register<D: RangeDomain>(&self, range: &PreparedRange<D>) -> Result<()> {
        self.state
            .run(|| {
                let range = PreparedRange { manifest: range.manifest.clone(), directory: range.directory.clone() };
                move |journal| journal.register(&range)
            })
            .await
    }
    pub async fn bind_store(&self, store_id: &str) -> Result<()> {
        self.state
            .run(|| {
                let id = store_id.to_owned();
                move |journal| journal.bind_store(&id)
            })
            .await
    }
    /// Restores delivery from a verified remote capability. Original local payload files are unnecessary.
    pub async fn restore<D: RangeDomain>(
        &self,
        range: &CommittedRange<D>,
        priority: HydrationPriority,
        now: i64,
    ) -> Result<()> {
        self.state
            .run(|| {
                let range = range.clone();
                move |journal| journal.restore(&range, priority, now)
            })
            .await
    }
    pub(super) async fn forget_archive<D: RangeDomain + PartialEq>(&self, range: &CommittedRange<D>) -> Result<()> {
        self.state
            .run(|| {
                let range = range.clone();
                move |journal| {
                    journal.bind_store(range.store_id())?;
                    let entry = journal.load::<D>(&range.manifest().range_id)?;
                    if entry.state.phase != DeliveryPhase::Committed || entry.manifest.as_ref() != range.manifest() {
                        return Err(locate_error!(integrity()));
                    }
                    journal.forget(entry.id())
                }
            })
            .await
    }
    /// Deletes a row without reading it.
    pub(super) async fn forget(&self, id: &str) -> Result<()> {
        self.state
            .run(|| {
                let id = id.to_owned();
                move |journal| journal.forget(&id)
            })
            .await
    }
    /// The archive still lists what this journal set aside. Once it is forgotten here, the next scan finds it and
    /// delivers it like any range that delivery never had.
    pub async fn forget_quarantined(&self) -> Result<u32> {
        self.state.run(|| |journal: &mut Journal| journal.forget_quarantined()).await
    }
    pub async fn load<D: RangeDomain>(&self, id: &str) -> Result<PendingRange<D>> {
        self.state
            .run(|| {
                let id = id.to_owned();
                move |journal| journal.load::<D>(&id)
            })
            .await
    }
    /// Nobody could deliver a range that can't be loaded, and it would stay due. So it is quarantined with the rule
    /// that it breaks.
    pub(super) async fn load_or_set_aside<D: RangeDomain>(&self, id: &str) -> Result<PendingRange<D>> {
        self.state
            .run(|| {
                let id = id.to_owned();
                move |journal| {
                    let loaded = journal.load::<D>(&id);
                    if let Err(error) = &loaded
                        && error.detail == Some(culprit_model::ErrorDetail::Delivery(DeliveryProblem::Integrity))
                    {
                        journal.set_aside(&id, error)?;
                    }
                    loaded
                }
            })
            .await
    }
    pub async fn status(&self, id: &str) -> Result<DeliveryEntry> {
        self.state
            .run(|| {
                let id = id.to_owned();
                move |journal| journal.entry(&id)
            })
            .await
    }

    /// Scheduling uses only the small mutable row. The driver still verifies
    /// the complete immutable manifest and deadline before each operation.
    pub(super) async fn due(&self, now: i64, limit: u32, held: Vec<String>) -> Result<Vec<DueRange>> {
        self.state.run(|| move |journal| journal.due(now, limit, &held)).await
    }
    /// When the next range is due that isn't retired or quarantined, if there is one.
    pub(super) async fn next_due(&self) -> Result<Option<i64>> {
        self.state.run(|| |journal| journal.next_due()).await
    }
    pub(super) fn written(&self) -> u64 {
        self.writes.so_far()
    }
    pub async fn compact_retired(&self, limit: u32) -> Result<()> {
        if limit == 0 || limit > 128 {
            return Err(locate_error!(DeliveryProblem::Capacity.error()));
        }
        self.state
            .run(|| {
                move |journal| {
                    let failed = |error: rusqlite::Error| journal_failure(locate_error!(storage()), &error);
                    let tx = journal.connection.transaction().map_err(failed)?;
                    let retired = params![encode(&DeliveryPhase::Retired)?, limit];
                    // Nothing to compact is no write, or whoever waits for one would look again each time.
                    if tx.execute(COMPACT_RETIRED_QUERY, retired).map_err(failed)? > 0 {
                        tx.commit().map_err(failed)?;
                    }
                    Ok(())
                }
            })
            .await
    }
    pub async fn save<D: RangeDomain>(&self, entry: &mut PendingRange<D>) -> Result<()> {
        entry.version = self
            .state
            .run(|| {
                let id = entry.id().to_owned();
                let state = entry.state.clone();
                let version = entry.version;
                move |journal| journal.save(&id, &state, version)
            })
            .await?;
        Ok(())
    }
    pub async fn pending(&self, after: u64, limit: u32) -> Result<(Vec<String>, Option<u64>)> {
        self.state.run(|| move |journal| journal.pending(after, limit)).await
    }
}
fn own(root: &Path) -> Result<durable_fs::FileLock> {
    let path = root.join("owner.lock");
    durable_fs::own_file(&path).map_err(|error| match error {
        durable_fs::OwnershipError::InvalidFile => locate_error!(integrity()),
        durable_fs::OwnershipError::Contended => locate_error!(DeliveryProblem::Fenced.error()),
        durable_fs::OwnershipError::Io(error) => io_failure_at(locate_error!(storage()), &error, &path),
    })
}

fn collected_ms<D: RangeDomain>(manifest: &RangeManifest<D>) -> Result<i64> {
    let collected = culprit_model::parse_utc_instant(&manifest.collected_until);
    Ok(collected.map_err(|_| locate_error!(integrity()))?.timestamp_millis())
}

fn configure(connection: &Connection) -> Result<()> {
    const JOURNAL_SIZE_LIMIT: i64 = 2 * 1024 * 1024;
    crate::journal_open::configure_wal(
        connection,
        crate::journal_open::WalJournalConfig::bounded(i64::from(JOURNAL_PAGES), JOURNAL_SIZE_LIMIT),
        storage,
        integrity,
    )
}

#[cfg(test)]
mod reader_tests {
    use super::encode;
    use culprit_model::advice_sql::for_any_reader;
    use culprit_protocol::{DiagnosticCaptureRef, capture_digest};

    #[test]
    fn the_journal_keeps_digests_that_a_reader_does_not_get() {
        let capture = DiagnosticCaptureRef {
            capture: culprit_model::CaptureIdentity { observation_id: "reading-1".into(), revision: None },
            manifest_sha256: culprit_model::plan::digest(b"manifest").into(),
            source_scope_id: "scope".into(),
        };
        let stored = serde_json::to_string(&capture).unwrap();
        for_any_reader(|| {
            assert!(!serde_json::to_string(&capture).unwrap().contains(capture.manifest_sha256.as_str()));
            assert_eq!(encode(&capture).unwrap(), stored);
            assert_eq!(capture_digest(&capture).unwrap(), culprit_model::plan::digest(stored.as_bytes()));
        });
    }
}

#[cfg(test)]
mod health_tests {
    use super::fixture::{contract, prepared};
    use super::*;
    use culprit_evidence::analytical::test_support::FixtureDomain;
    #[tokio::test]
    async fn historical_hydration_leaves_capacity_for_current_observations_and_preserves_exact_identity() {
        let root = tempfile::tempdir().unwrap();
        let contract = contract();
        let mut committed = vec![];
        for sequence in 1..=3 {
            let fixture = super::fixture::recovery(sequence);
            committed.push(
                culprit_evidence::delivery::recovery::reopen(&fixture, &fixture.manifest.range_id).await.unwrap(),
            );
        }
        let mut journal = Journal::create(&root.path().join("journal"), contract).unwrap();
        journal.restore(&committed[0], HydrationPriority::Historical, 0).unwrap();
        // Exercise admission accounting without manufacturing hundreds of MiB of immutable payload.
        journal
            .connection
            .execute("UPDATE delivery_manifests SET bytes=?1", [HydrationPriority::Historical.metadata_limit() as i64])
            .unwrap();
        let error = journal.restore(&committed[1], HydrationPriority::Historical, 0).unwrap_err();
        assert_eq!(error.detail, Some(culprit_model::ErrorDetail::Delivery(DeliveryProblem::Capacity)));
        journal.restore(&committed[2], HydrationPriority::Current, 0).unwrap();
        let collected = collected_ms(committed[1].manifest()).unwrap();
        journal.connection.execute("UPDATE deliveries SET captured_at=?1", [collected + 1]).unwrap();
        let oldest = journal.backlog().unwrap().oldest_pending_collection_ms;
        assert_eq!(oldest, Some(collected), "the age includes a range that has no room yet");
        assert_eq!(
            journal.load::<FixtureDomain>(&committed[2].manifest().range_id).unwrap().manifest_digest,
            committed[2].manifest_digest()
        );
        assert!(journal.load::<FixtureDomain>(&committed[1].manifest().range_id).is_err());
        journal.connection.execute("UPDATE delivery_manifests SET bytes=length(CAST(manifest AS BLOB))", []).unwrap();
        journal.restore(&committed[1], HydrationPriority::Historical, 0).unwrap();
        assert_eq!(journal.without_room_ms, None);
        assert_eq!(
            journal.load::<FixtureDomain>(&committed[1].manifest().range_id).unwrap().state.phase,
            DeliveryPhase::Committed
        );
    }

    #[test]
    fn backlog_distinguishes_quarantine_and_retirement_without_scanning_large_manifests() {
        let root = tempfile::tempdir().unwrap();
        let mut journal = Journal::create(&root.path().join("journal"), contract()).unwrap();
        let mut captures = vec![];
        for sequence in 1..=3 {
            let capture = prepared(root.path(), sequence);
            journal.register(&capture).unwrap();
            captures.push(capture);
        }
        assert_eq!(journal.backlog().unwrap().pending, 3);
        let mut entry = journal.load::<FixtureDomain>(&captures[0].manifest().range_id).unwrap();
        entry.state.phase = DeliveryPhase::Retired;
        journal.save(entry.id(), &entry.state, entry.version).unwrap();
        let mut entry = journal.load::<FixtureDomain>(&captures[1].manifest().range_id).unwrap();
        entry.state.phase = DeliveryPhase::Quarantined;
        journal.save(entry.id(), &entry.state, entry.version).unwrap();
        let backlog = journal.backlog().unwrap();
        assert_eq!((backlog.pending, backlog.quarantined), (1, 1));
        let expected = vec![captures[2].manifest().range_id.clone()];
        assert_eq!(
            journal.pending(0, 1).unwrap(),
            (expected.clone(), None),
            "finished work cannot hide the first live range"
        );
        let due = journal.due(0, 1, &[]).unwrap();
        assert_eq!(due.into_iter().map(|range| range.entry.range_id).collect::<Vec<_>>(), expected);
        assert!(journal.due(0, 1, &expected).unwrap().is_empty(), "a range that is held isn't handed out again");
        let collected = Some(collected_ms(captures[2].manifest()).unwrap());
        assert_eq!((backlog.oldest_pending_collection_ms, backlog.oldest_unsent_collection_ms), (collected, collected));
        // Sent once, it only waits for the warehouse, also while it is sent again.
        let mut entry = journal.load::<FixtureDomain>(&expected[0]).unwrap();
        (entry.state.phase, entry.state.times.dispatched_ms) = (DeliveryPhase::DispatchPending, Some(1));
        journal.save(entry.id(), &entry.state, entry.version).unwrap();
        let backlog = journal.backlog().unwrap();
        assert_eq!((backlog.oldest_pending_collection_ms, backlog.oldest_unsent_collection_ms), (collected, None));
        for (query, index, parameters) in [
            (BACKLOG_QUERY, "COVERING INDEX delivery_backlog", 0),
            (COMPACT_RETIRED_QUERY, "INDEX retired_delivery", 2),
            (UNSENT_QUERY, "INDEX delivery_backlog", 0),
            (LONGEST_DUE_QUERY, "INDEX due_delivery", 2),
            (NEXT_DUE_QUERY, "INDEX due_delivery", 0),
        ] {
            let mut statement = journal.connection.prepare(&format!("EXPLAIN QUERY PLAN {query}")).unwrap();
            let plan = statement
                .query_map(rusqlite::params_from_iter(vec![1; parameters]), |row| row.get::<_, String>(3))
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap()
                .join("\n");
            assert!(plan.contains(index), "{plan}");
            assert!(!plan.contains("TEMP B-TREE"), "{plan}");
        }
    }

    #[tokio::test]
    async fn compaction_removes_only_the_oldest_confirmed_retirements_up_to_the_limit() {
        let root = tempfile::tempdir().unwrap();
        let mut journal = Journal::create(&root.path().join("journal"), contract()).unwrap();
        let mut register = |sequence, phase| {
            let capture = prepared(root.path(), sequence);
            journal.register(&capture).unwrap();
            let id = capture.manifest().range_id.clone();
            let mut entry = journal.load::<FixtureDomain>(&id).unwrap();
            entry.state.phase = phase;
            journal.save(&id, &entry.state, entry.version).unwrap();
            id
        };
        let pending = register(1, DeliveryPhase::Captured);
        let quarantined = register(2, DeliveryPhase::Quarantined);
        let damaged = register(3, DeliveryPhase::Retired);
        let oldest = register(4, DeliveryPhase::Retired);
        let newer = register(5, DeliveryPhase::Retired);
        // A missing phase makes the SQLite CHECK evaluate to NULL, even with an indexed phase of retired.
        journal
            .connection
            .execute("UPDATE deliveries SET state=json_remove(state,'$.phase') WHERE id=?1", [&damaged])
            .unwrap();
        let journal = DeliveryJournal::from_journal(journal).unwrap();
        journal.compact_retired(1).await.unwrap();
        assert_eq!(journal.first_unknown(vec![oldest.clone()]).await.unwrap(), Some(oldest));
        assert_eq!(journal.first_unknown(vec![pending, quarantined, damaged, newer]).await.unwrap(), None);
    }

    /// Another archive has none of the ranges that wait here, so all of them would count as lost.
    #[tokio::test]
    async fn a_queue_belongs_to_the_archive_that_it_was_first_used_with() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("journal");
        let [own, other] = ["own", "other"].map(|name| digest(name.as_bytes()));
        let refused = |error: culprit_model::Error| {
            assert_eq!(error.detail, Some(culprit_model::ErrorDetail::Delivery(DeliveryProblem::DestinationChanged)));
        };
        let journal = DeliveryJournal::create(&path, contract()).unwrap();
        for _ in 0..2 {
            journal.bind_store(&own).await.unwrap();
        }
        refused(journal.bind_store(&other).await.unwrap_err());
        drop(journal);
        refused(DeliveryJournal::open_for_store(&path, contract(), &other).err().unwrap());
        DeliveryJournal::open_for_store(&path, contract(), &own).unwrap();
    }
}

#[cfg(test)]
mod quarantine_tests {
    use super::fixture::{contract, prepared};
    use super::*;
    use crate::delivery::{driver::DeliveryPolicy, operation};
    use culprit_evidence::analytical::test_support::FixtureDomain;

    #[test]
    fn old_delivery_format_is_refused_before_configuration_and_left_in_place() {
        let root = tempfile::tempdir().unwrap();
        durable_fs::create_file(&root.path().join("owner.lock")).unwrap();
        let path = root.path().join("delivery.sqlite3");
        durable_fs::create_file(&path).unwrap();
        let connection = Connection::open(&path).unwrap();
        connection
            .execute_batch(
                "CREATE TABLE identity(contract TEXT NOT NULL,poll_cursor TEXT,reconcile_after TEXT,store_id TEXT);",
            )
            .unwrap();
        connection.execute("INSERT INTO identity VALUES(?1,NULL,NULL,NULL)", [encode(&contract()).unwrap()]).unwrap();
        drop(connection);
        let before = std::fs::read(&path).unwrap();
        let error = Journal::open(root.path(), contract()).err().unwrap();
        assert_eq!(error.detail, Some(culprit_model::ErrorDetail::Delivery(DeliveryProblem::UnsupportedSchema)));
        assert_eq!(error.diagnostic().unwrap().locator_in_test(), Some("delivery.journal.format_supported"));
        assert_eq!(error.message, other_version(&path, 0, JOURNAL_VERSION).render());
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert!(!root.path().join("delivery.sqlite3-wal").exists());
    }

    #[test]
    fn old_delivery_format_in_abandoned_wal_preserves_the_main_and_log() {
        use crate::journal_open::tests::{assert_wal_preserved, leave_abandoned_wal, sidecars};
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("journal");
        drop(DeliveryJournal::create(&path, contract()).unwrap());
        let database = path.join("delivery.sqlite3");
        leave_abandoned_wal(&database, 0);
        let before = sidecars(&database);
        let error = DeliveryJournal::open(&path, contract()).err().unwrap();
        assert_eq!(error.detail, Some(culprit_model::ErrorDetail::Delivery(DeliveryProblem::UnsupportedSchema)));
        assert_eq!(error.diagnostic().unwrap().locator_in_test(), Some("delivery.journal.format_supported"));
        assert_wal_preserved(&before, &sidecars(&database));
    }

    #[tokio::test]
    async fn default_locator_is_never_written_and_forged_rule_reads_as_absent() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("journal");
        let journal = DeliveryJournal::create(&path, contract()).unwrap();
        let prepared = prepared(root.path(), 1);
        let id = &prepared.manifest().range_id;
        journal.register(&prepared).await.unwrap();
        let failed_file = root.path().join("private-delivery-path-canary").join("missing");
        let cause = std::fs::File::open(&failed_file).unwrap_err();
        let error = io_failure_at(locate_error!(integrity()), &cause, &failed_file);
        let detail = culprit_model::error::local_operation_error_detail(&error).unwrap();
        assert!(detail.contains("private-delivery-path-canary"));
        let line = error.diagnostic().unwrap().locator_in_test().unwrap().to_owned();
        assert!(line.contains(':'));
        let entry = journal.load::<FixtureDomain>(id).await.unwrap();
        let reported =
            operation::finish(&journal, id, entry, Ok(Err(error)), 0, DeliveryPolicy::default()).await.unwrap_err();
        assert_eq!(
            reported.diagnostic().unwrap().class.and_then(culprit_model::error::FailureClass::storage_code),
            cause.raw_os_error().map(culprit_model::error::StorageCode::Os)
        );
        assert!(culprit_model::error::local_operation_error_detail(&reported).is_none());
        assert!(journal.status(id).await.unwrap().quarantine_rule.is_none());
        let connection = Connection::open(path.join("delivery.sqlite3")).unwrap();
        let saved: String = connection.query_row("SELECT state FROM deliveries", [], |row| row.get(0)).unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&saved).unwrap()["quarantine_rule"],
            serde_json::Value::Null
        );
        assert!(!saved.contains(&line));
        assert!(!saved.contains("private-delivery-path-canary"));
        assert!(!saved.contains(&cause.to_string()));
        connection.execute("UPDATE deliveries SET state=json_set(state,'$.quarantine_rule',?1)", [&line]).unwrap();
        assert!(journal.status(id).await.unwrap().quarantine_rule.is_none());
        assert!(journal.load::<FixtureDomain>(id).await.unwrap().state.quarantine_rule.is_none());
        let backlog = journal.health_reader().backlog().await.unwrap();
        assert_eq!(backlog.quarantine_rules.unknown, 1);
        assert!(backlog.quarantine_rules.by_rule.is_empty());
    }

    #[tokio::test]
    async fn forged_delivery_rules_bound_startup_status_and_current_counts() {
        use crate::service::{DeliveryJournalRole, ServiceReporter, report_saved_quarantines};
        use culprit_protocol::FleetCollectionEvent;

        struct Reporter {
            reported: std::sync::atomic::AtomicBool,
        }
        impl ServiceReporter for Reporter {
            fn collection(&self, _: &FleetCollectionEvent) -> Result<()> {
                unreachable!()
            }
            fn delivery(&self, _: Option<&DeliveryEntry>, _: Result<DeliveryEntry>) -> Result<()> {
                panic!("persisted quarantines are not live delivery events")
            }
            fn source_notice(&self, _: &crate::service::SourceNotice) -> Result<()> {
                unreachable!()
            }
            fn saved_quarantines(
                &self,
                _: DeliveryJournalRole,
                entries: &[DeliveryEntry],
                backlog: &DeliveryBacklog,
            ) -> Result<()> {
                assert_eq!(entries.len(), 128);
                assert!(entries[0].quarantine_rule.is_none());
                assert_eq!(entries[127].quarantine_rule.as_ref().unwrap().to_string(), "forged.rule_126");
                assert_eq!(backlog.quarantined, 134);
                assert_eq!(backlog.quarantine_rules.unknown, 1);
                assert_eq!(backlog.quarantine_rules.by_rule.len(), 128);
                assert_eq!(backlog.quarantine_rules.overflow, 5);
                self.reported.store(true, std::sync::atomic::Ordering::Relaxed);
                Ok(())
            }
        }

        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("journal");
        let mut journal = Journal::create(&path, contract()).unwrap();
        let prepared = prepared(root.path(), 1);
        let original = &prepared.manifest().range_id;
        journal.register(&prepared).unwrap();
        journal.connection.execute(
            "UPDATE deliveries SET phase='quarantined',state=json_set(state,'$.phase','quarantined','$.quarantine_rule',9)",
            [],
        ).unwrap();
        for index in 0..133 {
            let id = digest(format!("fixture-{index}").as_bytes());
            journal
                .connection
                .execute(
                    "INSERT INTO delivery_manifests(id,manifest,sha,bytes)
                 SELECT ?1,manifest,sha,bytes FROM delivery_manifests WHERE id=?2",
                    params![id, original],
                )
                .unwrap();
            journal.connection.execute(
                "INSERT INTO deliveries(id,directory,state,version,captured_at,phase,manifest_bytes)
                 SELECT ?1,directory,json_set(state,'$.quarantine_rule',?2),version,captured_at,phase,manifest_bytes FROM deliveries WHERE id=?3",
                params![id, format!("forged.rule_{index}"), original],
            ).unwrap();
        }
        drop(journal);
        let journal = DeliveryJournal::open(&path, contract()).unwrap();
        let reporter = Reporter { reported: std::sync::atomic::AtomicBool::new(false) };
        report_saved_quarantines(&journal, DeliveryJournalRole::Delivery, &reporter).await.unwrap();
        assert!(reporter.reported.load(std::sync::atomic::Ordering::Relaxed));
    }
}

#[cfg(test)]
mod fixture {
    use super::*;
    use culprit_evidence::analytical::{
        catalog::PhysicalCatalog,
        test_support::{FixtureDomain, FixtureRecovery, JsonProjection},
    };

    pub(super) fn recovery(sequence: u32) -> FixtureRecovery {
        let catalog = PhysicalCatalog::<JsonProjection>::new().unwrap();
        FixtureRecovery::with_sequence("file:warehouse", &catalog, sequence).unwrap()
    }

    pub(super) fn contract() -> Contract {
        recovery(1).manifest.contract
    }

    pub(super) fn prepared(directory: &Path, sequence: u32) -> PreparedRange<FixtureDomain> {
        PreparedRange { manifest: std::sync::Arc::new(recovery(sequence).manifest), directory: directory.into() }
    }
}

//! SQLite owns revision allocation, artifact receipts and exact-range heads in one transaction.
use super::records::{answers, connection_control, diagnostics, file_feeds, heads, outputs, queue};
use super::{
    CAPTURE_ACCOUNTING, CAPTURE_ALLOWANCE, MAX_REQUEST_BYTES, OutboxQuarantines, problem,
    room::{Contents, Space},
    storage, valid_id, validate_limits,
};
use crate::failure::{io_failure, io_failure_at};
use crate::{durable_fs, journal_open::Writes, quarantine};
use culprit_collector::capture_binding::CaptureBinding;
use culprit_model::Result;
use culprit_model::error::NamedRule;
use culprit_model::locate_error;
use culprit_model::{
    CaptureIdentity, CaptureRevision,
    error_detail::{DeliveryProblem, OutboxProblem},
    plan::digest,
    valid_digest,
};
use culprit_protocol::{
    CapturedRange, DiagnosticCaptureRef, DiscardedQuarantine, HeldCaptures, OutboxCaptureState, OutboxLimits,
    QuarantinedCapture, SourceWorkState, TelemetryCollection,
};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use std::marker::PhantomData;
use std::{
    cell::Cell,
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

pub mod pins;
pub mod retention;
pub mod selection;
#[cfg(test)]
mod tests;
pub use pins::{is_pinned, pin, unpin_owner};

/// Host authenticates revisions and commits the inventory. Only the installed source owner
/// selects the concrete request type, dataset vocabulary and validated manifest.
pub trait CaptureDomain {
    type Request: Clone + serde::Serialize + serde::de::DeserializeOwned;
    type Dataset: culprit_protocol::SnapshotStreams + serde::Serialize + serde::de::DeserializeOwned;
    fn collection(request: &Self::Request) -> TelemetryCollection<Self::Dataset>;
    fn byte_budget(request: &Self::Request) -> u32;
}

pub trait VerifiedArtifact {
    fn range(&self) -> Result<CapturedRange>;
    fn files(&self) -> &[culprit_protocol::CollectedFile];
    fn manifest_sha(&self) -> &str;
    fn bytes(&self) -> u64;
    /// The end of the capture, the clock that archive and delivery count from as well.
    fn collected_until_ms(&self) -> Result<i64>;
    fn is_partition_qualified(&self) -> bool;
}

/// A queued capture whose read may still run on its server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnsettledCapture {
    pub observation_id: String,
    pub connection: String,
    /// The saved connection it was read through, whatever its name is now. Only tests reserve a read without one.
    pub saved_id: Option<String>,
}

pub struct Inventory<D: CaptureDomain> {
    pub outbox_id: String,
    pub limits: OutboxLimits,
    pub captures: u32,
    pub ready: u32,
    pub unarchived: u32,
    pub oldest_unarchived_ms: Option<i64>,
    pub quarantine_rules: culprit_protocol::QuarantineCounts,
    pub source_debts: u32,
    pub unconfirmed_sources: u32,
    pub unfinished: u32,
    pub connection_controls_pending: u32,
    pub charged_bytes: u64,
    pub dropped_context: BTreeMap<String, u32>,
    pub entries: Vec<CaptureRecord<D>>,
    pub next_cursor: Option<String>,
}

pub const JOURNAL_VERSION: i64 = 47;
const APPLICATION_ID: i64 = 0x43554c54;
const _: () = assert!(MAX_REQUEST_BYTES == 131_072);

const CORE_SCHEMA: &str = "
CREATE TABLE metadata(id TEXT PRIMARY KEY, limits_json TEXT NOT NULL, owner_epoch INTEGER NOT NULL, sequence INTEGER NOT NULL,diagnostic_gc_generation INTEGER NOT NULL CHECK(diagnostic_gc_generation>=0),original_history_complete INTEGER NOT NULL CHECK(original_history_complete IN(0,1)),original_history_generation INTEGER NOT NULL CHECK(original_history_generation>=0));
CREATE TABLE captures(observation_id TEXT PRIMARY KEY,epoch INTEGER NOT NULL,sequence INTEGER NOT NULL,
  connection TEXT NOT NULL,
  saved_id TEXT CHECK(length(saved_id) BETWEEN 1 AND 64),
  saved_generation TEXT CHECK(length(saved_generation)=49),
  collection TEXT NOT NULL,request_json TEXT NOT NULL CHECK(length(CAST(request_json AS BLOB))<=131072),state TEXT NOT NULL,
  source_work TEXT NOT NULL,charged_bytes INTEGER NOT NULL CHECK(charged_bytes>=0),problem TEXT,quarantine_rule TEXT,quarantined_at TEXT,
  manifest_sha TEXT,range_json TEXT,archive_range TEXT,archive_digest TEXT,collected_until_ms INTEGER,
  connection_pending_json TEXT CHECK(length(CAST(connection_pending_json AS BLOB))<=69632),
  connection_output TEXT,
  CHECK(saved_id IS NOT NULL OR saved_generation IS NULL),
  CHECK(state<>'\"ready\"' OR collected_until_ms IS NOT NULL),
  UNIQUE(epoch,sequence));
CREATE TABLE batches(batch_id TEXT PRIMARY KEY,observation_id TEXT NOT NULL REFERENCES captures(observation_id),
  stream TEXT NOT NULL,file TEXT NOT NULL,sha TEXT NOT NULL,rows INTEGER NOT NULL,bytes INTEGER NOT NULL);
CREATE TABLE range_heads(range_key TEXT PRIMARY KEY,observation_id TEXT NOT NULL REFERENCES captures(observation_id));
CREATE TABLE diagnostic_pins(owner TEXT NOT NULL,observation_id TEXT NOT NULL,PRIMARY KEY(owner,observation_id));
CREATE INDEX diagnostic_pin_capture ON diagnostic_pins(observation_id);
CREATE INDEX capture_state ON captures(state,archive_range,collected_until_ms);
CREATE INDEX capture_collection ON captures(connection,collection,state,epoch DESC,sequence DESC);
-- Every read asks what the queue holds and owes, so these answer without a walk through all captures.
CREATE INDEX capture_charge ON captures(charged_bytes);
CREATE INDEX capture_work ON captures(source_work);
CREATE INDEX capture_control ON captures(epoch,sequence) WHERE connection_pending_json IS NOT NULL;
CREATE TABLE capture_discard(
  slot INTEGER PRIMARY KEY CHECK(slot=1),
  observation_id TEXT NOT NULL REFERENCES captures(observation_id)
);
CREATE TABLE discarded_quarantines(observation_id TEXT PRIMARY KEY,rule TEXT,quarantined_at TEXT);";

/// Every health sample runs this, so the index alone has to answer it.
const UNARCHIVED_QUERY: &str =
    "SELECT count(*),min(collected_until_ms) FROM captures WHERE state=?1 AND archive_range IS NULL";

pub struct PreparedCommit<'a>(Transaction<'a>);

impl PreparedCommit<'_> {
    pub fn commit(self) -> Result<()> {
        self.0.commit().map_err(failed_here!())
    }
}

/// A read-only view of the current capture journal. SQL and connection lifetime stay here.
pub struct JournalRead<'a>(&'a Connection);
impl JournalRead<'_> {
    pub(crate) fn db(&self) -> &Connection {
        self.0
    }
}

/// Only the journal can start, commit or roll back this mutation. Callers receive
/// the bounded domain operations for the duration of a single transaction.
pub struct CaptureTx<'a>(JournalRead<'a>);
impl<'a> CaptureTx<'a> {
    fn new(tx: &'a Transaction<'_>) -> Self {
        Self(JournalRead(tx))
    }
}
impl<'a> std::ops::Deref for CaptureTx<'a> {
    type Target = JournalRead<'a>;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

pub struct CaptureJournal<D: CaptureDomain> {
    _domain: PhantomData<fn() -> D>,
    conn: Connection,
    writes: Writes,
    id: String,
    limits: OutboxLimits,
    counted: Cell<Option<(Written, u32, Contents)>>,
    _inspection_lock: Option<durable_fs::FileLock>,
}

/// Two equal ones say that nobody has written to the journal in between.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Written {
    here: u64,
    by_others: i64,
}
pub struct ReservationSpace {
    request_json: String,
    request_bytes: u64,
    pub charge: u64,
}

#[derive(Clone)]
pub struct CaptureRecord<D: CaptureDomain> {
    pub binding: Option<CaptureBinding>,
    pub identity: CaptureIdentity,
    pub connection: String,
    pub request: D::Request,
    pub state: OutboxCaptureState,
    pub source_work: SourceWorkState,
    pub charged_bytes: u64,
    pub problem: Option<OutboxProblem>,
    pub quarantine_rule: Option<NamedRule>,
    pub quarantined_at: Option<String>,
    request_bytes: u64,
}
impl<D: CaptureDomain> CaptureRecord<D> {
    pub fn reservation_charge(&self) -> Result<u64> {
        reservation_charge::<D>(&self.request, self.request_bytes)
    }
    pub fn charge_artifacts(&self, bytes: u64) -> Result<u64> {
        bytes
            .checked_add(CAPTURE_ACCOUNTING)
            .and_then(|bytes| bytes.checked_add(self.request_bytes))
            .ok_or_else(|| locate_error!(problem(OutboxProblem::Capacity)))
    }
}

pub fn require_manifest_digest(expected: Option<&str>, actual: &str) -> Result<()> {
    if expected != Some(actual) {
        return Err(locate_error!(problem(OutboxProblem::Integrity), "outbox.receipt.manifest_digest_matches"));
    }
    Ok(())
}

impl<D: CaptureDomain> CaptureJournal<D> {
    pub fn id(&self) -> &str {
        &self.id
    }
    pub fn limits(&self) -> &OutboxLimits {
        &self.limits
    }
    /// The configuration can change its limits between two runs. The queue takes them unless it holds more.
    pub fn set_limits(&mut self, limits: &OutboxLimits) -> Result<()> {
        if self.limits == *limits {
            return Ok(());
        }
        validate_limits(limits)?;
        let held = used(&JournalRead(&self.conn))?;
        if require_room(limits, Some(held.captures), Some(held.bytes)).is_err() {
            let error = problem(OutboxProblem::InvalidLimits).with_message(culprit_model::t!(
                "outbox.limits.queue_holds_more",
                captures = culprit_model::format::count(f64::from(held.captures)),
                bytes = culprit_model::format::bytes(held.bytes as f64)
            ));
            return Err(locate_error!(error, "outbox.limits.hold_the_queue"));
        }
        let pages: i64 = self.conn.pragma_query_value(None, "page_count", |row| row.get(0)).map_err(failed_here!())?;
        if pages > journal_config(limits)?.max_pages {
            // The file keeps the size it once needed. The shipped container has no directory for a temporary file.
            self.conn
                .execute_batch("PRAGMA temp_store=MEMORY; VACUUM; PRAGMA temp_store=DEFAULT;")
                .map_err(failed_here!())?;
        }
        self.conn.execute("UPDATE metadata SET limits_json=?1", [encode(limits)?]).map_err(failed_here!())?;
        configure_owner(&self.conn, limits)?;
        self.limits = limits.clone();
        Ok(())
    }
    pub fn begin_remote_epoch(&mut self, epoch: u64, high_sequence: u64) -> Result<()> {
        let epoch = i64::try_from(epoch).map_err(|_| locate_error!(problem(OutboxProblem::Integrity)))?;
        let high_sequence =
            i64::try_from(high_sequence).map_err(|_| locate_error!(problem(OutboxProblem::Integrity)))?;
        let tx = self.conn.transaction().map_err(failed_here!())?;
        let (previous_epoch, previous_sequence): (i64, i64) = tx
            .query_row("SELECT owner_epoch,sequence FROM metadata", [], |row| Ok((row.get(0)?, row.get(1)?)))
            .map_err(failed_here!())?;
        if epoch <= previous_epoch || high_sequence == i64::MAX {
            return Err(locate_error!(DeliveryProblem::Fenced.error()));
        }
        tx.execute(
            "UPDATE metadata SET owner_epoch=?1,sequence=?2,original_history_complete=CASE WHEN ?3=0 AND diagnostic_gc_generation=0 AND sequence=0 THEN 1 ELSE original_history_complete END",
            params![epoch, high_sequence.max(previous_sequence), high_sequence],
        )
        .map_err(failed_here!())?;
        tx.commit().map_err(failed_here!())
    }
    pub fn create(path: &Path, id: &str, limits: OutboxLimits) -> Result<Self> {
        durable_fs::create_file(path)
            .map_err(|io| io_failure_at(locate_error!(storage()), &io, path))?
            .sync_all()
            .map_err(|io| io_failure(locate_error!(storage()), &io))?;
        let (mut conn, writes) = open_writer(path)?;
        configure_connection(&conn, &limits)?;
        configure_owner(&conn, &limits)?;
        let tx = conn.transaction().map_err(failed_here!())?;
        tx.pragma_update(None, "application_id", APPLICATION_ID).map_err(failed_here!())?;
        tx.execute_batch(CORE_SCHEMA).map_err(failed_here!())?;
        for schema in super::records::SCHEMAS {
            tx.execute_batch(schema).map_err(failed_here!())?;
        }
        tx.execute("INSERT INTO metadata VALUES(?1,?2,0,0,0,0,0)", params![id, encode(&limits)?])
            .map_err(failed_here!())?;
        tx.pragma_update(None, "user_version", JOURNAL_VERSION).map_err(failed_here!())?;
        tx.commit().map_err(failed_here!())?;
        let directory = path.parent().ok_or_else(|| locate_error!(problem(OutboxProblem::Storage)))?;
        durable_fs::sync_directory(directory).map_err(|io| io_failure_at(locate_error!(storage()), &io, directory))?;
        Ok(Self {
            _domain: PhantomData,
            conn,
            writes,
            id: id.into(),
            limits,
            counted: Cell::default(),
            _inspection_lock: None,
        })
    }
    pub fn writes(&self) -> &Writes {
        &self.writes
    }
    pub fn with_conn<T>(&self, read: impl FnOnce(&JournalRead<'_>) -> Result<T>) -> Result<T> {
        read(&JournalRead(&self.conn))
    }

    /// An idle queue is asked several times a second, so it counts again only after somebody has written.
    pub fn contents(&self, controller: u32) -> Result<Contents> {
        let mut version = self.conn.prepare_cached("PRAGMA data_version").map_err(failed_here!())?;
        let by_others = version.query_row([], |row| row.get(0)).map_err(failed_here!())?;
        let written = Written { here: self.conn.total_changes(), by_others };
        if let Some((then, counted_for, contents)) = self.counted.get()
            && (then, counted_for) == (written, controller)
        {
            return Ok(contents);
        }
        let contents = self.with_conn(|conn| Contents::count(conn, controller))?;
        self.counted.set(Some((written, controller, contents)));
        Ok(contents)
    }

    pub fn with_snapshot<T>(&mut self, read: impl FnOnce(&JournalRead<'_>) -> Result<T>) -> Result<T> {
        let tx = self.conn.transaction().map_err(failed_here!())?;
        let value = read(&JournalRead(&tx))?;
        tx.commit().map_err(failed_here!())?;
        Ok(value)
    }

    /// For a mutation that adds no charge, or refuses its own. One that changes nothing is no write.
    pub fn with_tx<T>(&mut self, write: impl FnOnce(&CaptureTx<'_>) -> Result<T>) -> Result<T> {
        let tx = self.conn.transaction().map_err(failed_here!())?;
        let before = tx.total_changes();
        let value = write(&CaptureTx::new(&tx))?;
        if tx.total_changes() != before {
            tx.commit().map_err(failed_here!())?;
        }
        Ok(value)
    }

    /// Reject new rows and pins together if their combined charge does not fit.
    pub fn with_accounted_tx<T>(&mut self, write: impl FnOnce(&CaptureTx<'_>) -> Result<T>) -> Result<T> {
        let tx = self.conn.transaction().map_err(failed_here!())?;
        let before = tx.total_changes();
        let value = write(&CaptureTx::new(&tx))?;
        Self::check_commit_capacity(&tx, &self.limits)?;
        if tx.total_changes() != before {
            tx.commit().map_err(failed_here!())?;
        }
        Ok(value)
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn test_conn(&self) -> &Connection {
        &self.conn
    }
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn test_conn_mut(&mut self) -> &mut Connection {
        &mut self.conn
    }
    pub fn mark_local_history_complete(&self) -> Result<()> {
        self.conn.execute("UPDATE metadata SET original_history_complete=1", []).map_err(failed_here!())?;
        Ok(())
    }
    fn release_terminal_focus(tx: &Transaction<'_>, id: &str) -> Result<()> {
        tx.execute("DELETE FROM diagnostic_pins WHERE owner=?1 AND NOT EXISTS(SELECT 1 FROM captures WHERE observation_id=?2 AND source_work IN(?3,?4))",params![format!("focus:{id}"),id,encode(&SourceWorkState::Active)?,encode(&SourceWorkState::Unconfirmed)?]).map_err(failed_here!())?;
        Ok(())
    }
    pub fn open(path: &Path, id: &str, owner: bool) -> Result<Self> {
        let inspection_lock = if owner { None } else { crate::journal_open::inspection_lock(path) };
        Self::open_with_inspection(path, id, owner, inspection_lock, false)
    }

    /// Scoped denials must not acquire the outbox's owner or inspection lock.
    pub fn open_scoped(path: &Path, id: &str) -> Result<Self> {
        Self::open_with_inspection(path, id, false, None, true)
    }

    fn open_with_inspection(
        path: &Path,
        id: &str,
        owner: bool,
        inspection_lock: Option<durable_fs::FileLock>,
        scoped: bool,
    ) -> Result<Self> {
        let preflight = crate::journal_open::read_only(path, owner || inspection_lock.is_some(), storage)?;
        if scoped {
            preflight.busy_timeout(std::time::Duration::ZERO).map_err(failed_here!())?;
        }
        let version: i64 =
            preflight.pragma_query_value(None, "user_version", |row| row.get(0)).map_err(failed_here!())?;
        let app: i64 =
            preflight.pragma_query_value(None, "application_id", |row| row.get(0)).map_err(failed_here!())?;
        let refused = problem(OutboxProblem::UnsupportedFormat);
        if app != APPLICATION_ID {
            return Err(locate_error!(refused, "outbox.journal.is_an_outbox"));
        }
        if version != JOURNAL_VERSION {
            let refused = refused.with_message(crate::journal_open::other_version(path, version, JOURNAL_VERSION));
            return Err(locate_error!(refused, "outbox.journal.format_supported"));
        }
        let (conn, writes) = if owner {
            drop(preflight);
            open_writer(path)?
        } else {
            (preflight, Writes::default())
        };
        let identities: u32 =
            conn.query_row("SELECT count(*) FROM metadata", [], |row| row.get(0)).map_err(failed_here!())?;
        if identities != 1 {
            return Err(locate_error!(problem(OutboxProblem::Integrity)));
        }
        let (actual, limits): (String, String) = conn
            .query_row("SELECT id,limits_json FROM metadata", [], |row| Ok((row.get(0)?, row.get(1)?)))
            .map_err(failed_here!())?;
        if actual != id {
            return Err(locate_error!(problem(OutboxProblem::Integrity)));
        }
        let limits: OutboxLimits = decode(&limits)?;
        validate_limits(&limits)?;
        if !scoped {
            configure_connection(&conn, &limits)?;
        }
        if owner {
            configure_owner(&conn, &limits)?;
        }
        Ok(Self {
            _domain: PhantomData,
            conn,
            writes,
            id: id.into(),
            limits,
            counted: Cell::default(),
            _inspection_lock: inspection_lock,
        })
    }
    /// An earlier read of the same connection may still run. The fleet holds the other databases of its pool.
    fn prepare_reservation(
        &mut self,
        connection: &str,
        request: &D::Request,
        binding: Option<&CaptureBinding>,
    ) -> Result<(Transaction<'_>, ReservationSpace)> {
        let request_json = encode_request(request)?;
        let request_bytes = request_json.len() as u64;
        let charge = reservation_charge::<D>(request, request_bytes)?;
        let tx = self.conn.transaction().map_err(failed_here!())?;
        let (count, _) = capture_usage(&tx)?;
        let used = used_bytes(&JournalRead(&tx))?;
        let debts: u32 = tx
            .query_row(
                "SELECT count(*) FROM captures WHERE source_work IN (?1,?2) AND (connection=?3 OR saved_id=?4)",
                params![
                    encode(&SourceWorkState::Active)?,
                    encode(&SourceWorkState::Unconfirmed)?,
                    connection,
                    binding.map(|binding| binding.id.as_str())
                ],
                |row| row.get(0),
            )
            .map_err(failed_here!())?;
        if debts > 0 && !D::collection(request).is_local_output() {
            return Err(locate_error!(problem(OutboxProblem::SourceUnconfirmed)));
        }
        let pending: u32 = tx
            .query_row(
                "SELECT count(*) FROM captures WHERE state=?1",
                [encode(&OutboxCaptureState::Capturing)?],
                |row| row.get(0),
            )
            .map_err(failed_here!())?;
        if pending > 0 {
            return Err(locate_error!(problem(OutboxProblem::RecoveryRequired)));
        }
        require_room(&self.limits, count.checked_add(1), used.checked_add(charge))?;
        Ok((tx, ReservationSpace { request_json, request_bytes, charge }))
    }

    fn allocate(
        tx: &CaptureTx<'_>,
        outbox_id: &str,
        connection: &str,
        request: &D::Request,
        owner_epoch: Option<i64>,
        space: ReservationSpace,
        binding: Option<&CaptureBinding>,
    ) -> Result<(CaptureRecord<D>, i64)> {
        let ReservationSpace { request_json, request_bytes, charge, .. } = space;
        let (epoch, sequence): (i64, i64) = tx
            .db()
            .query_row("SELECT owner_epoch,sequence FROM metadata", [], |row| Ok((row.get(0)?, row.get(1)?)))
            .map_err(failed_here!())?;
        let (epoch, sequence) = match owner_epoch {
            Some(owner) if owner == epoch => {
                (epoch, sequence.checked_add(1).ok_or_else(|| locate_error!(problem(OutboxProblem::Integrity)))?)
            }
            Some(_) => return Err(locate_error!(problem(OutboxProblem::Integrity))),
            None => (epoch.checked_add(1).ok_or_else(|| locate_error!(problem(OutboxProblem::Integrity)))?, 1),
        };
        let identity = selection::Position { epoch, sequence }.identity(durable_fs::random_id()?, outbox_id)?;
        tx.db()
            .execute("UPDATE metadata SET owner_epoch=?1,sequence=?2", params![epoch, sequence])
            .map_err(failed_here!())?;
        let source_work = if D::collection(request).is_local_output() {
            SourceWorkState::Quiescent
        } else {
            SourceWorkState::NotStarted
        };
        tx.db().execute("INSERT INTO captures(observation_id,epoch,sequence,connection,request_json,state,source_work,charged_bytes,collection,saved_id,saved_generation)
          VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",params![identity.observation_id,epoch,sequence,connection,request_json,
            encode(&OutboxCaptureState::Capturing)?,encode(&source_work)?,bytes_to_sql(charge)?,encode(&D::collection(request))?,binding.map(|r| r.id.as_str()),binding.and_then(|r| r.generation.as_deref())]).map_err(failed_here!())?;
        Ok((
            CaptureRecord {
                binding: binding.cloned(),
                identity,
                connection: connection.into(),
                request: request.clone(),
                state: OutboxCaptureState::Capturing,
                source_work,
                charged_bytes: charge,
                problem: None,
                quarantine_rule: None,
                quarantined_at: None,
                request_bytes,
            },
            epoch,
        ))
    }
    pub fn capture_owner(&self, observation_id: &str, id: &str, revision: Option<&str>) -> Result<()> {
        let matches: bool = self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM captures WHERE observation_id=?1 AND saved_id=?2 AND (?3 IS NULL OR saved_generation=?3))",
            params![observation_id, id, revision],
            |row| row.get(0),
        ).map_err(failed_here!())?;
        if !matches {
            return Err(locate_error!(problem(OutboxProblem::MissingCapture)));
        }
        Ok(())
    }

    pub const MAX_SCOPED_OBSERVATION_IDS: usize = 10_000;

    pub fn scoped_observation_ids(&self, id: &str, revision: &str) -> Result<Vec<String>> {
        self.scoped_observation_ids_limited(id, revision, Self::MAX_SCOPED_OBSERVATION_IDS)
    }

    pub fn scoped_observation_ids_limited(&self, id: &str, revision: &str, limit: usize) -> Result<Vec<String>> {
        let cap = i64::try_from(limit).unwrap_or(i64::MAX);
        let mut stmt = self
            .conn
            .prepare(
                "SELECT observation_id FROM captures WHERE saved_id=?1 AND saved_generation=?2 ORDER BY epoch DESC, sequence DESC LIMIT ?3",
            )
            .map_err(failed_here!())?;
        let mut rows = stmt.query(params![id, revision, cap]).map_err(failed_here!())?;
        let mut ids = Vec::new();
        while let Some(row) = rows.next().map_err(failed_here!())? {
            ids.push(row.get::<_, String>(0).map_err(failed_here!())?);
        }
        Ok(ids)
    }

    pub fn capture(&self, id: &str) -> Result<CaptureRecord<D>> {
        if !valid_id(id) {
            return Err(locate_error!(problem(OutboxProblem::MissingCapture)));
        }
        let mut stmt=self.conn.prepare("SELECT epoch,sequence,connection,request_json,state,source_work,charged_bytes,problem,quarantine_rule,saved_id,saved_generation,quarantined_at FROM captures WHERE observation_id=?1").map_err(failed_here!())?;
        let mut rows = stmt.query([id]).map_err(failed_here!())?;
        let row = rows
            .next()
            .map_err(failed_here!())?
            .ok_or_else(|| locate_error!(problem(OutboxProblem::MissingCapture)))?;
        self.row_capture(id, row)
    }
    fn row_capture(&self, id: &str, row: &rusqlite::Row<'_>) -> Result<CaptureRecord<D>> {
        let epoch: i64 = row.get(0).map_err(failed_here!())?;
        let sequence: i64 = row.get(1).map_err(failed_here!())?;
        let identity = selection::Position { epoch, sequence }.identity(id.into(), &self.id)?;
        let request_json: String = row.get(3).map_err(failed_here!())?;
        if request_json.len() > MAX_REQUEST_BYTES {
            return Err(locate_error!(problem(OutboxProblem::Integrity)));
        }
        let state = decode(&row.get::<_, String>(4).map_err(failed_here!())?)?;
        let quarantine_rule = if state == OutboxCaptureState::Quarantined {
            quarantine::read_rule(row.get_ref(8).map_err(failed_here!())?)
        } else {
            None
        };
        let saved_id: Option<String> = row.get(9).map_err(failed_here!())?;
        let saved_generation: Option<String> = row.get(10).map_err(failed_here!())?;
        let binding = saved_id.map(|id| CaptureBinding { id, generation: saved_generation });
        Ok(CaptureRecord {
            binding,
            identity,
            connection: row.get(2).map_err(failed_here!())?,
            request: decode(&request_json)?,
            state,
            quarantine_rule,
            quarantined_at: row.get(11).map_err(failed_here!())?,
            source_work: decode(&row.get::<_, String>(5).map_err(failed_here!())?)?,
            charged_bytes: bytes_from_sql(row.get(6).map_err(failed_here!())?)?,
            problem: row.get::<_, Option<String>>(7).map_err(failed_here!())?.map(|text| decode(&text)).transpose()?,
            request_bytes: request_json.len() as u64,
        })
    }
    pub fn source_work(&mut self, capture: &CaptureRecord<D>, state: SourceWorkState) -> Result<()> {
        let previous =
            if state == SourceWorkState::Active { SourceWorkState::NotStarted } else { SourceWorkState::Active };
        let updated = self
            .conn
            .execute(
                "UPDATE captures SET source_work=?1 WHERE observation_id=?2 AND state=?3 AND source_work=?4",
                params![
                    encode(&state)?,
                    capture.identity.observation_id,
                    encode(&OutboxCaptureState::Capturing)?,
                    encode(&previous)?
                ],
            )
            .map_err(failed_here!())?;
        if updated != 1 {
            return Err(locate_error!(problem(OutboxProblem::Integrity)));
        }
        Ok(())
    }
    fn prepare_commit<'a>(
        &'a mut self,
        capture: &CaptureRecord<D>,
        validated: &impl VerifiedArtifact,
    ) -> Result<(Transaction<'a>, CaptureRecord<D>)> {
        let current = self.capture(&capture.identity.observation_id)?;
        if current.identity != capture.identity
            || current.binding != capture.binding
            || current.state != OutboxCaptureState::Capturing
            || current.source_work != SourceWorkState::Quiescent
        {
            return Err(locate_error!(problem(OutboxProblem::Integrity)));
        }
        let range = validated.range()?;
        let tx = self.conn.transaction().map_err(failed_here!())?;
        for file in validated.files() {
            tx.execute(
                "INSERT INTO batches VALUES(?1,?2,?3,?4,?5,?6,?7)",
                params![
                    file.batch_id,
                    capture.identity.observation_id,
                    encode(&file.stream)?,
                    file.file,
                    file.sha256.as_deref(),
                    file.rows,
                    file.bytes
                ],
            )
            .map_err(failed_here!())?;
        }
        tx.execute(
            "UPDATE captures SET state=?1,charged_bytes=?2,manifest_sha=?3,range_json=?4,collected_until_ms=?5 WHERE observation_id=?6",
            params![
                encode(&OutboxCaptureState::Ready)?,
                bytes_to_sql(current.charge_artifacts(validated.bytes())?)?,
                validated.manifest_sha(),
                encode(&range)?,
                validated.collected_until_ms()?,
                capture.identity.observation_id
            ],
        )
        .map_err(failed_here!())?;
        if validated.is_partition_qualified() {
            tx.execute("INSERT INTO range_heads VALUES(?1,?2) ON CONFLICT(range_key) DO UPDATE SET observation_id=excluded.observation_id",
                params![range_key(&range)?,capture.identity.observation_id]).map_err(failed_here!())?;
        }
        Ok((tx, current))
    }

    fn check_commit_capacity(tx: &Transaction<'_>, limits: &OutboxLimits) -> Result<()> {
        require_room(limits, Some(0), Some(used_bytes(&JournalRead(tx))?))
    }
    pub fn manifest_seal(&self, id: &str) -> Result<Option<String>> {
        self.conn
            .query_row("SELECT manifest_sha FROM captures WHERE observation_id=?1", [id], |row| row.get(0))
            .map_err(failed_here!("outbox.receipt.manifest_digest_read"))
    }
    pub fn check_receipt(&self, capture: &CaptureRecord<D>, validated: &impl VerifiedArtifact) -> Result<()> {
        let stored = self.manifest_seal(&capture.identity.observation_id)?;
        require_manifest_digest(stored.as_deref(), validated.manifest_sha())?;
        let mut stmt = self
            .conn
            .prepare("SELECT batch_id,stream,file,sha,rows,bytes FROM batches WHERE observation_id=?1 ORDER BY stream")
            .map_err(failed_here!("outbox.receipt.batches_prepare"))?;
        let mut rows =
            stmt.query([&capture.identity.observation_id]).map_err(failed_here!("outbox.receipt.batches_query"))?;
        let mut count = 0;
        while let Some(row) = rows.next().map_err(failed_here!("outbox.receipt.batch_next"))? {
            count += 1;
            let batch: String = row.get(0).map_err(failed_here!("outbox.receipt.batch_id_read"))?;
            let expected = validated
                .files()
                .iter()
                .find(|file| file.batch_id == batch)
                .ok_or_else(|| locate_error!(problem(OutboxProblem::Integrity), "outbox.receipt.batch_exists"))?;
            if row.get::<_, String>(1).map_err(failed_here!("outbox.receipt.stream_read"))? != encode(&expected.stream)?
                || row.get::<_, String>(2).map_err(failed_here!("outbox.receipt.file_read"))? != expected.file
                || row.get::<_, String>(3).map_err(failed_here!("outbox.receipt.digest_read"))?
                    != expected.sha256.clone().unwrap_or_default()
                || row.get::<_, u32>(4).map_err(failed_here!("outbox.receipt.rows_read"))? != expected.rows
                || row.get::<_, u32>(5).map_err(failed_here!("outbox.receipt.bytes_read"))? != expected.bytes
            {
                return Err(locate_error!(problem(OutboxProblem::Integrity), "outbox.receipt.batch_matches_manifest"));
            }
        }
        if count != validated.files().len() {
            return Err(locate_error!(problem(OutboxProblem::Integrity), "outbox.receipt.batch_count_matches"));
        }
        Ok(())
    }
    fn prepare_terminal(
        &mut self,
        capture: &CaptureRecord<D>,
        state: OutboxCaptureState,
        reason: Option<OutboxProblem>,
        bytes: u64,
        terminal_manifest_sha: Option<&str>,
        rule: Option<&NamedRule>,
    ) -> Result<Transaction<'_>> {
        if let Some(sha) = terminal_manifest_sha {
            let current = self.capture(&capture.identity.observation_id)?;
            if !valid_digest(sha)
                || !matches!(state, OutboxCaptureState::Incomplete | OutboxCaptureState::Interrupted)
                || current.identity != capture.identity
                || current.state != OutboxCaptureState::Capturing
            {
                return Err(locate_error!(problem(OutboxProblem::Integrity)));
            }
        }
        let tx = self.conn.transaction().map_err(failed_here!())?;
        if terminal_manifest_sha.is_some() {
            let sealed: Option<String> = tx
                .query_row(
                    "SELECT manifest_sha FROM captures WHERE observation_id=?1",
                    [&capture.identity.observation_id],
                    |row| row.get(0),
                )
                .map_err(failed_here!())?;
            if sealed.is_some() {
                return Err(locate_error!(problem(OutboxProblem::Integrity)));
            }
        }
        tx.execute("DELETE FROM range_heads WHERE observation_id=?1", [&capture.identity.observation_id])
            .map_err(failed_here!())?;
        tx.execute(
            "UPDATE captures SET state=?1,problem=?2,charged_bytes=?3,manifest_sha=coalesce(?5,manifest_sha),quarantine_rule=?6,quarantined_at=?7 WHERE observation_id=?4",
            params![
                encode(&state)?,
                reason.map(|reason| encode(&reason)).transpose()?,
                bytes_to_sql(bytes)?,
                capture.identity.observation_id,
                terminal_manifest_sha,
                rule.map(NamedRule::to_string),
                (state == OutboxCaptureState::Quarantined).then(|| culprit_collector::clock::now().to_rfc3339())
            ],
        )
        .map_err(failed_here!())?;
        if state == OutboxCaptureState::Quarantined {
            answers::output_is_lost(&CaptureTx::new(&tx), &capture.identity.observation_id)?;
        }
        Ok(tx)
    }
    pub fn acknowledge(&mut self, id: &str) -> Result<()> {
        let capture = self.capture(id)?;
        if capture.state == OutboxCaptureState::Capturing {
            return Err(locate_error!(problem(OutboxProblem::RecoveryRequired)));
        }
        if !matches!(capture.source_work, SourceWorkState::Active | SourceWorkState::Unconfirmed) {
            return Err(locate_error!(problem(OutboxProblem::Integrity)));
        }
        let tx = self.conn.transaction().map_err(failed_here!())?;
        tx.execute(
            "UPDATE captures SET source_work=?1 WHERE observation_id=?2",
            params![encode(&SourceWorkState::Quiescent)?, id],
        )
        .map_err(failed_here!())?;
        Self::release_terminal_focus(&tx, id)?;
        tx.commit().map_err(failed_here!())?;
        Ok(())
    }
    pub fn ids(&self) -> Result<BTreeSet<String>> {
        let mut stmt = self.conn.prepare("SELECT observation_id FROM captures LIMIT ?1").map_err(failed_here!())?;
        let ids = stmt
            .query_map([self.limits.max_captures + 1], |row| row.get::<_, String>(0))
            .map_err(failed_here!())?
            .collect::<rusqlite::Result<BTreeSet<_>>>()
            .map_err(failed_here!())?;
        if ids.len() > self.limits.max_captures as usize || ids.iter().any(|id| !valid_id(id)) {
            return Err(locate_error!(problem(OutboxProblem::Integrity)));
        }
        Ok(ids)
    }
    pub fn unfinished(&self) -> Result<Vec<CaptureRecord<D>>> {
        selection::unfinished_id(&JournalRead(&self.conn))?.iter().map(|id| self.capture(id)).collect()
    }
    /// Captures whose read may still run on its server.
    pub fn unsettled(&self) -> Result<Vec<UnsettledCapture>> {
        let mut stmt = self
            .conn
            .prepare("SELECT observation_id,connection,saved_id FROM captures WHERE source_work IN (?1,?2) ORDER BY epoch,sequence")
            .map_err(failed_here!())?;
        let captures = stmt
            .query_map(params![encode(&SourceWorkState::Active)?, encode(&SourceWorkState::Unconfirmed)?], |row| {
                Ok(UnsettledCapture { observation_id: row.get(0)?, connection: row.get(1)?, saved_id: row.get(2)? })
            })
            .map_err(failed_here!())?
            .collect::<rusqlite::Result<_>>()
            .map_err(failed_here!())?;
        Ok(captures)
    }
    pub fn debts(&self) -> Result<u32> {
        self.conn
            .query_row(
                "SELECT count(*) FROM captures WHERE source_work IN (?1,?2)",
                params![encode(&SourceWorkState::Active)?, encode(&SourceWorkState::Unconfirmed)?],
                |row| row.get(0),
            )
            .map_err(failed_here!())
    }
    /// The captures that wait for an operator, for each connection that has one.
    pub fn held(&self) -> Result<BTreeMap<String, HeldCaptures>> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT connection,sum(source_work=?1),sum(state=?2) FROM captures
                 WHERE source_work=?1 OR state=?2 GROUP BY connection",
            )
            .map_err(failed_here!())?;
        let held = stmt
            .query_map(
                params![encode(&SourceWorkState::Unconfirmed)?, encode(&OutboxCaptureState::Quarantined)?],
                |row| Ok((row.get(0)?, HeldCaptures { unconfirmed: row.get(1)?, quarantined: row.get(2)? })),
            )
            .map_err(failed_here!())?
            .collect::<rusqlite::Result<_>>()
            .map_err(failed_here!())?;
        Ok(held)
    }
    pub fn head(&self, key: &CapturedRange) -> Result<Option<CaptureIdentity>> {
        let id: Option<String> = self
            .conn
            .query_row("SELECT observation_id FROM range_heads WHERE range_key=?1", [range_key(key)?], |row| row.get(0))
            .optional()
            .map_err(failed_here!())?;
        id.map(|id| self.capture(&id).map(|capture| capture.identity)).transpose()
    }
    pub fn saved_quarantines(&self) -> Result<OutboxQuarantines> {
        read_quarantines(&self.conn, quarantine::MAX_REPORTED_ENTRIES)
    }

    pub fn status(&self, limit: u32, cursor: Option<&str>) -> Result<Inventory<D>> {
        if !(1..=500).contains(&limit) || cursor.is_some_and(|cursor| cursor.len() > 128) {
            return Err(locate_error!(problem(OutboxProblem::InvalidLimits)));
        }
        let after = cursor.map(decode::<(i64, i64)>).transpose()?.unwrap_or((i64::MAX, i64::MAX));
        let tx = self.conn.unchecked_transaction().map_err(failed_here!())?;
        let (captures, charged_bytes): (u32, i64) = tx
            .query_row("SELECT count(*),coalesce(sum(charged_bytes),0) FROM captures", [], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .map_err(failed_here!())?;
        let diagnostic_bytes = metadata_bytes(&tx)?;
        let charged_bytes = bytes_from_sql(charged_bytes)?
            .checked_add(diagnostic_bytes)
            .ok_or_else(|| locate_error!(problem(OutboxProblem::Integrity)))?;
        let ready: u32 = tx
            .query_row("SELECT count(*) FROM captures WHERE state=?1", [encode(&OutboxCaptureState::Ready)?], |row| {
                row.get(0)
            })
            .map_err(failed_here!())?;
        let (unarchived, oldest_unarchived_ms) = tx
            .query_row(UNARCHIVED_QUERY, [encode(&OutboxCaptureState::Ready)?], |row| Ok((row.get(0)?, row.get(1)?)))
            .map_err(failed_here!())?;
        let unfinished: u32 = tx
            .query_row(
                "SELECT count(*) FROM captures WHERE state=?1",
                [encode(&OutboxCaptureState::Capturing)?],
                |row| row.get(0),
            )
            .map_err(failed_here!())?;
        let mut stmt = tx
            .prepare(
                "SELECT epoch,sequence,connection,request_json,state,source_work,charged_bytes,problem,quarantine_rule,saved_id,saved_generation,quarantined_at,observation_id
                 FROM captures
                 WHERE (epoch,sequence)<(?1,?2) ORDER BY epoch DESC,sequence DESC LIMIT ?3",
            )
            .map_err(failed_here!())?;
        let mut rows = stmt.query(params![after.0, after.1, limit + 1]).map_err(failed_here!())?;
        let mut entries = Vec::new();
        let mut last = None;
        let mut has_more = false;
        while let Some(row) = rows.next().map_err(failed_here!())? {
            if entries.len() == limit as usize {
                has_more = true;
                break;
            }
            let id: String = row.get(12).map_err(failed_here!())?;
            if !valid_id(&id) {
                return Err(locate_error!(problem(OutboxProblem::Integrity)));
            }
            let capture = self.row_capture(&id, row)?;
            last = Some((row.get::<_, i64>(0).map_err(failed_here!())?, row.get::<_, i64>(1).map_err(failed_here!())?));
            entries.push(capture);
        }
        Ok(Inventory {
            outbox_id: self.id.clone(),
            limits: self.limits.clone(),
            captures,
            ready,
            unarchived,
            oldest_unarchived_ms,
            quarantine_rules: read_quarantines(&tx, 0)?.quarantine_rules,
            source_debts: self.debts()?,
            unconfirmed_sources: self.held()?.values().map(|held| held.unconfirmed).sum(),
            unfinished,
            connection_controls_pending: connection_control::pending_count(&JournalRead(&tx))?,
            charged_bytes,
            dropped_context: heads::dropped_for_each_connection(&JournalRead(&tx))?,
            entries,
            next_cursor: if has_more { last.map(|cursor| encode(&cursor)).transpose()? } else { None },
        })
    }
}
fn reservation_charge<D: CaptureDomain>(request: &D::Request, request_bytes: u64) -> Result<u64> {
    u64::from(D::byte_budget(request))
        .checked_add(CAPTURE_ALLOWANCE)
        .and_then(|bytes| bytes.checked_add(request_bytes))
        .ok_or_else(|| locate_error!(problem(OutboxProblem::Capacity)))
}

/// What the journal holds is charged to the queue's bytes. The file may take twice as much, because its pages aren't
/// always full, so it never ends up full before the queue does.
fn journal_config(limits: &OutboxLimits) -> Result<crate::journal_open::WalJournalConfig> {
    const EMPTY_PAGES: i64 = 4096;
    let pages = bytes_to_sql(limits.max_bytes)? / crate::journal_open::PAGE_SIZE * 2 + EMPTY_PAGES;
    Ok(crate::journal_open::WalJournalConfig::bounded(pages, 2 * 1024 * 1024))
}

fn open_writer(path: &Path) -> Result<(Connection, Writes)> {
    crate::journal_open::open_counted(path, storage)
}
fn configure_connection(conn: &Connection, limits: &OutboxLimits) -> Result<()> {
    let config = journal_config(limits)?;
    crate::journal_open::check_connection(conn, config.max_pages, config.busy_timeout, storage, || {
        problem(OutboxProblem::Integrity)
    })
}
fn configure_owner(conn: &Connection, limits: &OutboxLimits) -> Result<()> {
    crate::journal_open::configure_wal(conn, journal_config(limits)?, storage, || problem(OutboxProblem::Integrity))
}

pub fn encode(value: &impl serde::Serialize) -> Result<String> {
    serde_json::to_string(value).map_err(|_| locate_error!(problem(OutboxProblem::Integrity)))
}
fn encode_request(request: &impl serde::Serialize) -> Result<String> {
    let mut buffer = durable_fs::LimitedBuffer::new(MAX_REQUEST_BYTES);
    serde_json::to_writer(&mut buffer, request).map_err(|_| {
        locate_error!(problem(if buffer.exceeded() { OutboxProblem::Capacity } else { OutboxProblem::Integrity }))
    })?;
    String::from_utf8(buffer.into_bytes()).map_err(|_| locate_error!(problem(OutboxProblem::Integrity)))
}
pub fn decode<T: serde::de::DeserializeOwned>(text: &str) -> Result<T> {
    serde_json::from_str(text).map_err(|_| locate_error!(problem(OutboxProblem::Integrity)))
}
fn range_key(range: &CapturedRange) -> Result<String> {
    Ok(digest(encode(&(&range.scope_id, range.range.canonical()?))?.as_bytes()))
}
pub fn bytes_to_sql(bytes: u64) -> Result<i64> {
    bytes.try_into().map_err(|_| locate_error!(problem(OutboxProblem::Integrity)))
}
pub fn bytes_from_sql(bytes: i64) -> Result<u64> {
    bytes.try_into().map_err(|_| locate_error!(problem(OutboxProblem::Integrity)))
}

fn capture_usage(conn: &Connection) -> Result<(u32, u64)> {
    let (count, charged): (u32, i64) = conn
        .query_row("SELECT count(*),coalesce(sum(charged_bytes),0) FROM captures", [], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })
        .map_err(failed_here!())?;
    Ok((count, bytes_from_sql(charged)?))
}

pub struct CaptureReceiptColumns {
    pub state: String,
    pub source_work: String,
    pub manifest_sha: Option<String>,
    pub range_json: Option<String>,
}

pub fn capture_receipt_columns(conn: &JournalRead<'_>, id: &str) -> Result<Option<CaptureReceiptColumns>> {
    conn.db()
        .query_row(
            "SELECT state,source_work,manifest_sha,range_json FROM captures WHERE observation_id=?1",
            [id],
            |row| {
                Ok(CaptureReceiptColumns {
                    state: row.get(0)?,
                    source_work: row.get(1)?,
                    manifest_sha: row.get(2)?,
                    range_json: row.get(3)?,
                })
            },
        )
        .optional()
        .map_err(failed_here!())
}

pub(crate) fn unsettled_capture_ids(conn: &JournalRead<'_>) -> Result<Vec<String>> {
    let mut statement =
        conn.db().prepare("SELECT observation_id FROM captures WHERE source_work IN(?1,?2)").map_err(failed_here!())?;
    statement
        .query_map(params![encode(&SourceWorkState::Active)?, encode(&SourceWorkState::Unconfirmed)?], |row| row.get(0))
        .map_err(failed_here!())?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(failed_here!())
}

/// Whether only this outbox has the capture.
pub(crate) fn awaits_archive(conn: &JournalRead<'_>, observation_id: &str) -> Result<bool> {
    let waits = "SELECT EXISTS(SELECT 1 FROM captures WHERE observation_id=?1 AND archive_range IS NULL)";
    conn.db().query_row(waits, [observation_id], |row| row.get(0)).map_err(failed_here!())
}

fn capture_bytes(conn: &Connection) -> Result<u64> {
    let bytes = conn
        .query_row("SELECT coalesce(sum(charged_bytes),0) FROM captures", [], |row| row.get(0))
        .map_err(failed_here!())?;
    bytes_from_sql(bytes)
}

pub fn pin_focus(tx: &CaptureTx<'_>, capture: &str, prerequisites: impl IntoIterator<Item = String>) -> Result<()> {
    let owner = format!("focus:{capture}");
    for parent in prerequisites {
        pins::pin_new(tx, &owner, &parent)?;
    }
    Ok(())
}

/// The reader closed its file handles before the page reached this worker, so the source has nothing left to stop.
pub fn settle_file_capture(tx: &CaptureTx<'_>, id: &str) -> Result<bool> {
    let updated = tx
        .db()
        .execute(
            "UPDATE captures SET source_work=?1 WHERE observation_id=?2 AND state=?3 AND source_work=?4",
            params![
                encode(&SourceWorkState::Quiescent)?,
                id,
                encode(&OutboxCaptureState::Capturing)?,
                encode(&SourceWorkState::NotStarted)?
            ],
        )
        .map_err(failed_here!())?;
    Ok(updated == 1)
}

/// Name the limit that refuses this total. A total that overflowed is over every limit.
pub fn require_room(limits: &OutboxLimits, captures: Option<u32>, bytes: Option<u64>) -> Result<()> {
    if captures.is_none_or(|captures| captures > limits.max_captures) {
        return Err(locate_error!(problem(OutboxProblem::CapturesFull), "outbox.room.captures"));
    }
    if bytes.is_none_or(|bytes| bytes > limits.max_bytes) {
        return Err(locate_error!(problem(OutboxProblem::BytesFull), "outbox.room.bytes"));
    }
    Ok(())
}

pub fn used(conn: &JournalRead<'_>) -> Result<Space> {
    let (captures, _) = capture_usage(conn.db())?;
    Ok(Space { captures, bytes: used_bytes(conn)? })
}

/// The captures that a diagnosis or its analysis still needs, and every record store's rows.
pub fn held_for_diagnoses(conn: &JournalRead<'_>) -> Result<Space> {
    let [input_end, job_end, plan_end] =
        [super::records::diagnostics::INPUT_OWNER, queue::JOB_OWNER, queue::PLAN_OWNER]
            .map(|prefix| pins::prefix_upper_bound(prefix).expect("ASCII diagnostic pin prefixes have an upper bound"));
    let (captures, charged) = conn
        .db()
        .query_row(
            "SELECT count(*),coalesce(sum(charged_bytes),0) FROM captures WHERE observation_id IN
             (SELECT observation_id FROM diagnostic_pins
              WHERE (owner>=?1 AND owner<?2) OR (owner>=?3 AND owner<?4) OR (owner>=?5 AND owner<?6))",
            params![
                super::records::diagnostics::INPUT_OWNER,
                input_end,
                queue::JOB_OWNER,
                job_end,
                queue::PLAN_OWNER,
                plan_end,
            ],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .map_err(failed_here!())?;
    let bytes = bytes_from_sql(charged)?.checked_add(metadata_bytes(conn.db())?);
    Ok(Space { captures, bytes: bytes.ok_or_else(|| locate_error!(problem(OutboxProblem::Capacity)))? })
}

/// Which of the captures `c` leave as soon as the archive confirms its copy and nobody holds them.
const ARCHIVED: &str = "c.state=?1 AND c.source_work=?2 AND c.archive_range IS NOT NULL";
const PINS: &str = "(SELECT count(*) FROM diagnostic_pins AS p WHERE p.observation_id=c.observation_id)";

pub fn leaving(conn: &JournalRead<'_>) -> Result<Space> {
    let (captures, charged) = conn
        .db()
        .query_row(
            &format!("SELECT count(*),coalesce(sum(charged_bytes),0) FROM captures AS c WHERE {ARCHIVED} AND {PINS}=0"),
            [encode(&OutboxCaptureState::Ready)?, encode(&SourceWorkState::Quiescent)?],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .map_err(failed_here!())?;
    Ok(Space { captures, bytes: bytes_from_sql(charged)? })
}

/// What an entry of another record store has to know about the capture that it holds.
#[derive(Clone)]
pub struct HeldCapture {
    pub connection: String,
    pub collected_until_ms: i64,
    /// Whether the capture leaves once this entry lets it go.
    pub alone: bool,
}
/// All in one query, because a full queue asks for hundreds of them whenever it keeps a new capture.
pub fn held_captures(conn: &JournalRead<'_>, ids: &[String]) -> Result<BTreeMap<String, HeldCapture>> {
    let query = format!(
        "SELECT observation_id,connection,coalesce(collected_until_ms,0),{ARCHIVED} AND {PINS}=1 FROM captures AS c
         WHERE observation_id IN (SELECT value FROM json_each(?3))"
    );
    let mut query = conn.db().prepare_cached(&query).map_err(failed_here!())?;
    let parameters = params![encode(&OutboxCaptureState::Ready)?, encode(&SourceWorkState::Quiescent)?, encode(&ids)?];
    query
        .query_map(parameters, |row| {
            Ok((
                row.get(0)?,
                HeldCapture { connection: row.get(1)?, collected_until_ms: row.get(2)?, alone: row.get(3)? },
            ))
        })
        .map_err(failed_here!())?
        .collect::<rusqlite::Result<_>>()
        .map_err(failed_here!())
}

pub fn connection_of(conn: &JournalRead<'_>, id: &str) -> Result<String> {
    conn.db()
        .query_row("SELECT connection FROM captures WHERE observation_id=?1", [id], |row| row.get(0))
        .map_err(failed_here!())
}

pub fn charge_of(conn: &JournalRead<'_>, id: &str) -> Result<i64> {
    conn.db()
        .query_row("SELECT charged_bytes FROM captures WHERE observation_id=?1", [id], |row| row.get(0))
        .map_err(failed_here!())
}

pub fn rows_of(conn: &JournalRead<'_>, id: &str) -> Result<u32> {
    conn.db()
        .query_row("SELECT coalesce(sum(rows),0) FROM batches WHERE observation_id=?1", [id], |row| row.get(0))
        .map_err(failed_here!())
}

/// The limits that the journal was last opened with or set to.
pub fn limits(conn: &JournalRead<'_>) -> Result<OutboxLimits> {
    let stored: String =
        conn.db().query_row("SELECT limits_json FROM metadata", [], |row| row.get(0)).map_err(failed_here!())?;
    decode(&stored)
}

/// What the journal's limits count: every capture and every record store's rows.
pub fn used_bytes(conn: &JournalRead<'_>) -> Result<u64> {
    capture_bytes(conn.db())?
        .checked_add(metadata_bytes(conn.db())?)
        .ok_or_else(|| locate_error!(problem(OutboxProblem::Capacity)))
}

fn metadata_bytes(conn: &Connection) -> Result<u64> {
    super::records::charged_bytes(&JournalRead(conn))
}

impl<D: CaptureDomain> CaptureJournal<D> {
    /// One request and one journal own both the quoted allowance and its allocated revision.
    /// Preflight only sees the read view. Enrollment failure rolls back every participant.
    ///
    /// A capture gets its number here, before its read begins, and none is given while another capture is still open. So
    /// a read with a later number also began after the earlier one had ended, whatever the server's clock says.
    /// `CaptureIdentity::was_taken_after` relies on this order, and by it an incident ends when another copy of the
    /// database has taken over, or while the server's clock is behind. The fleet's test `read_order` fails if it no
    /// longer holds.
    pub fn commit_reservation(
        &mut self,
        connection: &str,
        request: &D::Request,
        owner_epoch: Option<i64>,
        binding: Option<&CaptureBinding>,
        check_allowance: impl FnOnce(&JournalRead<'_>, &ReservationSpace, &OutboxLimits) -> Result<()>,
        enroll: impl FnOnce(&CaptureTx<'_>, &CaptureIdentity) -> Result<()>,
    ) -> Result<(CaptureRecord<D>, i64)> {
        let outbox_id = self.id.clone();
        let limits = self.limits.clone();
        let (tx, space) = self.prepare_reservation(connection, request, binding)?;
        let capture_tx = CaptureTx::new(&tx);
        check_allowance(&capture_tx, &space, &limits)?;
        let (capture, epoch) =
            Self::allocate(&capture_tx, &outbox_id, connection, request, owner_epoch, space, binding)?;
        enroll(&capture_tx, &capture.identity)?;
        Self::check_commit_capacity(&tx, &limits)?;
        tx.commit().map_err(failed_here!())?;
        Ok((capture, epoch))
    }

    pub fn prepare_capture_commit<'a>(
        &'a mut self,
        capture: &CaptureRecord<D>,
        validated: &impl VerifiedArtifact,
        f: impl FnOnce(&CaptureTx<'_>, &CaptureRecord<D>) -> Result<()>,
    ) -> Result<PreparedCommit<'a>> {
        let limits = self.limits.clone();
        let (tx, current) = self.prepare_commit(capture, validated)?;
        let capture_tx = CaptureTx::new(&tx);
        f(&capture_tx, &current)?;
        // Validate the final state after every store has compacted and enrolled its own payloads.
        if self::limits(&capture_tx)? != limits {
            return Err(locate_error!(problem(OutboxProblem::Integrity)));
        }
        Self::check_commit_capacity(&tx, &limits)?;
        Ok(PreparedCommit(tx))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn commit_terminal(
        &mut self,
        capture: &CaptureRecord<D>,
        state: OutboxCaptureState,
        reason: Option<OutboxProblem>,
        bytes: u64,
        terminal_manifest_sha: Option<&str>,
        rule: Option<&NamedRule>,
        f: impl FnOnce(&CaptureTx<'_>) -> Result<()>,
    ) -> Result<()> {
        let tx = self.prepare_terminal(capture, state, reason, bytes, terminal_manifest_sha, rule)?;
        let capture_tx = CaptureTx::new(&tx);
        f(&capture_tx)?;
        if matches!(
            state,
            OutboxCaptureState::Incomplete | OutboxCaptureState::Interrupted | OutboxCaptureState::Quarantined
        ) {
            Self::release_terminal_focus(&tx, &capture.identity.observation_id)?;
            file_feeds::abandon(&capture_tx, &capture.identity.observation_id)?;
        }
        tx.commit().map_err(failed_here!())
    }

    pub fn commit_archive<T>(
        &mut self,
        id: &str,
        range: &str,
        digest: &str,
        f: impl FnOnce(&CaptureTx<'_>) -> Result<T>,
    ) -> Result<T> {
        let tx = self.conn.transaction().map_err(failed_here!())?;
        Self::record_archive(&tx, id, range, digest)?;
        let capture_tx = CaptureTx::new(&tx);
        unpin_owner(&capture_tx, &pins::derived_owner(id))?;
        let value = f(&capture_tx)?;
        tx.commit().map_err(failed_here!())?;
        Ok(value)
    }

    pub fn commit_begin_eviction(
        &mut self,
        id: &str,
        range: &str,
        digest: &str,
        on_evicting: impl FnOnce(&CaptureTx<'_>) -> Result<()>,
    ) -> Result<()> {
        let tx = self.conn.transaction().map_err(failed_here!())?;
        Self::begin_eviction(&tx, id, range, digest)?;
        on_evicting(&CaptureTx::new(&tx))?;
        tx.commit().map_err(failed_here!())
    }

    pub fn commit_remove_capture(
        &mut self,
        id: &str,
        on_before: impl FnOnce(&CaptureTx<'_>) -> Result<()>,
        on_after: impl FnOnce(&CaptureTx<'_>) -> Result<()>,
    ) -> Result<()> {
        let tx = self.conn.transaction().map_err(failed_here!())?;
        on_before(&CaptureTx::new(&tx))?;
        Self::remove_evicted(&tx, id)?;
        on_after(&CaptureTx::new(&tx))?;
        tx.commit().map_err(failed_here!())
    }

    pub fn collected_until_ms(&self, id: &str) -> Result<Option<i64>> {
        self.conn
            .query_row("SELECT collected_until_ms FROM captures WHERE observation_id=?1", [id], |row| row.get(0))
            .optional()
            .map(Option::flatten)
            .map_err(failed_here!())
    }

    // --- Archive and eviction capture-table mutations ---
    pub fn next_archive(&self, limit: u32) -> Result<Vec<String>> {
        let ready = encode(&OutboxCaptureState::Ready)?;
        let mut statement = self
            .conn
            .prepare_cached(
                "SELECT observation_id FROM captures WHERE state=?1 AND archive_range IS NULL ORDER BY epoch,sequence LIMIT ?2",
            )
            .map_err(failed_here!())?;
        let waiting = statement.query_map(params![ready, limit], |row| row.get(0)).map_err(failed_here!())?;
        waiting.collect::<rusqlite::Result<_>>().map_err(failed_here!())
    }

    /// Oldest first, independently of work still waiting for its initial archive.
    pub fn next_eviction(&self, limit: u32) -> Result<Vec<culprit_protocol::ArchivedCapture>> {
        let (ready, quiescent) = (encode(&OutboxCaptureState::Ready)?, encode(&SourceWorkState::Quiescent)?);
        let mut statement = self
            .conn
            .prepare_cached(&format!(
                "SELECT observation_id, archive_range, archive_digest, charged_bytes FROM captures AS c
                 WHERE {ARCHIVED} AND {PINS}=0 ORDER BY epoch,sequence LIMIT ?3",
            ))
            .map_err(failed_here!())?;
        let archived = statement
            .query_map(params![ready, quiescent, limit], |row| {
                Ok(culprit_protocol::ArchivedCapture {
                    observation_id: row.get(0)?,
                    range_id: row.get(1)?,
                    manifest_sha256: row.get(2)?,
                    bytes: row.get::<_, i64>(3)?.unsigned_abs(),
                })
            })
            .map_err(failed_here!())?;
        archived.collect::<rusqlite::Result<_>>().map_err(failed_here!())
    }

    pub fn archive_range(&self, id: &str) -> Result<Option<String>> {
        self.conn
            .query_row("SELECT archive_range FROM captures WHERE observation_id=?1", [id], |row| {
                row.get::<_, Option<String>>(0)
            })
            .optional()
            .map(|row| row.flatten())
            .map_err(failed_here!())
    }

    fn record_archive(tx: &Transaction<'_>, id: &str, range: &str, digest: &str) -> Result<()> {
        tx.execute(
            "UPDATE captures SET archive_range=?1,archive_digest=?2 WHERE observation_id=?3 AND state=?4",
            params![range, digest, id, encode(&OutboxCaptureState::Ready)?],
        )
        .map_err(failed_here!())?;
        Ok(())
    }

    fn begin_eviction(tx: &Transaction<'_>, id: &str, range: &str, digest: &str) -> Result<()> {
        let changed = tx
            .execute(
                "UPDATE captures SET state=?1 WHERE observation_id=?2 AND state=?3",
                params![encode(&OutboxCaptureState::Evicting)?, id, encode(&OutboxCaptureState::Ready)?],
            )
            .map_err(failed_here!())?;
        if changed != 1 {
            return Err(locate_error!(problem(OutboxProblem::Integrity)));
        }
        tx.execute(
            "UPDATE captures SET archive_range=?1,archive_digest=?2 WHERE observation_id=?3",
            params![range, digest, id],
        )
        .map_err(failed_here!())?;
        Ok(())
    }

    pub fn evicting(&self) -> Result<Vec<String>> {
        let mut query =
            self.conn.prepare("SELECT observation_id FROM captures WHERE state=?1 LIMIT 2").map_err(failed_here!())?;
        query
            .query_map([encode(&OutboxCaptureState::Evicting)?], |row| row.get::<_, String>(0))
            .map_err(failed_here!())?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(failed_here!())
    }

    fn remove_evicted(tx: &Transaction<'_>, id: &str) -> Result<()> {
        tx.execute("DELETE FROM range_heads WHERE observation_id=?1", [id]).map_err(failed_here!())?;
        tx.execute("DELETE FROM batches WHERE observation_id=?1", [id]).map_err(failed_here!())?;
        let changed = tx
            .execute(
                "DELETE FROM captures WHERE observation_id=?1 AND state=?2",
                params![id, encode(&OutboxCaptureState::Evicting)?],
            )
            .map_err(failed_here!())?;
        if changed != 1 {
            return Err(locate_error!(problem(OutboxProblem::Integrity)));
        }
        Ok(())
    }

    // --- Discard intent mutations ---
    pub fn pending_discard(&self) -> Result<Option<String>> {
        self.conn
            .query_row("SELECT observation_id FROM capture_discard WHERE slot=1", [], |row| row.get(0))
            .optional()
            .map_err(failed_here!())
    }

    pub fn check_discard(&self, id: &str) -> Result<()> {
        let capture = self.capture(id)?;
        if matches!(capture.source_work, SourceWorkState::Active | SourceWorkState::Unconfirmed) {
            return Err(locate_error!(problem(OutboxProblem::SourceUnconfirmed)));
        }
        let referenced: bool = self
            .conn
            .query_row(
                "SELECT archive_range IS NOT NULL OR archive_digest IS NOT NULL
                 OR EXISTS(SELECT 1 FROM batches WHERE observation_id=?1)
                 OR EXISTS(SELECT 1 FROM range_heads WHERE observation_id=?1)
             FROM captures WHERE observation_id=?1",
                [id],
                |row| row.get(0),
            )
            .map_err(failed_here!())?;
        // A damaged capture may have been complete before, with all that a complete one leaves in the journal.
        let unpublished = matches!(capture.state, OutboxCaptureState::Incomplete | OutboxCaptureState::Interrupted)
            && !D::collection(&capture.request).is_local_output()
            && !referenced;
        if !(unpublished || capture.state == OutboxCaptureState::Quarantined)
            || !connection_control::is_discardable(&JournalRead(&self.conn), id)?
        {
            return Err(locate_error!(
                problem(OutboxProblem::Integrity),
                "outbox.discard.unpublished_terminal_capture"
            ));
        }
        Ok(())
    }

    /// The files go before the rows. So this first proves, in a transaction that it drops, that the rows can go.
    /// `forget` releases what the installed domain keeps for a capture that was complete once.
    pub fn record_discard(
        &mut self,
        id: &str,
        forget: impl FnOnce(&CaptureTx<'_>, &CaptureRecord<D>) -> Result<()>,
    ) -> Result<()> {
        let capture = self.capture(id)?;
        let trial = self.conn.transaction().map_err(failed_here!())?;
        Self::discard_rows(&trial, &capture, forget)?;
        trial.rollback().map_err(failed_here!())?;
        self.conn
            .execute("INSERT INTO capture_discard(slot,observation_id) VALUES(1,?1)", [id])
            .map_err(failed_here!())?;
        Ok(())
    }

    pub fn complete_discard(
        &mut self,
        id: &str,
        forget: impl FnOnce(&CaptureTx<'_>, &CaptureRecord<D>) -> Result<()>,
    ) -> Result<()> {
        let capture = self.capture(id)?;
        let tx = self.conn.transaction().map_err(failed_here!())?;
        let recorded = tx
            .execute("DELETE FROM capture_discard WHERE slot=1 AND observation_id=?1", [id])
            .map_err(failed_here!())?;
        if recorded != 1 {
            return Err(locate_error!(problem(OutboxProblem::Integrity)));
        }
        Self::discard_rows(&tx, &capture, forget)?;
        tx.commit().map_err(failed_here!())
    }

    fn discard_rows(
        tx: &Transaction<'_>,
        capture: &CaptureRecord<D>,
        forget: impl FnOnce(&CaptureTx<'_>, &CaptureRecord<D>) -> Result<()>,
    ) -> Result<()> {
        let id = &capture.identity.observation_id;
        let capture_tx = CaptureTx::new(tx);
        connection_control::discard(&capture_tx, id)?;
        if capture.state == OutboxCaptureState::Quarantined {
            diagnostics::discard(&capture_tx, id)?;
            queue::discard(&capture_tx, id)?;
            outputs::retire_output(&capture_tx, id)?;
            unpin_owner(&capture_tx, &pins::derived_owner(id))?;
            forget(&capture_tx, capture)?;
            tx.execute(
                "INSERT INTO discarded_quarantines VALUES(?1,?2,?3)",
                params![id, capture.quarantine_rule.as_ref().map(NamedRule::to_string), capture.quarantined_at],
            )
            .map_err(failed_here!())?;
            tx.execute("DELETE FROM range_heads WHERE observation_id=?1", [id]).map_err(failed_here!())?;
            tx.execute("DELETE FROM batches WHERE observation_id=?1", [id]).map_err(failed_here!())?;
        }
        if is_pinned(&capture_tx, id)? {
            return Err(locate_error!(problem(OutboxProblem::Integrity), "outbox.discard.still_referenced"));
        }
        let removed = tx.execute("DELETE FROM captures WHERE observation_id=?1", [id]).map_err(failed_here!())?;
        if removed != 1 {
            return Err(locate_error!(problem(OutboxProblem::Integrity)));
        }
        Ok(())
    }

    /// Forgets a reservation for which nothing was sent. Its files are gone already.
    pub fn withdraw(&mut self, id: &str) -> Result<()> {
        let tx = self.conn.transaction().map_err(failed_here!())?;
        let capture_tx = CaptureTx::new(&tx);
        if connection_control::pending(&JournalRead(&tx), id)?.is_some() {
            connection_control::withdraw(&capture_tx, id)?;
        }
        Self::release_terminal_focus(&tx, id)?;
        file_feeds::abandon(&capture_tx, id)?;
        if is_pinned(&capture_tx, id)? {
            return Err(locate_error!(problem(OutboxProblem::Integrity), "outbox.withdraw.still_referenced"));
        }
        let removed = tx
            .execute(
                "DELETE FROM captures WHERE observation_id=?1 AND state=?2 AND source_work IN (?3,?4)",
                params![
                    id,
                    encode(&OutboxCaptureState::Capturing)?,
                    encode(&SourceWorkState::NotStarted)?,
                    encode(&SourceWorkState::Quiescent)?
                ],
            )
            .map_err(failed_here!())?;
        if removed != 1 {
            return Err(locate_error!(problem(OutboxProblem::Integrity)));
        }
        tx.commit().map_err(failed_here!())
    }

    /// Quarantined captures that an operator gave up and that no collector has logged yet.
    pub fn discarded_quarantines(&self) -> Result<Vec<DiscardedQuarantine>> {
        let mut query = self
            .conn
            .prepare("SELECT observation_id,rule,quarantined_at FROM discarded_quarantines ORDER BY rowid")
            .map_err(failed_here!())?;
        let mut rows = query.query([]).map_err(failed_here!())?;
        let mut discarded = vec![];
        while let Some(row) = rows.next().map_err(failed_here!())? {
            discarded.push(DiscardedQuarantine {
                observation_id: row.get(0).map_err(failed_here!())?,
                quarantine_rule: quarantine::read_rule(row.get_ref(1).map_err(failed_here!())?),
                quarantined_at: row.get(2).map_err(failed_here!())?,
            });
        }
        Ok(discarded)
    }
    pub fn forget_discarded_quarantines(&mut self) -> Result<()> {
        self.conn.execute("DELETE FROM discarded_quarantines", []).map_err(failed_here!())?;
        Ok(())
    }

    /// A local output that was never Ready starts again in its own allocation, at the charge of a new reservation.
    pub fn commit_retry(
        &mut self,
        id: &str,
        state: OutboxCaptureState,
        previous_charged: u64,
        charge: u64,
    ) -> Result<()> {
        let limits = self.limits.clone();
        let tx = self.conn.transaction().map_err(failed_here!())?;
        let (count, used) = capture_usage(&tx)?;
        let metadata = metadata_bytes(&tx)?;
        let used = used
            .checked_sub(previous_charged)
            .and_then(|bytes| bytes.checked_add(charge))
            .and_then(|bytes| bytes.checked_add(metadata))
            .ok_or_else(|| locate_error!(problem(OutboxProblem::Integrity)))?;
        require_room(&limits, Some(count), Some(used))?;
        if tx
            .execute(
                "UPDATE captures SET state=?1,charged_bytes=?2,problem=NULL,manifest_sha=NULL WHERE observation_id=?3 AND state=?4 AND source_work=?5",
                params![
                    encode(&OutboxCaptureState::Capturing)?,
                    bytes_to_sql(charge)?,
                    id,
                    encode(&state)?,
                    encode(&SourceWorkState::Quiescent)?
                ],
            )
            .map_err(failed_here!())?
            != 1
        {
            return Err(locate_error!(culprit_model::error_detail::DeliveryProblem::Conflict.error()));
        }
        tx.commit().map_err(failed_here!())
    }

    /// The next failed read whose slot can be freed, now marked for removal.
    pub fn begin_retirement(&mut self) -> Result<Option<String>> {
        let tx =
            self.conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate).map_err(failed_here!())?;
        let Some(id) = connection_control::next_archived(&JournalRead(&tx))? else {
            return Ok(None);
        };
        if !Self::retire_candidate(&tx, &id)? {
            return Ok(None);
        }
        tx.commit().map_err(failed_here!())?;
        Ok(Some(id))
    }

    fn retire_candidate(tx: &Transaction<'_>, id: &str) -> Result<bool> {
        if !connection_control::is_archived(&JournalRead(tx), id)? {
            return Ok(false);
        }
        let changed = tx
            .execute(
                "UPDATE captures SET state=?1
                 WHERE observation_id=?2
                   AND state IN (?3,?4)
                   AND source_work IN (?5,?6)
                   AND NOT EXISTS (SELECT 1 FROM diagnostic_pins WHERE observation_id=?2)",
                params![
                    encode(&OutboxCaptureState::Evicting)?,
                    id,
                    encode(&OutboxCaptureState::Incomplete)?,
                    encode(&OutboxCaptureState::Interrupted)?,
                    encode(&SourceWorkState::NotStarted)?,
                    encode(&SourceWorkState::Quiescent)?,
                ],
            )
            .map_err(failed_here!())?;
        Ok(changed == 1)
    }

    pub fn is_capture_pinned(&self, observation_id: &str) -> Result<bool> {
        is_pinned(&JournalRead(&self.conn), observation_id)
    }
}

fn read_quarantines(conn: &Connection, detail_limit: usize) -> Result<OutboxQuarantines> {
    let mut statement = conn
        .prepare("SELECT quarantine_rule,observation_id,connection FROM captures WHERE state=?1 ORDER BY rowid")
        .map_err(failed_here!())?;
    let mut rows = statement.query([encode(&OutboxCaptureState::Quarantined)?]).map_err(failed_here!())?;
    let mut report = OutboxQuarantines::default();
    while let Some(row) = rows.next().map_err(failed_here!())? {
        let rule = quarantine::read_rule(row.get_ref(0).map_err(failed_here!())?);
        if report.entries.len() < detail_limit {
            report.entries.push(QuarantinedCapture {
                observation_id: row.get(1).map_err(failed_here!())?,
                connection: row.get(2).map_err(failed_here!())?,
                rule: rule.clone(),
            });
        } else {
            report.omitted += 1;
        }
        quarantine::count_rule(&mut report.quarantine_rules, rule);
    }
    Ok(report)
}

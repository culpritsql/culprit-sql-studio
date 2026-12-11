//! SQLite owns revision allocation, artifact receipts and exact-range heads in one transaction.
use super::{
    CAPTURE_ACCOUNTING, CAPTURE_ALLOWANCE, MAX_REQUEST_BYTES, OutboxQuarantines, artifacts::ValidatedCapture, problem,
    storage, valid_id, validate_limits,
};
use crate::failure::{io_failure, io_failure_at, journal_failure};
use crate::{durable_fs, quarantine};
use culprit_collector::capture_binding::CaptureBinding;
use culprit_core::telemetry::*;
use culprit_model::Result;
use culprit_model::error::NamedRule;
use culprit_model::locate_error;
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use std::{collections::BTreeSet, path::Path};

const JOURNAL_VERSION: i64 = 39;
const APPLICATION_ID: i64 = 0x43554c54;
const JOURNAL_PAGES: i64 = 4096;
const _: () = assert!(MAX_REQUEST_BYTES == 131_072);

const CORE_SCHEMA: &str = "
CREATE TABLE metadata(id TEXT PRIMARY KEY, limits_json TEXT NOT NULL, owner_epoch INTEGER NOT NULL, sequence INTEGER NOT NULL,diagnostic_gc_generation INTEGER NOT NULL CHECK(diagnostic_gc_generation>=0),original_history_complete INTEGER NOT NULL CHECK(original_history_complete IN(0,1)),original_history_generation INTEGER NOT NULL CHECK(original_history_generation>=0));
CREATE TABLE captures(observation_id TEXT PRIMARY KEY,epoch INTEGER NOT NULL,sequence INTEGER NOT NULL,
  connection TEXT NOT NULL,
  saved_id TEXT CHECK(length(saved_id) BETWEEN 1 AND 64),
  saved_generation TEXT CHECK(length(saved_generation)=49),
  collection TEXT NOT NULL,request_json TEXT NOT NULL CHECK(length(CAST(request_json AS BLOB))<=131072),state TEXT NOT NULL,
  source_work TEXT NOT NULL,charged_bytes INTEGER NOT NULL CHECK(charged_bytes>=0),problem TEXT,quarantine_rule TEXT,
  manifest_sha TEXT,range_json TEXT,archive_range TEXT,archive_digest TEXT,
  connection_pending_json TEXT CHECK(length(CAST(connection_pending_json AS BLOB))<=69632),
  connection_empty_original INTEGER NOT NULL DEFAULT 0 CHECK(connection_empty_original IN(0,1)),
  connection_result_json TEXT CHECK(length(CAST(connection_result_json AS BLOB))<=69632),
  CHECK(saved_id IS NOT NULL OR saved_generation IS NULL),
  CHECK(connection_pending_json IS NULL OR connection_result_json IS NULL), UNIQUE(epoch,sequence));
CREATE TABLE batches(batch_id TEXT PRIMARY KEY,observation_id TEXT NOT NULL REFERENCES captures(observation_id),
  stream TEXT NOT NULL,file TEXT NOT NULL,sha TEXT NOT NULL,rows INTEGER NOT NULL,bytes INTEGER NOT NULL);
CREATE TABLE range_heads(range_key TEXT PRIMARY KEY,observation_id TEXT NOT NULL REFERENCES captures(observation_id));
CREATE TABLE diagnostic_pins(owner TEXT NOT NULL,observation_id TEXT NOT NULL,PRIMARY KEY(owner,observation_id));
CREATE INDEX diagnostic_pin_capture ON diagnostic_pins(observation_id);
CREATE INDEX capture_state ON captures(state);
CREATE INDEX capture_collection ON captures(connection,collection,state,epoch DESC,sequence DESC);
CREATE TABLE capture_discard(
  slot INTEGER PRIMARY KEY CHECK(slot=1),
  observation_id TEXT NOT NULL REFERENCES captures(observation_id)
);
CREATE TABLE file_feed_heads(
  feed_id TEXT PRIMARY KEY CHECK(length(feed_id)=64),
  position TEXT CHECK(length(CAST(position AS BLOB))<=1024),
  pending_capture TEXT UNIQUE REFERENCES captures(observation_id),
  CHECK(position IS NOT NULL OR pending_capture IS NOT NULL)
);";

pub(super) struct PreparedCommit<'a>(Transaction<'a>);

impl PreparedCommit<'_> {
    pub(super) fn commit(self) -> Result<()> {
        self.0.commit().map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))
    }
}

pub(super) struct CaptureTx<'a>(&'a Transaction<'a>);

impl<'a> CaptureTx<'a> {
    pub(super) fn raw(&self) -> &'a Transaction<'a> {
        self.0
    }
}

pub(crate) struct Journal {
    conn: Connection,
    pub(crate) id: String,
    pub(crate) limits: OutboxLimits,
    pub(crate) extension_metadata_bytes: super::extensions::MetadataBytesFn,
    _inspection_lock: Option<std::fs::File>,
}
pub(super) struct ReservationSpace {
    request_json: String,
    request_bytes: u64,
    pub charge: u64,
    pub count: u32,
    pub used: u64,
}

#[derive(Clone)]
pub(crate) struct Capture {
    pub binding: Option<CaptureBinding>,
    pub identity: CaptureIdentity,
    pub connection: String,
    pub request: CollectionRequest,
    pub state: OutboxCaptureState,
    pub source_work: SourceWorkState,
    pub charged_bytes: u64,
    pub problem: Option<OutboxProblem>,
    pub quarantine_rule: Option<NamedRule>,
    request_bytes: u64,
}
impl Capture {
    pub(super) fn reservation_charge(&self) -> Result<u64> {
        reservation_charge(&self.request, self.request_bytes)
    }
    pub(super) fn charge_artifacts(&self, bytes: u64) -> Result<u64> {
        bytes
            .checked_add(CAPTURE_ACCOUNTING)
            .and_then(|bytes| bytes.checked_add(self.request_bytes))
            .ok_or_else(|| locate_error!(problem(OutboxProblem::Capacity)))
    }
}

pub(super) fn require_manifest_digest(expected: Option<&str>, actual: &str) -> Result<()> {
    if expected != Some(actual) {
        return Err(locate_error!(problem(OutboxProblem::Integrity), "outbox.receipt.manifest_digest_matches"));
    }
    Ok(())
}

impl Journal {
    pub(super) fn begin_remote_epoch(&mut self, epoch: u64, high_sequence: u64) -> Result<()> {
        let epoch = i64::try_from(epoch).map_err(|_| locate_error!(problem(OutboxProblem::Integrity)))?;
        let high_sequence =
            i64::try_from(high_sequence).map_err(|_| locate_error!(problem(OutboxProblem::Integrity)))?;
        let tx = self
            .conn
            .transaction()
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        let (previous_epoch, previous_sequence): (i64, i64) = tx
            .query_row("SELECT owner_epoch,sequence FROM metadata", [], |row| Ok((row.get(0)?, row.get(1)?)))
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        if epoch <= previous_epoch || high_sequence == i64::MAX {
            return Err(locate_error!(DeliveryProblem::Fenced.error()));
        }
        tx.execute(
            "UPDATE metadata SET owner_epoch=?1,sequence=?2,original_history_complete=CASE WHEN ?3=0 AND diagnostic_gc_generation=0 AND sequence=0 THEN 1 ELSE original_history_complete END",
            params![epoch, high_sequence.max(previous_sequence), high_sequence],
        )
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        tx.commit().map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))
    }
    #[cfg(test)]
    pub(super) fn create(path: &Path, id: &str, limits: OutboxLimits) -> Result<Self> {
        Self::create_with_extensions(path, id, limits, &[], super::extensions::zero_metadata_bytes)
    }

    pub(crate) fn create_with_extensions(
        path: &Path,
        id: &str,
        limits: OutboxLimits,
        extra_schemas: &[&str],
        extension_metadata_bytes: super::extensions::MetadataBytesFn,
    ) -> Result<Self> {
        durable_fs::create_file(path)
            .map_err(|io| io_failure_at(locate_error!(storage()), &io, path))?
            .sync_all()
            .map_err(|io| io_failure(locate_error!(storage()), &io))?;
        let mut conn = open_writer(path)?;
        configure_connection(&conn)?;
        configure_owner(&conn)?;
        let tx =
            conn.transaction().map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        tx.pragma_update(None, "application_id", APPLICATION_ID)
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        tx.execute_batch(CORE_SCHEMA)
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        for schema in extra_schemas {
            tx.execute_batch(schema)
                .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        }
        tx.execute("INSERT INTO metadata VALUES(?1,?2,0,0,0,0,0)", params![id, encode(&limits)?])
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        tx.pragma_update(None, "user_version", JOURNAL_VERSION)
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        tx.commit().map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        let directory = path.parent().ok_or_else(|| locate_error!(problem(OutboxProblem::Storage)))?;
        durable_fs::sync_directory(directory).map_err(|io| io_failure_at(locate_error!(storage()), &io, directory))?;
        Ok(Self { conn, id: id.into(), limits, extension_metadata_bytes, _inspection_lock: None })
    }
    pub(crate) fn with_conn<T>(&self, f: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        f(&self.conn)
    }
    pub(crate) fn with_conn_mut<T>(&mut self, f: impl FnOnce(&mut Connection) -> Result<T>) -> Result<T> {
        f(&mut self.conn)
    }
    pub(crate) fn with_tx<T>(&mut self, f: impl FnOnce(&Transaction<'_>) -> Result<T>) -> Result<T> {
        let tx = self
            .conn
            .transaction()
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        let value = f(&tx)?;
        tx.commit().map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        Ok(value)
    }
    #[cfg(test)]
    pub(crate) fn test_conn(&self) -> &Connection {
        &self.conn
    }
    #[cfg(test)]
    pub(crate) fn test_conn_mut(&mut self) -> &mut Connection {
        &mut self.conn
    }
    pub(super) fn mark_local_history_complete(&self) -> Result<()> {
        self.conn
            .execute("UPDATE metadata SET original_history_complete=1", [])
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        Ok(())
    }
    pub(super) fn release_terminal_focus(tx: &Transaction<'_>, id: &str) -> Result<()> {
        tx.execute("DELETE FROM diagnostic_pins WHERE owner=?1 AND NOT EXISTS(SELECT 1 FROM captures WHERE observation_id=?2 AND source_work IN(?3,?4))",params![format!("focus:{id}"),id,encode(&SourceWorkState::Active)?,encode(&SourceWorkState::Unconfirmed)?]).map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        Ok(())
    }
    pub(super) fn open(path: &Path, id: &str, owner: bool) -> Result<Self> {
        Self::open_with_metadata(path, id, owner, super::extensions::zero_metadata_bytes)
    }

    pub(crate) fn open_with_metadata(
        path: &Path,
        id: &str,
        owner: bool,
        extension_metadata_bytes: super::extensions::MetadataBytesFn,
    ) -> Result<Self> {
        let inspection_lock = if owner { None } else { crate::journal_open::inspection_lock(path) };
        Self::open_with_inspection(path, id, owner, inspection_lock, false, extension_metadata_bytes)
    }

    /// Scoped denials must not acquire the outbox's owner or inspection lock.
    pub(super) fn open_scoped(path: &Path, id: &str) -> Result<Self> {
        Self::open_with_inspection(path, id, false, None, true, super::extensions::zero_metadata_bytes)
    }

    fn open_with_inspection(
        path: &Path,
        id: &str,
        owner: bool,
        inspection_lock: Option<std::fs::File>,
        scoped: bool,
        extension_metadata_bytes: super::extensions::MetadataBytesFn,
    ) -> Result<Self> {
        let preflight = crate::journal_open::read_only(path, owner || inspection_lock.is_some(), storage)?;
        if scoped {
            preflight
                .busy_timeout(std::time::Duration::ZERO)
                .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        }
        let version: i64 = preflight
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        let app: i64 = preflight
            .pragma_query_value(None, "application_id", |row| row.get(0))
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        if version != JOURNAL_VERSION || app != APPLICATION_ID {
            let error = problem(OutboxProblem::UnsupportedFormat)
                .with_message(culprit_model::t!("outbox.journal.unsupported_format"));
            return Err(locate_error!(error, "outbox.journal.format_supported"));
        }
        let conn = if owner {
            drop(preflight);
            open_writer(path)?
        } else {
            preflight
        };
        if !scoped {
            configure_connection(&conn)?;
        }
        let identities: u32 = conn
            .query_row("SELECT count(*) FROM metadata", [], |row| row.get(0))
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        if identities != 1 {
            return Err(locate_error!(problem(OutboxProblem::Integrity)));
        }
        let (actual, limits): (String, String) = conn
            .query_row("SELECT id,limits_json FROM metadata", [], |row| Ok((row.get(0)?, row.get(1)?)))
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        if actual != id {
            return Err(locate_error!(problem(OutboxProblem::Integrity)));
        }
        let limits: OutboxLimits = decode(&limits)?;
        validate_limits(&limits)?;
        if owner {
            configure_owner(&conn)?;
        }
        Ok(Self { conn, id: id.into(), limits, extension_metadata_bytes, _inspection_lock: inspection_lock })
    }
    pub(super) fn prepare_reservation(
        &mut self,
        request: &CollectionRequest,
    ) -> Result<(Transaction<'_>, ReservationSpace)> {
        let request_json = encode_request(request)?;
        let request_bytes = request_json.len() as u64;
        let charge = reservation_charge(request, request_bytes)?;
        let extension_metadata_bytes = self.extension_metadata_bytes;
        let tx = self
            .conn
            .transaction()
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        let (count, used) = capture_usage(&tx)?;
        let diagnostic_bytes = metadata_bytes_with(&tx, extension_metadata_bytes)?;
        let used = used.checked_add(diagnostic_bytes).ok_or_else(|| locate_error!(problem(OutboxProblem::Capacity)))?;
        let debts: u32 = tx
            .query_row(
                "SELECT count(*) FROM captures WHERE source_work IN (?1,?2)",
                params![encode(&SourceWorkState::Active)?, encode(&SourceWorkState::Unconfirmed)?],
                |row| row.get(0),
            )
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        if debts > 0 && !request.collection().is_local_output() {
            return Err(locate_error!(problem(OutboxProblem::SourceUnconfirmed)));
        }
        let pending: u32 = tx
            .query_row(
                "SELECT count(*) FROM captures WHERE state=?1",
                [encode(&OutboxCaptureState::Capturing)?],
                |row| row.get(0),
            )
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        if pending > 0 {
            return Err(locate_error!(problem(OutboxProblem::RecoveryRequired)));
        }
        if count >= self.limits.max_captures
            || used.checked_add(charge).is_none_or(|bytes| bytes > self.limits.max_bytes)
        {
            return Err(locate_error!(problem(OutboxProblem::Capacity)));
        }
        Ok((tx, ReservationSpace { request_json, request_bytes, charge, count, used }))
    }

    pub(super) fn allocate(
        tx: &Transaction<'_>,
        outbox_id: &str,
        connection: &str,
        request: &CollectionRequest,
        owner_epoch: Option<i64>,
        space: ReservationSpace,
        binding: Option<&CaptureBinding>,
    ) -> Result<(Capture, i64)> {
        let ReservationSpace { request_json, request_bytes, charge, .. } = space;
        let (epoch, sequence): (i64, i64) = tx
            .query_row("SELECT owner_epoch,sequence FROM metadata", [], |row| Ok((row.get(0)?, row.get(1)?)))
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        let (epoch, sequence) = match owner_epoch {
            Some(owner) if owner == epoch => {
                (epoch, sequence.checked_add(1).ok_or_else(|| locate_error!(problem(OutboxProblem::Integrity)))?)
            }
            Some(_) => return Err(locate_error!(problem(OutboxProblem::Integrity))),
            None => (epoch.checked_add(1).ok_or_else(|| locate_error!(problem(OutboxProblem::Integrity)))?, 1),
        };
        if epoch <= 0 || sequence <= 0 {
            return Err(locate_error!(problem(OutboxProblem::Integrity)));
        }
        let identity = CaptureIdentity {
            observation_id: durable_fs::random_id()?,
            revision: Some(CaptureRevision {
                outbox_id: outbox_id.into(),
                owner_epoch: epoch.to_string(),
                sequence: sequence.to_string(),
            }),
        };
        tx.execute("UPDATE metadata SET owner_epoch=?1,sequence=?2", params![epoch, sequence])
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        let source_work = if request.collection().is_local_output() {
            SourceWorkState::Quiescent
        } else {
            SourceWorkState::NotStarted
        };
        tx.execute("INSERT INTO captures(observation_id,epoch,sequence,connection,request_json,state,source_work,charged_bytes,collection,saved_id,saved_generation)
          VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",params![identity.observation_id,epoch,sequence,connection,request_json,
            encode(&OutboxCaptureState::Capturing)?,encode(&source_work)?,bytes_to_sql(charge)?,encode(&request.collection())?,binding.map(|r| r.id.as_str()),binding.and_then(|r| r.generation.as_deref())]).map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        Ok((
            Capture {
                binding: binding.cloned(),
                identity,
                connection: connection.into(),
                request: request.clone(),
                state: OutboxCaptureState::Capturing,
                source_work,
                charged_bytes: charge,
                problem: None,
                quarantine_rule: None,
                request_bytes,
            },
            epoch,
        ))
    }
    pub(super) fn set_connection_enrollment(tx: &Transaction<'_>, id: &str, encoded: &str) -> Result<()> {
        tx.execute("UPDATE captures SET connection_pending_json=?1 WHERE observation_id=?2", params![encoded, id])
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        Ok(())
    }

    pub(super) fn capture_owner(&self, observation_id: &str, id: &str, revision: Option<&str>) -> Result<()> {
        let matches: bool = self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM captures WHERE observation_id=?1 AND saved_id=?2 AND (?3 IS NULL OR saved_generation=?3))",
            params![observation_id, id, revision],
            |row| row.get(0),
        ).map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        if !matches {
            return Err(locate_error!(problem(OutboxProblem::MissingCapture)));
        }
        Ok(())
    }

    pub(super) const MAX_SCOPED_OBSERVATION_IDS: usize = 10_000;

    pub(super) fn scoped_observation_ids(&self, id: &str, revision: &str) -> Result<Vec<String>> {
        self.scoped_observation_ids_limited(id, revision, Self::MAX_SCOPED_OBSERVATION_IDS)
    }

    pub(super) fn scoped_observation_ids_limited(
        &self,
        id: &str,
        revision: &str,
        limit: usize,
    ) -> Result<Vec<String>> {
        let cap = i64::try_from(limit).unwrap_or(i64::MAX);
        let mut stmt = self
            .conn
            .prepare(
                "SELECT observation_id FROM captures WHERE saved_id=?1 AND saved_generation=?2 ORDER BY epoch DESC, sequence DESC LIMIT ?3",
            )
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        let mut rows = stmt
            .query(params![id, revision, cap])
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        let mut ids = Vec::new();
        while let Some(row) = rows
            .next()
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?
        {
            ids.push(
                row.get::<_, String>(0)
                    .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?,
            );
        }
        Ok(ids)
    }

    pub(crate) fn capture(&self, id: &str) -> Result<Capture> {
        if !valid_id(id) {
            return Err(locate_error!(problem(OutboxProblem::MissingCapture)));
        }
        let mut stmt=self.conn.prepare("SELECT epoch,sequence,connection,request_json,state,source_work,charged_bytes,problem,quarantine_rule,saved_id,saved_generation FROM captures WHERE observation_id=?1").map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        let mut rows =
            stmt.query([id]).map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        let row = rows
            .next()
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?
            .ok_or_else(|| locate_error!(problem(OutboxProblem::MissingCapture)))?;
        self.row_capture(id, row)
    }
    fn row_capture(&self, id: &str, row: &rusqlite::Row<'_>) -> Result<Capture> {
        let epoch: i64 =
            row.get(0).map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        let sequence: i64 =
            row.get(1).map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        if epoch <= 0 || sequence <= 0 {
            return Err(locate_error!(problem(OutboxProblem::Integrity)));
        }
        let request_json: String =
            row.get(3).map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        if request_json.len() > MAX_REQUEST_BYTES {
            return Err(locate_error!(problem(OutboxProblem::Integrity)));
        }
        let state = decode(
            &row.get::<_, String>(4)
                .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?,
        )?;
        let quarantine_rule = if state == OutboxCaptureState::Quarantined {
            quarantine::read_rule(
                row.get_ref(8).map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?,
            )
        } else {
            None
        };
        let saved_id: Option<String> =
            row.get(9).map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        let saved_generation: Option<String> =
            row.get(10).map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        let binding = saved_id.map(|id| CaptureBinding { id, generation: saved_generation });
        Ok(Capture {
            binding,
            identity: CaptureIdentity {
                observation_id: id.into(),
                revision: Some(CaptureRevision {
                    outbox_id: self.id.clone(),
                    owner_epoch: epoch.to_string(),
                    sequence: sequence.to_string(),
                }),
            },
            connection: row
                .get(2)
                .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?,
            request: decode(&request_json)?,
            state,
            quarantine_rule,
            source_work: decode(
                &row.get::<_, String>(5)
                    .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?,
            )?,
            charged_bytes: bytes_from_sql(
                row.get(6).map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?,
            )?,
            problem: row
                .get::<_, Option<String>>(7)
                .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?
                .map(|text| decode(&text))
                .transpose()?,
            request_bytes: request_json.len() as u64,
        })
    }
    pub(crate) fn source_work(&mut self, capture: &Capture, state: SourceWorkState) -> Result<()> {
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
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        if updated != 1 {
            return Err(locate_error!(problem(OutboxProblem::Integrity)));
        }
        Ok(())
    }
    pub(super) fn prepare_commit<'a>(
        &'a mut self,
        capture: &Capture,
        validated: &ValidatedCapture,
    ) -> Result<(Transaction<'a>, Capture)> {
        let current = self.capture(&capture.identity.observation_id)?;
        if current.identity != capture.identity
            || current.binding != capture.binding
            || current.state != OutboxCaptureState::Capturing
            || current.source_work != SourceWorkState::Quiescent
        {
            return Err(locate_error!(problem(OutboxProblem::Integrity)));
        }
        let range = validated.range()?;
        let tx = self
            .conn
            .transaction()
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        for file in &validated.manifest.files {
            tx.execute(
                "INSERT INTO batches VALUES(?1,?2,?3,?4,?5,?6,?7)",
                params![
                    file.batch_id,
                    capture.identity.observation_id,
                    encode(&file.stream)?,
                    file.file,
                    file.sha256,
                    file.rows,
                    file.bytes
                ],
            )
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        }
        tx.execute(
            "UPDATE captures SET state=?1,charged_bytes=?2,manifest_sha=?3,range_json=?4 WHERE observation_id=?5",
            params![
                encode(&OutboxCaptureState::Ready)?,
                bytes_to_sql(current.charge_artifacts(validated.bytes)?)?,
                validated.manifest_sha,
                encode(&range)?,
                capture.identity.observation_id
            ],
        )
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        if validated.manifest.description.as_ref().is_some_and(CollectionDescription::is_partition_qualified) {
            tx.execute("INSERT INTO range_heads VALUES(?1,?2) ON CONFLICT(range_key) DO UPDATE SET observation_id=excluded.observation_id",
                params![range_key(&range)?,capture.identity.observation_id]).map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        }
        Ok((tx, current))
    }

    pub(super) fn check_commit_capacity(
        tx: &Transaction<'_>,
        max_bytes: u64,
        extension_metadata_bytes: super::extensions::MetadataBytesFn,
    ) -> Result<()> {
        if capture_bytes(tx)?
            .checked_add(metadata_bytes_with(tx, extension_metadata_bytes)?)
            .is_none_or(|bytes| bytes > max_bytes)
        {
            return Err(locate_error!(problem(OutboxProblem::Capacity)));
        }
        Ok(())
    }
    pub(crate) fn manifest_seal(&self, id: &str) -> Result<Option<String>> {
        self.conn
            .query_row("SELECT manifest_sha FROM captures WHERE observation_id=?1", [id], |row| row.get(0))
            .map_err(|journal_error| {
                journal_failure(locate_error!(storage(), "outbox.receipt.manifest_digest_read"), &journal_error)
            })
    }
    pub(super) fn check_receipt(&self, capture: &Capture, validated: &ValidatedCapture) -> Result<()> {
        let stored = self.manifest_seal(&capture.identity.observation_id)?;
        require_manifest_digest(stored.as_deref(), &validated.manifest_sha)?;
        let mut stmt = self
            .conn
            .prepare("SELECT batch_id,stream,file,sha,rows,bytes FROM batches WHERE observation_id=?1 ORDER BY stream")
            .map_err(|journal_error| {
                journal_failure(locate_error!(storage(), "outbox.receipt.batches_prepare"), &journal_error)
            })?;
        let mut rows = stmt.query([&capture.identity.observation_id]).map_err(|journal_error| {
            journal_failure(locate_error!(storage(), "outbox.receipt.batches_query"), &journal_error)
        })?;
        let mut count = 0;
        while let Some(row) = rows.next().map_err(|journal_error| {
            journal_failure(locate_error!(storage(), "outbox.receipt.batch_next"), &journal_error)
        })? {
            count += 1;
            let batch: String = row.get(0).map_err(|journal_error| {
                journal_failure(locate_error!(storage(), "outbox.receipt.batch_id_read"), &journal_error)
            })?;
            let expected = validated
                .manifest
                .files
                .iter()
                .find(|file| file.batch_id == batch)
                .ok_or_else(|| locate_error!(problem(OutboxProblem::Integrity), "outbox.receipt.batch_exists"))?;
            if row.get::<_, String>(1).map_err(|journal_error| {
                journal_failure(locate_error!(storage(), "outbox.receipt.stream_read"), &journal_error)
            })? != encode(&expected.stream)?
                || row.get::<_, String>(2).map_err(|journal_error| {
                    journal_failure(locate_error!(storage(), "outbox.receipt.file_read"), &journal_error)
                })? != expected.file
                || row.get::<_, String>(3).map_err(|journal_error| {
                    journal_failure(locate_error!(storage(), "outbox.receipt.digest_read"), &journal_error)
                })? != expected.sha256.clone().unwrap_or_default()
                || row.get::<_, u32>(4).map_err(|journal_error| {
                    journal_failure(locate_error!(storage(), "outbox.receipt.rows_read"), &journal_error)
                })? != expected.rows
                || row.get::<_, u32>(5).map_err(|journal_error| {
                    journal_failure(locate_error!(storage(), "outbox.receipt.bytes_read"), &journal_error)
                })? != expected.bytes
            {
                return Err(locate_error!(problem(OutboxProblem::Integrity), "outbox.receipt.batch_matches_manifest"));
            }
        }
        if count != validated.manifest.files.len() {
            return Err(locate_error!(problem(OutboxProblem::Integrity), "outbox.receipt.batch_count_matches"));
        }
        Ok(())
    }
    pub(super) fn prepare_terminal(
        &mut self,
        capture: &Capture,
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
        let tx = self
            .conn
            .transaction()
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        if terminal_manifest_sha.is_some() {
            let sealed: Option<String> = tx
                .query_row(
                    "SELECT manifest_sha FROM captures WHERE observation_id=?1",
                    [&capture.identity.observation_id],
                    |row| row.get(0),
                )
                .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
            if sealed.is_some() {
                return Err(locate_error!(problem(OutboxProblem::Integrity)));
            }
        }
        tx.execute("DELETE FROM range_heads WHERE observation_id=?1", [&capture.identity.observation_id])
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        tx.execute(
            "UPDATE captures SET state=?1,problem=?2,charged_bytes=?3,manifest_sha=coalesce(?5,manifest_sha),quarantine_rule=?6 WHERE observation_id=?4",
            params![
                encode(&state)?,
                reason.map(|reason| encode(&reason)).transpose()?,
                bytes_to_sql(bytes)?,
                capture.identity.observation_id,
                terminal_manifest_sha,
                rule.map(NamedRule::as_str)
            ],
        )
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        Ok(tx)
    }
    pub(super) fn acknowledge(&mut self, id: &str) -> Result<()> {
        let capture = self.capture(id)?;
        if capture.state == OutboxCaptureState::Capturing {
            return Err(locate_error!(problem(OutboxProblem::RecoveryRequired)));
        }
        if !matches!(capture.source_work, SourceWorkState::Active | SourceWorkState::Unconfirmed) {
            return Err(locate_error!(problem(OutboxProblem::Integrity)));
        }
        let tx = self
            .conn
            .transaction()
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        tx.execute(
            "UPDATE captures SET source_work=?1 WHERE observation_id=?2",
            params![encode(&SourceWorkState::Quiescent)?, id],
        )
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        Self::release_terminal_focus(&tx, id)?;
        tx.commit().map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        Ok(())
    }
    pub(crate) fn ids(&self) -> Result<BTreeSet<String>> {
        let mut stmt = self
            .conn
            .prepare("SELECT observation_id FROM captures LIMIT ?1")
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        let ids = stmt
            .query_map([self.limits.max_captures + 1], |row| row.get::<_, String>(0))
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?
            .collect::<rusqlite::Result<BTreeSet<_>>>()
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        if ids.len() > self.limits.max_captures as usize || ids.iter().any(|id| !valid_id(id)) {
            return Err(locate_error!(problem(OutboxProblem::Integrity)));
        }
        Ok(ids)
    }
    pub(crate) fn unfinished(&self) -> Result<Vec<Capture>> {
        let mut stmt = self
            .conn
            .prepare("SELECT observation_id FROM captures WHERE state=?1 LIMIT 2")
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        let ids = stmt
            .query_map([encode(&OutboxCaptureState::Capturing)?], |row| row.get::<_, String>(0))
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        if ids.len() > 1 {
            return Err(locate_error!(problem(OutboxProblem::Integrity)));
        }
        ids.iter().map(|id| self.capture(id)).collect()
    }
    pub(crate) fn debts(&self) -> Result<u32> {
        self.conn
            .query_row(
                "SELECT count(*) FROM captures WHERE source_work IN (?1,?2)",
                params![encode(&SourceWorkState::Active)?, encode(&SourceWorkState::Unconfirmed)?],
                |row| row.get(0),
            )
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))
    }
    pub(super) fn head(&self, key: &CapturedRange) -> Result<Option<CaptureIdentity>> {
        let id: Option<String> = self
            .conn
            .query_row("SELECT observation_id FROM range_heads WHERE range_key=?1", [range_key(key)?], |row| row.get(0))
            .optional()
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        id.map(|id| self.capture(&id).map(|capture| capture.identity)).transpose()
    }
    pub(super) fn saved_quarantines(&self) -> Result<OutboxQuarantines> {
        read_quarantines(&self.conn, quarantine::MAX_REPORTED_ENTRIES)
    }

    pub(crate) fn status(&self, limit: u32, cursor: Option<&str>) -> Result<OutboxStatus> {
        if !(1..=500).contains(&limit) || cursor.is_some_and(|cursor| cursor.len() > 128) {
            return Err(locate_error!(problem(OutboxProblem::InvalidLimits)));
        }
        let after = cursor.map(decode::<(i64, i64)>).transpose()?.unwrap_or((i64::MAX, i64::MAX));
        let tx = self
            .conn
            .unchecked_transaction()
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        let (captures, charged_bytes): (u32, i64) = tx
            .query_row("SELECT count(*),coalesce(sum(charged_bytes),0) FROM captures", [], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        let diagnostic_bytes = metadata_bytes_with(&tx, self.extension_metadata_bytes)?;
        let charged_bytes = bytes_from_sql(charged_bytes)?
            .checked_add(diagnostic_bytes)
            .ok_or_else(|| locate_error!(problem(OutboxProblem::Integrity)))?;
        let ready: u32 = tx
            .query_row("SELECT count(*) FROM captures WHERE state=?1", [encode(&OutboxCaptureState::Ready)?], |row| {
                row.get(0)
            })
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        let unfinished: u32 = tx
            .query_row(
                "SELECT count(*) FROM captures WHERE state=?1",
                [encode(&OutboxCaptureState::Capturing)?],
                |row| row.get(0),
            )
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        let mut stmt=tx.prepare("SELECT observation_id,epoch,sequence,connection,request_json,state,source_work,charged_bytes,problem FROM captures
            WHERE (epoch,sequence)<(?1,?2) ORDER BY epoch DESC,sequence DESC LIMIT ?3").map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        let mut rows = stmt
            .query(params![after.0, after.1, limit + 1])
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        let mut entries = Vec::new();
        let mut last = None;
        let mut has_more = false;
        while let Some(row) =
            rows.next().map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?
        {
            if entries.len() == limit as usize {
                has_more = true;
                break;
            }
            let id: String =
                row.get(0).map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
            let capture = self.capture(&id)?;
            last = Some((
                row.get::<_, i64>(1)
                    .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?,
                row.get::<_, i64>(2)
                    .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?,
            ));
            entries.push(OutboxEntry {
                capture: capture.identity,
                connection: capture.connection,
                request: capture.request,
                state: capture.state,
                source_work: capture.source_work,
                charged_bytes: capture.charged_bytes,
                problem: capture.problem,
                quarantine_rule: capture.quarantine_rule,
            });
        }
        Ok(OutboxStatus {
            outbox_id: self.id.clone(),
            limits: self.limits.clone(),
            captures,
            ready,
            quarantine_rules: read_quarantines(&tx, 0)?.quarantine_rules,
            source_debts: self.debts()?,
            unconfirmed_sources: tx
                .query_row(
                    "SELECT count(*) FROM captures WHERE source_work=?1",
                    [encode(&SourceWorkState::Unconfirmed)?],
                    |row| row.get(0),
                )
                .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?,
            unfinished,
            connection_controls_pending: tx
                .query_row("SELECT count(*) FROM captures WHERE connection_pending_json IS NOT NULL", [], |row| {
                    row.get(0)
                })
                .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?,
            charged_bytes,
            entries,
            next_cursor: if has_more { last.map(|cursor| encode(&cursor)).transpose()? } else { None },
        })
    }
}
fn reservation_charge(request: &CollectionRequest, request_bytes: u64) -> Result<u64> {
    u64::from(request.budget.total_bytes)
        .checked_add(CAPTURE_ALLOWANCE)
        .and_then(|bytes| bytes.checked_add(request_bytes))
        .ok_or_else(|| locate_error!(problem(OutboxProblem::Capacity)))
}

const JOURNAL_WAL_CONFIG: crate::journal_open::WalJournalConfig =
    crate::journal_open::WalJournalConfig::bounded(JOURNAL_PAGES, 2 * 1024 * 1024);

fn open_writer(path: &Path) -> Result<Connection> {
    crate::journal_open::open_writer(path, storage)
}
fn configure_connection(conn: &Connection) -> Result<()> {
    crate::journal_open::check_connection(
        conn,
        JOURNAL_WAL_CONFIG.max_pages,
        JOURNAL_WAL_CONFIG.busy_timeout,
        storage,
        || problem(OutboxProblem::Integrity),
    )
}
fn configure_owner(conn: &Connection) -> Result<()> {
    crate::journal_open::configure_wal(conn, JOURNAL_WAL_CONFIG, storage, || problem(OutboxProblem::Integrity))
}

pub(crate) fn encode(value: &impl serde::Serialize) -> Result<String> {
    serde_json::to_string(value).map_err(|_| locate_error!(problem(OutboxProblem::Integrity)))
}
fn encode_request(request: &CollectionRequest) -> Result<String> {
    let mut buffer = durable_fs::LimitedBuffer::new(MAX_REQUEST_BYTES);
    serde_json::to_writer(&mut buffer, request).map_err(|_| {
        locate_error!(problem(if buffer.exceeded() { OutboxProblem::Capacity } else { OutboxProblem::Integrity }))
    })?;
    String::from_utf8(buffer.into_bytes()).map_err(|_| locate_error!(problem(OutboxProblem::Integrity)))
}
pub(crate) fn decode<T: serde::de::DeserializeOwned>(text: &str) -> Result<T> {
    serde_json::from_str(text).map_err(|_| locate_error!(problem(OutboxProblem::Integrity)))
}
fn range_key(range: &CapturedRange) -> Result<String> {
    Ok(digest(encode(&(&range.scope_id, range.range.canonical()?))?.as_bytes()))
}
pub(crate) fn bytes_to_sql(bytes: u64) -> Result<i64> {
    bytes.try_into().map_err(|_| locate_error!(problem(OutboxProblem::Integrity)))
}
pub(crate) fn bytes_from_sql(bytes: i64) -> Result<u64> {
    bytes.try_into().map_err(|_| locate_error!(problem(OutboxProblem::Integrity)))
}

/// Every change to a native-group hint invalidates absence sampled before that transaction.
pub(crate) fn advance_original_history_generation(tx: &Transaction<'_>) -> Result<()> {
    let generation: i64 = tx
        .query_row("SELECT original_history_generation FROM metadata", [], |row| row.get(0))
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    let next = generation
        .checked_add(1)
        .filter(|_| generation >= 0)
        .ok_or_else(|| locate_error!(problem(OutboxProblem::Integrity)))?;
    tx.execute("UPDATE metadata SET original_history_generation=?1", [next])
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    Ok(())
}

pub(super) fn capture_usage(conn: &Connection) -> Result<(u32, u64)> {
    let (count, charged): (u32, i64) = conn
        .query_row("SELECT count(*),coalesce(sum(charged_bytes),0) FROM captures", [], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    Ok((count, bytes_from_sql(charged)?))
}

pub(crate) struct CaptureReceiptColumns {
    pub state: String,
    pub source_work: String,
    pub manifest_sha: Option<String>,
    pub range_json: Option<String>,
}

pub(crate) fn capture_receipt_columns(conn: &Connection, id: &str) -> Result<Option<CaptureReceiptColumns>> {
    conn.query_row(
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
    .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))
}

pub(crate) fn unsettled_capture_ids(conn: &Connection) -> Result<Vec<String>> {
    let mut statement = conn
        .prepare("SELECT observation_id FROM captures WHERE source_work IN(?1,?2)")
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    statement
        .query_map(params![encode(&SourceWorkState::Active)?, encode(&SourceWorkState::Unconfirmed)?], |row| row.get(0))
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))
}

pub(crate) fn capture_bytes(conn: &Connection) -> Result<u64> {
    let bytes = conn
        .query_row("SELECT coalesce(sum(charged_bytes),0) FROM captures", [], |row| row.get(0))
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    bytes_from_sql(bytes)
}

pub(crate) fn pin(tx: &Transaction<'_>, owner: &str, observation_id: &str) -> Result<()> {
    tx.execute("INSERT OR IGNORE INTO diagnostic_pins VALUES(?1,?2)", params![owner, observation_id])
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    Ok(())
}

pub(super) fn pin_focus(
    tx: &Transaction<'_>,
    capture: &str,
    prerequisites: impl IntoIterator<Item = String>,
) -> Result<()> {
    let owner = format!("focus:{capture}");
    for parent in prerequisites {
        tx.execute("INSERT INTO diagnostic_pins VALUES(?1,?2)", params![owner, parent])
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    }
    Ok(())
}

pub(crate) fn is_pinned(conn: &Connection, observation_id: &str) -> Result<bool> {
    conn.query_row("SELECT EXISTS(SELECT 1 FROM diagnostic_pins WHERE observation_id=?1)", [observation_id], |row| {
        row.get(0)
    })
    .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))
}

impl Journal {
    pub(super) fn settle_file_capture(tx: &Transaction<'_>, id: &str) -> Result<bool> {
        let updated = tx
            .execute(
                "UPDATE captures SET source_work=?1 WHERE observation_id=?2 AND state=?3 AND source_work=?4",
                params![
                    encode(&SourceWorkState::Quiescent)?,
                    id,
                    encode(&OutboxCaptureState::Capturing)?,
                    encode(&SourceWorkState::NotStarted)?
                ],
            )
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        Ok(updated == 1)
    }
}

pub(crate) fn metadata_bytes_with(
    conn: &Connection,
    extension_metadata_bytes: super::extensions::MetadataBytesFn,
) -> Result<u64> {
    let extension_bytes = extension_metadata_bytes(conn)?;
    file_feed_charged_bytes(conn)?
        .checked_add(Journal::connection_control_bytes(conn)?)
        .and_then(|bytes| bytes.checked_add(extension_bytes))
        .ok_or_else(|| locate_error!(problem(OutboxProblem::Capacity)))
}

pub(super) fn unpin_owner(tx: &Transaction<'_>, owner: &str) -> Result<()> {
    tx.execute("DELETE FROM diagnostic_pins WHERE owner=?1", [owner])
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    Ok(())
}

pub(super) fn unpin_pair(tx: &Transaction<'_>, owner: &str, observation_id: &str) -> Result<()> {
    tx.execute("DELETE FROM diagnostic_pins WHERE owner=?1 AND observation_id=?2", params![owner, observation_id])
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    Ok(())
}

impl Journal {
    pub(super) fn commit_reservation<T>(
        &mut self,
        request: &CollectionRequest,
        f: impl FnOnce(&CaptureTx<'_>, ReservationSpace, &str, &OutboxLimits) -> Result<T>,
    ) -> Result<T> {
        let outbox_id = self.id.clone();
        let limits = self.limits.clone();
        let (tx, space) = self.prepare_reservation(request)?;
        let capture_tx = CaptureTx(&tx);
        let value = f(&capture_tx, space, &outbox_id, &limits)?;
        tx.commit().map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        Ok(value)
    }

    pub(super) fn prepare_capture_commit<'a>(
        &'a mut self,
        capture: &Capture,
        validated: &ValidatedCapture,
        f: impl FnOnce(&CaptureTx<'_>, &Capture, super::extensions::MetadataBytesFn) -> Result<()>,
    ) -> Result<PreparedCommit<'a>> {
        let max_bytes = self.limits.max_bytes;
        let extension_metadata_bytes = self.extension_metadata_bytes;
        let (tx, current) = self.prepare_commit(capture, validated)?;
        let capture_tx = CaptureTx(&tx);
        f(&capture_tx, &current, extension_metadata_bytes)?;
        Self::check_commit_capacity(&tx, max_bytes, extension_metadata_bytes)?;
        Ok(PreparedCommit(tx))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn commit_terminal(
        &mut self,
        capture: &Capture,
        state: OutboxCaptureState,
        reason: Option<OutboxProblem>,
        bytes: u64,
        terminal_manifest_sha: Option<&str>,
        rule: Option<&NamedRule>,
        f: impl FnOnce(&CaptureTx<'_>) -> Result<()>,
    ) -> Result<()> {
        let tx = self.prepare_terminal(capture, state, reason, bytes, terminal_manifest_sha, rule)?;
        let capture_tx = CaptureTx(&tx);
        f(&capture_tx)?;
        if matches!(
            state,
            OutboxCaptureState::Incomplete | OutboxCaptureState::Interrupted | OutboxCaptureState::Quarantined
        ) {
            Self::release_terminal_focus(&tx, &capture.identity.observation_id)?;
            abandon_file_feed(&tx, &capture.identity.observation_id)?;
        }
        tx.commit().map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))
    }

    pub(super) fn commit_archive<T>(
        &mut self,
        id: &str,
        range: &str,
        digest: &str,
        f: impl FnOnce(&CaptureTx<'_>) -> Result<T>,
    ) -> Result<T> {
        let tx = self
            .conn
            .transaction()
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        Self::record_archive(&tx, id, range, digest)?;
        unpin_owner(&tx, &format!("derived:{id}"))?;
        let capture_tx = CaptureTx(&tx);
        let value = f(&capture_tx)?;
        tx.commit().map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        Ok(value)
    }

    pub(super) fn commit_begin_eviction(
        &mut self,
        id: &str,
        range: &str,
        digest: &str,
        on_evicting: impl FnOnce(&Transaction<'_>) -> Result<()>,
    ) -> Result<()> {
        let tx = self
            .conn
            .transaction()
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        Self::begin_eviction(&tx, id, range, digest)?;
        on_evicting(&tx)?;
        tx.commit().map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))
    }

    pub(super) fn commit_remove_capture(
        &mut self,
        id: &str,
        on_before: impl FnOnce(&Transaction<'_>) -> Result<()>,
        on_after: impl FnOnce(&Transaction<'_>) -> Result<()>,
    ) -> Result<()> {
        let tx = self
            .conn
            .transaction()
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        on_before(&tx)?;
        Self::remove_evicted(&tx, id)?;
        on_after(&tx)?;
        tx.commit().map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))
    }

    // --- Archive and eviction capture-table mutations ---
    pub(super) fn next_archive(&self) -> Result<Option<String>> {
        self.conn
            .query_row(
                "SELECT observation_id FROM captures WHERE state=?1 AND archive_range IS NULL ORDER BY epoch,sequence LIMIT 1",
                [encode(&OutboxCaptureState::Ready)?],
                |row| row.get(0),
            )
            .optional()
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))
    }

    pub(super) fn archive_range(&self, id: &str) -> Result<Option<String>> {
        self.conn
            .query_row("SELECT archive_range FROM captures WHERE observation_id=?1", [id], |row| {
                row.get::<_, Option<String>>(0)
            })
            .optional()
            .map(|row| row.flatten())
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))
    }

    fn record_archive(tx: &Transaction<'_>, id: &str, range: &str, digest: &str) -> Result<()> {
        tx.execute(
            "UPDATE captures SET archive_range=?1,archive_digest=?2 WHERE observation_id=?3 AND state=?4",
            params![range, digest, id, encode(&OutboxCaptureState::Ready)?],
        )
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        Ok(())
    }

    fn begin_eviction(tx: &Transaction<'_>, id: &str, range: &str, digest: &str) -> Result<()> {
        let changed = tx
            .execute(
                "UPDATE captures SET state=?1 WHERE observation_id=?2 AND state=?3",
                params![encode(&OutboxCaptureState::Evicting)?, id, encode(&OutboxCaptureState::Ready)?],
            )
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        if changed != 1 {
            return Err(locate_error!(problem(OutboxProblem::Integrity)));
        }
        tx.execute(
            "UPDATE captures SET archive_range=?1,archive_digest=?2 WHERE observation_id=?3",
            params![range, digest, id],
        )
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        Ok(())
    }

    pub(super) fn evicting(&self) -> Result<Vec<String>> {
        let mut query = self
            .conn
            .prepare("SELECT observation_id FROM captures WHERE state=?1 LIMIT 2")
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        query
            .query_map([encode(&OutboxCaptureState::Evicting)?], |row| row.get::<_, String>(0))
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))
    }

    fn remove_evicted(tx: &Transaction<'_>, id: &str) -> Result<()> {
        tx.execute("DELETE FROM range_heads WHERE observation_id=?1", [id])
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        tx.execute("DELETE FROM batches WHERE observation_id=?1", [id])
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        let changed = tx
            .execute(
                "DELETE FROM captures WHERE observation_id=?1 AND state=?2",
                params![id, encode(&OutboxCaptureState::Evicting)?],
            )
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        if changed != 1 {
            return Err(locate_error!(problem(OutboxProblem::Integrity)));
        }
        Ok(())
    }

    // --- Discard intent mutations ---
    pub(super) fn pending_discard(&self) -> Result<Option<String>> {
        self.conn
            .query_row("SELECT observation_id FROM capture_discard WHERE slot=1", [], |row| row.get(0))
            .optional()
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))
    }

    pub(super) fn check_discard(&self, id: &str) -> Result<()> {
        let capture = self.capture(id)?;
        if matches!(capture.source_work, SourceWorkState::Active | SourceWorkState::Unconfirmed) {
            return Err(locate_error!(problem(OutboxProblem::SourceUnconfirmed)));
        }
        let referenced: bool = self
            .conn
            .query_row(
                "SELECT archive_range IS NOT NULL OR archive_digest IS NOT NULL
                 OR connection_pending_json IS NOT NULL OR connection_result_json IS NOT NULL
                 OR EXISTS(SELECT 1 FROM batches WHERE observation_id=?1)
                 OR EXISTS(SELECT 1 FROM range_heads WHERE observation_id=?1)
                 OR EXISTS(SELECT 1 FROM diagnostic_pins WHERE observation_id=?1)
             FROM captures WHERE observation_id=?1",
                [id],
                |row| row.get(0),
            )
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        if !matches!(capture.state, OutboxCaptureState::Incomplete | OutboxCaptureState::Interrupted)
            || capture.request.collection().is_local_output()
            || referenced
        {
            return Err(locate_error!(
                problem(OutboxProblem::Integrity),
                "outbox.discard.unpublished_terminal_capture"
            ));
        }
        Ok(())
    }

    pub(super) fn record_discard(&mut self, id: &str) -> Result<()> {
        self.conn
            .execute("INSERT INTO capture_discard(slot,observation_id) VALUES(1,?1)", [id])
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        Ok(())
    }

    pub(super) fn complete_discard(&mut self, id: &str) -> Result<()> {
        let tx = self
            .conn
            .transaction()
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        let recorded = tx
            .execute("DELETE FROM capture_discard WHERE slot=1 AND observation_id=?1", [id])
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        if recorded != 1 {
            return Err(locate_error!(problem(OutboxProblem::Integrity)));
        }
        let removed = tx
            .execute("DELETE FROM captures WHERE observation_id=?1", [id])
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        if removed != 1 {
            return Err(locate_error!(problem(OutboxProblem::Integrity)));
        }
        tx.commit().map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))
    }

    // --- Connection-control capture-table access ---
    pub(super) fn pending_connection_control(&self, id: &str) -> Result<Option<String>> {
        Self::pending_connection_control_in(&self.conn, id)
    }

    pub(super) fn pending_connection_control_tx(tx: &CaptureTx<'_>, id: &str) -> Result<Option<String>> {
        Self::pending_connection_control_in(tx.0, id)
    }

    fn pending_connection_control_in(conn: &Connection, id: &str) -> Result<Option<String>> {
        conn.query_row("SELECT connection_pending_json FROM captures WHERE observation_id=?1", [id], |row| row.get(0))
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))
    }

    pub(super) fn save_pending_connection_control(&self, id: &str, encoded: &str) -> Result<()> {
        Self::save_pending_connection_control_in(&self.conn, id, encoded)
    }

    pub(super) fn save_pending_connection_control_tx(tx: &CaptureTx<'_>, id: &str, encoded: &str) -> Result<()> {
        Self::save_pending_connection_control_in(tx.0, id, encoded)
    }

    fn save_pending_connection_control_in(conn: &Connection, id: &str, encoded: &str) -> Result<()> {
        if conn
            .execute(
                "UPDATE captures SET connection_pending_json=?1 WHERE observation_id=?2 AND connection_result_json IS NULL AND connection_pending_json IS NOT NULL",
                params![encoded, id],
            )
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?
            != 1
        {
            return Err(locate_error!(culprit_model::error_detail::DeliveryProblem::Conflict.error()));
        }
        Ok(())
    }

    pub(super) fn mark_empty_connection_original(tx: &CaptureTx<'_>, id: &str) -> Result<()> {
        tx.0.execute("UPDATE captures SET connection_empty_original=1 WHERE observation_id=?1", [id])
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        Ok(())
    }

    pub(super) fn pending_connection_controls(tx: &CaptureTx<'_>) -> Result<u32> {
        tx.0.query_row("SELECT count(*) FROM captures WHERE connection_pending_json IS NOT NULL", [], |row| row.get(0))
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))
    }

    #[cfg(test)]
    pub(super) fn connection_control_charged_bytes(&self) -> Result<u64> {
        Self::connection_control_bytes(&self.conn)
    }

    fn connection_control_bytes(conn: &Connection) -> Result<u64> {
        let bytes: i64 = conn
            .query_row(
                "SELECT coalesce(sum(length(CAST(coalesce(connection_pending_json,'') AS BLOB))+length(CAST(coalesce(connection_result_json,'') AS BLOB))),0) FROM captures",
                [],
                |row| row.get(0),
            )
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        bytes_from_sql(bytes)
    }

    pub(super) fn next_connection_control(&self) -> Result<Option<String>> {
        self.conn
            .query_row(
                "SELECT observation_id FROM captures WHERE connection_pending_json IS NOT NULL AND state<>?1 ORDER BY epoch,sequence LIMIT 1",
                [encode(&OutboxCaptureState::Capturing)?],
                |row| row.get(0),
            )
            .optional()
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))
    }

    pub(super) fn commit_retry_connection_control(
        &mut self,
        id: &str,
        state: OutboxCaptureState,
        previous_charged: u64,
        charge: u64,
    ) -> Result<()> {
        let extension_metadata_bytes = self.extension_metadata_bytes;
        let max_captures = self.limits.max_captures;
        let max_bytes = self.limits.max_bytes;
        let tx = self
            .conn
            .transaction()
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        let (count, used) = capture_usage(&tx)?;
        let metadata = metadata_bytes_with(&tx, extension_metadata_bytes)?;
        let used = used
            .checked_sub(previous_charged)
            .and_then(|bytes| bytes.checked_add(charge))
            .and_then(|bytes| bytes.checked_add(metadata))
            .ok_or_else(|| locate_error!(problem(OutboxProblem::Integrity)))?;
        if count > max_captures || used > max_bytes {
            return Err(locate_error!(problem(OutboxProblem::Capacity)));
        }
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
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?
            != 1
        {
            return Err(locate_error!(culprit_model::error_detail::DeliveryProblem::Conflict.error()));
        }
        tx.commit().map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))
    }

    pub(super) fn complete_connection_control(tx: &CaptureTx<'_>, id: &str, encoded: &str) -> Result<()> {
        if tx
            .0
            .execute(
                "UPDATE captures SET connection_result_json=?1,connection_pending_json=NULL WHERE observation_id=?2 AND connection_pending_json IS NOT NULL AND connection_result_json IS NULL",
                params![encoded, id],
            )
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?
            != 1
        {
            return Err(locate_error!(culprit_model::error_detail::DeliveryProblem::Conflict.error()));
        }
        unpin_pair(tx.0, &format!("connection-control:{id}"), id)
    }

    pub(super) fn pin_connection_control(tx: &CaptureTx<'_>, id: &str) -> Result<()> {
        let owner = format!("connection-control:{id}");
        tx.0.execute("INSERT INTO diagnostic_pins VALUES(?1,?2)", params![owner, id])
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        Ok(())
    }

    pub(super) fn connection_control_state(
        tx: &CaptureTx<'_>,
        id: &str,
    ) -> Result<Option<(Option<String>, String, String)>> {
        tx.0.query_row(
            "SELECT connection_result_json,state,source_work FROM captures WHERE observation_id=?1",
            [id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))
    }

    pub(super) fn save_connection_control_receipt(tx: &CaptureTx<'_>, id: &str, encoded: &str) -> Result<()> {
        tx.0.execute("UPDATE captures SET connection_result_json=?1 WHERE observation_id=?2", params![encoded, id])
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        Ok(())
    }

    pub(super) fn is_frozen_empty_original(&self, id: &str) -> Result<bool> {
        Self::is_frozen_empty_original_in(&self.conn, id)
    }

    pub(super) fn is_frozen_empty_original_tx(tx: &CaptureTx<'_>, id: &str) -> Result<bool> {
        Self::is_frozen_empty_original_in(tx.0, id)
    }

    fn is_frozen_empty_original_in(conn: &Connection, id: &str) -> Result<bool> {
        conn.query_row("SELECT connection_empty_original FROM captures WHERE observation_id=?1", [id], |row| row.get(0))
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))
    }

    pub(super) fn retire_empty_connection_original(
        tx: &CaptureTx<'_>,
        id: &str,
        state: OutboxCaptureState,
    ) -> Result<()> {
        tx.0.execute(
            "UPDATE captures SET state=?1 WHERE observation_id=?2 AND state=?3",
            params![encode(&OutboxCaptureState::Evicting)?, id, encode(&state)?],
        )
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        Ok(())
    }

    pub(super) fn empty_connection_original_receipt(&self, id: &str) -> Result<(bool, Option<String>)> {
        self.conn
            .query_row(
                "SELECT connection_empty_original,connection_result_json FROM captures WHERE observation_id=?1",
                [id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))
    }

    pub(super) fn is_capture_pinned(&self, observation_id: &str) -> Result<bool> {
        is_pinned(&self.conn, observation_id)
    }

    pub(super) fn is_capture_pinned_tx(tx: &CaptureTx<'_>, observation_id: &str) -> Result<bool> {
        is_pinned(tx.0, observation_id)
    }

    // --- File-feed head mutations ---
    pub(super) fn file_feed_position(&self, feed_id: &str) -> Result<Option<FileFeedPosition>> {
        file_feed_position_in(&self.conn, feed_id)
    }

    pub(super) fn restore_file_feed_position(&mut self, id: &str, archived: FileFeedPosition) -> Result<()> {
        let extension_metadata_bytes = self.extension_metadata_bytes;
        let max_bytes = self.limits.max_bytes;
        let tx = self
            .conn
            .transaction()
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        if let Some(local) = file_feed_position_in(&tx, id)? {
            if local.segment > archived.segment
                || local.segment == archived.segment
                    && local.file_id == archived.file_id
                    && (local.offset > archived.offset && !archived.sealed
                        || local.offset == archived.offset
                            && local.anchor == archived.anchor
                            && (!archived.sealed || local.sealed))
            {
                return Ok(());
            }
            // A divergent, nonempty volume needs reconciliation. Its pending originals still own their offsets.
            return Err(locate_error!(DeliveryProblem::Conflict.error()));
        }
        tx.execute("INSERT INTO file_feed_heads(feed_id,position) VALUES(?1,?2)", params![id, encode(&archived)?])
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        if capture_bytes(&tx)?
            .checked_add(metadata_bytes_with(&tx, extension_metadata_bytes)?)
            .is_none_or(|bytes| bytes > max_bytes)
        {
            return Err(locate_error!(DeliveryProblem::Capacity.error()));
        }
        tx.commit().map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))
    }

    pub(super) fn reserve_file_feed_capture(
        &mut self,
        feed_id: &str,
        expected_previous: Option<&FileFeedPosition>,
        observation_id: &str,
    ) -> Result<()> {
        let tx = self
            .conn
            .transaction()
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        if file_feed_position_in(&tx, feed_id)?.as_ref() != expected_previous {
            return Err(locate_error!(CollectionStop::SourceChanged.error()));
        }
        let registered = tx
            .execute(
                "INSERT INTO file_feed_heads(feed_id,pending_capture) VALUES(?1,?2)
                 ON CONFLICT(feed_id) DO UPDATE SET pending_capture=excluded.pending_capture WHERE pending_capture IS NULL",
                params![feed_id, observation_id],
            )
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        if registered != 1 {
            return Err(locate_error!(DeliveryProblem::Conflict.error()));
        }
        // All file handles were closed by the reader before the page reached this worker.
        if !Self::settle_file_capture(&tx, observation_id)? {
            return Err(locate_error!(DeliveryProblem::Conflict.error()));
        }
        tx.commit().map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))
    }

    pub(super) fn accept_file_feed(tx: &CaptureTx<'_>, manifest: &CollectionManifest) -> Result<()> {
        accept_file_feed_in(tx.0, manifest)
    }
}

fn file_feed_position_in(conn: &Connection, feed_id: &str) -> Result<Option<FileFeedPosition>> {
    let encoded: Option<Option<String>> = conn
        .query_row("SELECT position FROM file_feed_heads WHERE feed_id=?1", [feed_id], |row| row.get(0))
        .optional()
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    let position: Option<FileFeedPosition> = encoded.flatten().map(|value| decode(&value)).transpose()?;
    if position.as_ref().is_some_and(|position| !position.is_valid()) {
        return Err(locate_error!(DeliveryProblem::Integrity.error()));
    }
    Ok(position)
}

pub(super) fn accept_file_feed_in(tx: &Transaction<'_>, manifest: &CollectionManifest) -> Result<()> {
    let capture_id = &manifest.capture.observation_id;
    let reserved_feed: Option<String> = tx
        .query_row("SELECT feed_id FROM file_feed_heads WHERE pending_capture=?1", [capture_id], |row| row.get(0))
        .optional()
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    let range = manifest.description.as_ref().and_then(|source| source.observation.file_feed_range());
    let range = match (reserved_feed, range) {
        (None, None) => return Ok(()),
        (Some(id), Some(range)) if id == range.feed_id => range,
        _ => return Err(locate_error!(DeliveryProblem::Integrity.error())),
    };
    if range.bytes_read().is_none() || file_feed_position_in(tx, &range.feed_id)? != range.previous {
        return Err(locate_error!(DeliveryProblem::Integrity.error()));
    }
    let updated = tx
        .execute(
            "UPDATE file_feed_heads SET position=?1,pending_capture=NULL WHERE feed_id=?2 AND pending_capture=?3",
            params![encode(&range.end)?, range.feed_id, capture_id],
        )
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    if updated != 1 {
        return Err(locate_error!(DeliveryProblem::Conflict.error()));
    }
    Ok(())
}

fn abandon_file_feed(tx: &Transaction<'_>, capture_id: &str) -> Result<()> {
    tx.execute("DELETE FROM file_feed_heads WHERE position IS NULL AND pending_capture=?1", [capture_id])
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    tx.execute("UPDATE file_feed_heads SET pending_capture=NULL WHERE pending_capture=?1", [capture_id])
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    Ok(())
}

fn file_feed_charged_bytes(conn: &Connection) -> Result<u64> {
    let bytes = conn
        .query_row(
            "SELECT coalesce(sum(length(feed_id)+length(coalesce(position,''))+length(coalesce(pending_capture,''))+128),0) FROM file_feed_heads",
            [],
            |row| row.get(0),
        )
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    bytes_from_sql(bytes)
}

fn read_quarantines(conn: &Connection, detail_limit: usize) -> Result<OutboxQuarantines> {
    let mut statement = conn
        .prepare("SELECT quarantine_rule,observation_id FROM captures WHERE state=?1 ORDER BY rowid")
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    let mut rows = statement
        .query([encode(&OutboxCaptureState::Quarantined)?])
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    let mut report = OutboxQuarantines::default();
    while let Some(row) =
        rows.next().map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?
    {
        let rule = quarantine::read_rule(
            row.get_ref(0).map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?,
        );
        if report.entries.len() < detail_limit {
            let observation_id =
                row.get(1).map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
            report.entries.push(RecoveredQuarantine { observation_id, rule: rule.clone() });
        } else {
            report.omitted += 1;
        }
        quarantine::count_rule(&mut report.quarantine_rules, rule);
    }
    Ok(report)
}

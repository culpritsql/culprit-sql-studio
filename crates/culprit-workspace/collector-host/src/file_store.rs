//! Local protocol destination for executable recovery tests. It does not establish cloud durability guarantees.
use crate::failure::{io_failure, io_failure_at, journal_failure};
use crate::{blocking_state::BlockingState, durable_fs};
use async_trait::async_trait;
use culprit_collector::delivery::recovery::{RangeManifest, RecoveryStore};
use culprit_evidence::delivery::evidence::*;
use culprit_evidence::delivery::{contract::*, coverage::coverage_key};
use culprit_evidence::delivery::{heads::DiagnosticCompletion, originals::OriginalHistoryPointer};
use culprit_evidence::delivery::{mutations::*, recovery::*};
use culprit_model::Result;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
use culprit_model::plan::digest;
use culprit_protocol::{DiagnosticCaptureRef, RangeDomain};
use rusqlite::{Connection, OptionalExtension, params};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
};

/// Native admission is supplied by the same composition that reads the manifest. The store
/// retains ownership of ordering, acknowledgement, file custody and atomic publication.
#[async_trait]
pub trait RecoveryPolicy: Send + Sync + 'static {
    type Domain: RangeDomain;

    fn eligible(manifest: &RangeManifest<Self::Domain>) -> Result<bool>;
    fn settled_parent(manifest: &RangeManifest<Self::Domain>) -> Option<&DiagnosticCaptureRef>;
    fn completion(manifest: &RangeManifest<Self::Domain>) -> Option<DiagnosticCompletion<'_>>;
    fn validate_pending_input(
        manifest: &RangeManifest<Self::Domain>,
        input: &DiagnosticCaptureRef,
        controller_version: u32,
    ) -> Result<()>;
    async fn validate_staged(
        store: &dyn RecoveryStore<Self::Domain>,
        manifest: &RangeManifest<Self::Domain>,
    ) -> Result<Vec<OriginalHistoryPointer>>;
}

const RECOVERY_PAGE_LIMIT: u32 = 128;
const COPY_BUFFER_BYTES: usize = 64 * 1024;
const JOURNAL_PAGE_LIMIT: u32 = 524_288;
fn storage() -> culprit_model::Error {
    DeliveryProblem::Storage.error()
}
fn integrity() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}

struct RecoveryFiles<P: RecoveryPolicy> {
    policy: std::marker::PhantomData<P>,
    root: PathBuf,
    id: String,
    contract: Contract,
    journal: Connection,
    #[cfg(any(test, feature = "test-support"))]
    original_index_reads: usize,
    #[cfg(any(test, feature = "test-support"))]
    object_reads: std::collections::BTreeMap<String, usize>,
}
pub struct FileOwnership {
    fence: Fence,
    _lock: durable_fs::ExclusiveFile,
}
impl FileOwnership {
    pub fn fence(&self) -> &Fence {
        &self.fence
    }
}
impl<P: RecoveryPolicy> RecoveryFiles<P> {
    pub fn create(root: &Path, contract: Contract) -> Result<Self> {
        contract.validate()?;
        durable_fs::create_directory(root).map_err(|io| io_failure_at(locate_error!(storage()), &io, root))?;
        let payloads = root.join("payloads");
        durable_fs::create_directory(&payloads)
            .map_err(|io| io_failure_at(locate_error!(storage()), &io, &payloads))?;
        let originals = root.join("diagnostic-originals");
        durable_fs::create_directory(&originals)
            .map_err(|io| io_failure_at(locate_error!(storage()), &io, &originals))?;
        let owner_path = root.join("owner.lock");
        durable_fs::create_file(&owner_path)
            .map_err(|io| io_failure_at(locate_error!(storage()), &io, &owner_path))?
            .sync_all()
            .map_err(|io| io_failure(locate_error!(storage()), &io))?;
        let journal_path = root.join(crate::journal_open::RECOVERY_JOURNAL_FILENAME);
        durable_fs::create_file(&journal_path)
            .map_err(|io| io_failure_at(locate_error!(storage()), &io, &journal_path))?
            .sync_all()
            .map_err(|io| io_failure(locate_error!(storage()), &io))?;
        let journal = crate::journal_open::open_writer(&journal_path, storage)?;
        configure(&journal)?;
        journal.execute_batch("CREATE TABLE identity(id TEXT PRIMARY KEY,contract TEXT NOT NULL,epoch INTEGER NOT NULL,token TEXT NOT NULL,head TEXT,high_sequence INTEGER NOT NULL,pending TEXT NOT NULL,diagnostic_heads TEXT NOT NULL,original_groups TEXT NOT NULL);
          CREATE TABLE objects(object TEXT PRIMARY KEY,sha TEXT NOT NULL,bytes INTEGER NOT NULL);
          CREATE TABLE ranges(ordinal INTEGER PRIMARY KEY AUTOINCREMENT,id TEXT UNIQUE NOT NULL,previous TEXT,sha TEXT NOT NULL,manifest TEXT NOT NULL);
          CREATE TABLE checkpoints(stream_key TEXT PRIMARY KEY,cursor TEXT NOT NULL);
          CREATE TABLE coverage(range_key TEXT PRIMARY KEY,range_id TEXT NOT NULL REFERENCES ranges(id));").map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        let id = digest(
            &serde_json::to_vec(&(contract.id()?, durable_fs::random_id()?)).map_err(|_| locate_error!(storage()))?,
        );
        journal
            .execute(
                "INSERT INTO identity VALUES(?1,?2,0,'',NULL,0,'{}','{}','{}')",
                params![id, serde_json::to_string(&contract).map_err(|_| locate_error!(storage()))?],
            )
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        durable_fs::sync_directory(root).map_err(|io| io_failure_at(locate_error!(storage()), &io, root))?;
        Ok(Self {
            policy: std::marker::PhantomData,
            root: root.into(),
            id,
            contract,
            journal,
            #[cfg(any(test, feature = "test-support"))]
            original_index_reads: 0,
            #[cfg(any(test, feature = "test-support"))]
            object_reads: Default::default(),
        })
    }
    pub fn open(root: &Path, contract: Contract) -> Result<Self> {
        contract.validate()?;
        let journal_path = root.join(crate::journal_open::RECOVERY_JOURNAL_FILENAME);
        durable_fs::regular_file(&journal_path)
            .map_err(|io| io_failure_at(locate_error!(storage()), &io, &journal_path))?;
        let journal = crate::journal_open::open_writer(&journal_path, storage)?;
        configure(&journal)?;
        let (id, stored): (String, String) = journal
            .query_row("SELECT id,contract FROM identity", [], |row| Ok((row.get(0)?, row.get(1)?)))
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        if serde_json::from_str::<Contract>(&stored).map_err(|_| locate_error!(integrity()))? != contract {
            return Err(locate_error!(DeliveryProblem::DestinationChanged.error()));
        }
        Ok(Self {
            policy: std::marker::PhantomData,
            root: root.into(),
            id,
            contract,
            journal,
            #[cfg(any(test, feature = "test-support"))]
            original_index_reads: 0,
            #[cfg(any(test, feature = "test-support"))]
            object_reads: Default::default(),
        })
    }
    pub fn acquire(&mut self) -> Result<FileOwnership> {
        let owner_path = self.root.join("owner.lock");
        let lock = durable_fs::own_file(&owner_path).map_err(|error| match error {
            durable_fs::OwnershipError::InvalidFile => locate_error!(integrity()),
            durable_fs::OwnershipError::Contended => locate_error!(DeliveryProblem::Fenced.error()),
            durable_fs::OwnershipError::Io(error) => io_failure_at(locate_error!(storage()), &error, &owner_path),
        })?;
        let token = durable_fs::random_id()?;
        let journal = &mut self.journal;
        let transaction = journal
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        let epoch: i64 = transaction
            .query_row("SELECT epoch FROM identity", [], |row| row.get(0))
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        let epoch = epoch.checked_add(1).filter(|epoch| *epoch > 0).ok_or_else(|| locate_error!(integrity()))?;
        transaction
            .execute("UPDATE identity SET epoch=?1,token=?2", params![epoch, token])
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        transaction.commit().map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        Ok(FileOwnership { fence: Fence::issued(epoch as u64, token, self.id.clone())?, _lock: lock })
    }
    pub fn head(&self) -> Result<Option<String>> {
        self.journal
            .query_row("SELECT head FROM identity", [], |row| row.get(0))
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))
    }
    pub fn checkpoint(&self, key: &str) -> Result<Option<String>> {
        self.journal
            .query_row("SELECT cursor FROM checkpoints WHERE stream_key=?1", [key], |row| row.get(0))
            .optional()
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))
    }
    fn read_manifest(json: String, sha: String) -> Result<RangeManifest<P::Domain>> {
        if json.len() > MAX_MANIFEST_BYTES || digest(json.as_bytes()) != sha {
            return Err(locate_error!(integrity(), "delivery.file_store.manifest.size_and_digest_match"));
        }
        let manifest: RangeManifest<P::Domain> = serde_json::from_str(&json)
            .map_err(|_| locate_error!(integrity(), "delivery.file_store.manifest.decodes"))?;
        manifest.validate()?;
        Ok(manifest)
    }
}
fn configure(journal: &Connection) -> Result<()> {
    const JOURNAL_SIZE_LIMIT: i64 = 2 * 1024 * 1024;
    crate::journal_open::configure_wal(
        journal,
        crate::journal_open::WalJournalConfig::bounded(i64::from(JOURNAL_PAGE_LIMIT), JOURNAL_SIZE_LIMIT),
        storage,
        integrity,
    )
}
fn payload_path(root: &Path, batch: &PayloadObject) -> Result<PathBuf> {
    if !valid_digest(&batch.sha256)
        || batch.object != format!("payloads/{}.ndjson", batch.sha256)
        || batch.bytes > MAX_RANGE_BYTES
    {
        return Err(locate_error!(integrity(), "delivery.file_store.payload.object_shape"));
    }
    Ok(root.join(&batch.object))
}
fn verify_bytes(path: &Path, batch: &PayloadObject) -> Result<()> {
    let mut input = durable_fs::regular_file(path)
        .map_err(|io| io_failure_at(locate_error!(storage()), &io, path))?
        .take(batch.bytes + 1);
    let mut hash = Sha256::new();
    let mut total = 0u64;
    let mut buffer = [0; COPY_BUFFER_BYTES];
    loop {
        let count = input.read(&mut buffer).map_err(|io| io_failure(locate_error!(storage()), &io))?;
        if count == 0 {
            break;
        }
        total += count as u64;
        hash.update(&buffer[..count]);
    }
    let actual = hash.finalize().iter().map(|byte| format!("{byte:02x}")).collect::<String>();
    if total != batch.bytes || actual != batch.sha256 {
        return Err(locate_error!(integrity(), "delivery.file_store.payload.bytes_and_digest_match"));
    }
    Ok(())
}
impl<P: RecoveryPolicy> RecoveryFiles<P> {
    fn stage(&self, batch: &PayloadObject, path: &Path) -> Result<StagedBatch> {
        let destination = payload_path(&self.root, batch)?;
        if destination.try_exists().map_err(|io| io_failure_at(locate_error!(storage()), &io, &destination))? {
            verify_bytes(&destination, batch)?;
        } else {
            let temporary = self.root.join("payloads").join(format!(".{}.part", durable_fs::random_id()?));
            let result = (|| {
                let mut source = durable_fs::regular_file(path)
                    .map_err(|io| io_failure_at(locate_error!(storage()), &io, path))?
                    .take(batch.bytes + 1);
                let mut output = durable_fs::create_file(&temporary)
                    .map_err(|io| io_failure_at(locate_error!(storage()), &io, &temporary))?;
                let copied =
                    std::io::copy(&mut source, &mut output).map_err(|io| io_failure(locate_error!(storage()), &io))?;
                if copied != batch.bytes {
                    return Err(locate_error!(integrity(), "delivery.file_store.stage.copy_length_matches"));
                }
                output.flush().map_err(|io| io_failure(locate_error!(storage()), &io))?;
                output.sync_all().map_err(|io| io_failure(locate_error!(storage()), &io))?;
                drop(output);
                verify_bytes(&temporary, batch)?;
                match fs::hard_link(&temporary, &destination) {
                    Ok(()) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                        verify_bytes(&destination, batch)?
                    }
                    Err(error) => return Err(io_failure_at(locate_error!(storage()), &error, &destination)),
                }
                let payloads = self.root.join("payloads");
                durable_fs::sync_directory(&payloads)
                    .map_err(|io| io_failure_at(locate_error!(storage()), &io, &payloads))?;
                Ok(())
            })();
            let cleanup = fs::remove_file(&temporary);
            result?;
            cleanup.map_err(|io| io_failure_at(locate_error!(storage()), &io, &temporary))?;
        }
        let journal = &self.journal;
        journal
            .execute(
                "INSERT OR IGNORE INTO objects VALUES(?1,?2,?3)",
                params![
                    batch.object,
                    batch.sha256,
                    i64::try_from(batch.bytes)
                        .map_err(|_| locate_error!(integrity(), "delivery.file_store.stage.payload_size_fits_sql"))?
                ],
            )
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        let (sha, bytes): (String, i64) = journal
            .query_row("SELECT sha,bytes FROM objects WHERE object=?1", [&batch.object], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        if sha != batch.sha256
            || u64::try_from(bytes)
                .map_err(|_| locate_error!(integrity(), "delivery.file_store.stage.stored_size_nonnegative"))?
                != batch.bytes
        {
            return Err(locate_error!(integrity(), "delivery.file_store.stage.stored_object_matches"));
        }
        Ok(StagedBatch {
            store_id: self.id.clone(),
            object: batch.object.clone(),
            sha256: batch.sha256.clone(),
            bytes: batch.bytes,
        })
    }
    fn commit(
        &mut self,
        fence: &Fence,
        expected_head: Option<&str>,
        manifest: &RangeManifest<P::Domain>,
        staged: &[StagedBatch],
        original_heads: &[culprit_evidence::delivery::originals::OriginalHistoryPointer],
    ) -> Result<CommitReceipt> {
        manifest.validate()?;
        if manifest.contract != self.contract {
            return Err(locate_error!(
                DeliveryProblem::DestinationChanged.error(),
                "delivery.file_store.commit.contract_matches"
            ));
        }
        if staged.len() != manifest.batches.len() {
            return Err(locate_error!(integrity(), "delivery.file_store.commit.staged_batch_count"));
        }
        let json = serde_json::to_string(manifest).map_err(|_| locate_error!(storage()))?;
        let sha = digest(json.as_bytes());
        let journal = &mut self.journal;
        let tx = journal
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        let (epoch, token, head): (i64, String, Option<String>) = tx
            .query_row("SELECT epoch,token,head FROM identity", [], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        if fence.store_id() != self.id
            || i64::try_from(fence.epoch())
                .map_err(|_| locate_error!(integrity(), "delivery.file_store.commit.fence_epoch_fits_sql"))?
                != epoch
            || fence.token() != token
        {
            return Err(locate_error!(DeliveryProblem::Fenced.error()));
        }
        let existing: Option<String> = tx
            .query_row("SELECT sha FROM ranges WHERE id=?1", [&manifest.range_id], |row| row.get(0))
            .optional()
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        if let Some(existing) = existing {
            if existing != sha {
                return Err(locate_error!(integrity(), "delivery.file_store.commit.existing_manifest_matches"));
            }
            return Ok(CommitReceipt {
                store_id: self.id.clone(),
                manifest_digest: sha,
                head: manifest.range_id.clone(),
            });
        }
        if head.as_deref() != expected_head {
            return Err(locate_error!(DeliveryProblem::Conflict.error()));
        }
        for (batch, receipt) in manifest.batches.iter().zip(staged) {
            let object = PayloadObject::from(batch);
            let path = payload_path(&self.root, &object)?;
            verify_bytes(&path, &object)?;
            let object: Option<(String, i64)> = tx
                .query_row("SELECT sha,bytes FROM objects WHERE object=?1", [&batch.object], |row| {
                    Ok((row.get(0)?, row.get(1)?))
                })
                .optional()
                .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
            if receipt.store_id != self.id
                || receipt.object != batch.object
                || receipt.sha256 != batch.sha256
                || receipt.bytes != batch.bytes
                || object
                    != Some((
                        batch.sha256.clone(),
                        i64::try_from(batch.bytes).map_err(|_| {
                            locate_error!(integrity(), "delivery.file_store.commit.payload_size_fits_sql")
                        })?,
                    ))
            {
                return Err(locate_error!(integrity(), "delivery.file_store.commit.staged_receipt_matches"));
            }
        }
        for advance in &manifest.advances {
            let previous: Option<String> = tx
                .query_row("SELECT cursor FROM checkpoints WHERE stream_key=?1", [&advance.stream_key], |row| {
                    row.get(0)
                })
                .optional()
                .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
            if previous != advance.previous {
                return Err(locate_error!(DeliveryProblem::Conflict.error()));
            }
            tx.execute(
                "INSERT INTO checkpoints VALUES(?1,?2) ON CONFLICT(stream_key) DO UPDATE SET cursor=excluded.cursor",
                params![advance.stream_key, advance.next],
            )
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        }
        let sequence = manifest
            .capture
            .revision
            .as_ref()
            .ok_or_else(|| locate_error!(integrity(), "delivery.file_store.commit.revision_exists"))?
            .sequence
            .parse::<i64>()
            .map_err(|_| locate_error!(integrity(), "delivery.file_store.commit.revision_sequence_fits_sql"))?;
        tx.execute(
            "INSERT INTO ranges(id,previous,sha,manifest) VALUES(?1,?2,?3,?4)",
            params![manifest.range_id, head, sha, json],
        )
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        let commit_order = u64::try_from(tx.last_insert_rowid())
            .map_err(|_| locate_error!(integrity(), "delivery.file_store.commit.order_nonnegative"))?;
        let captured = P::Domain::captured_range(&manifest.source)?;
        if let Some(key) = coverage_key(&captured)? {
            tx.execute("INSERT OR IGNORE INTO coverage VALUES(?1,?2)", params![key, manifest.range_id])
                .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        }
        let pending: String = tx
            .query_row("SELECT pending FROM identity", [], |r| r.get(0))
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        let mut pending: culprit_evidence::delivery::pending::PendingRanges = serde_json::from_str(&pending)
            .map_err(|_| locate_error!(integrity(), "delivery.file_store.commit.pending_ranges_decode"))?;
        pending.validate()?;
        pending.observe(commit_order, manifest, P::eligible(manifest)?, P::settled_parent(manifest))?;
        let diagnostics: String = tx
            .query_row("SELECT diagnostic_heads FROM identity", [], |row| row.get(0))
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        let mut diagnostics: culprit_evidence::delivery::heads::DiagnosticHeads = serde_json::from_str(&diagnostics)
            .map_err(|_| locate_error!(integrity(), "delivery.file_store.commit.diagnostic_heads_decode"))?;
        diagnostics.validate()?;
        diagnostics.observe(manifest, &sha, P::completion(manifest))?;
        let original_json: String = tx
            .query_row("SELECT original_groups FROM identity", [], |row| row.get(0))
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        let mut originals: culprit_evidence::delivery::originals::OriginalGroupHeads =
            serde_json::from_str(&original_json)
                .map_err(|_| locate_error!(integrity(), "delivery.file_store.commit.original_groups_decode"))?;
        originals.validate()?;
        for pointer in original_heads {
            let hash = originals.observe(pointer)?;
            let path = self.root.join("diagnostic-originals").join(format!("{hash}.json"));
            let bytes = pointer.bytes()?;
            if path.try_exists().map_err(|io| io_failure_at(locate_error!(storage()), &io, &path))? {
                let mut stored = Vec::new();
                durable_fs::regular_file(&path)
                    .map_err(|io| io_failure_at(locate_error!(storage()), &io, &path))?
                    .take(culprit_evidence::delivery::originals::MAX_POINTER_BYTES as u64 + 1)
                    .read_to_end(&mut stored)
                    .map_err(|io| io_failure(locate_error!(storage()), &io))?;
                if stored != bytes {
                    return Err(locate_error!(integrity(), "delivery.file_store.commit.original_pointer_matches"));
                }
            } else {
                // Reuse the existing synced private artifact publication owner. A partial pointer never becomes
                // reachable from the committed index and an existing contradictory object is never repaired.
                durable_fs::publish(&path, &bytes).map_err(|io| io_failure_at(locate_error!(storage()), &io, &path))?;
            }
        }
        let original_json = serde_json::to_string(&originals)
            .map_err(|_| locate_error!(integrity(), "delivery.file_store.commit.original_groups_encode"))?;
        if original_json.len() > culprit_evidence::delivery::originals::MAX_ORIGINAL_INDEX_BYTES {
            return Err(locate_error!(DeliveryProblem::Capacity.error()));
        }
        tx.execute("UPDATE identity SET original_groups=?1", [original_json])
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        tx.execute(
            "UPDATE identity SET head=?1,high_sequence=MAX(high_sequence,?2),pending=?3,diagnostic_heads=?4",
            params![
                manifest.range_id,
                sequence,
                serde_json::to_string(&pending).map_err(|_| locate_error!(storage()))?,
                serde_json::to_string(&diagnostics).map_err(|_| locate_error!(storage()))?
            ],
        )
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        tx.commit().map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        Ok(CommitReceipt { store_id: self.id.clone(), manifest_digest: sha, head: manifest.range_id.clone() })
    }
    fn load(&self, range_id: &str) -> Result<RangeManifest<P::Domain>> {
        if !valid_digest(range_id) {
            return Err(locate_error!(integrity(), "delivery.file_store.load.range_id_shape"));
        }
        let (json, sha): (String, String) = self
            .journal
            .query_row("SELECT manifest,sha FROM ranges WHERE id=?1", [range_id], |row| Ok((row.get(0)?, row.get(1)?)))
            .optional()
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?
            .ok_or_else(|| locate_error!(DeliveryProblem::NotReady.error()))?;
        let manifest = Self::read_manifest(json, sha)?;
        if manifest.contract != self.contract || manifest.range_id != range_id {
            return Err(locate_error!(integrity(), "delivery.file_store.load.manifest_matches"));
        }
        Ok(manifest)
    }
    fn recover(&self, cursor: Option<&str>, limit: u32) -> Result<RecoveryPage<P::Domain>> {
        if limit == 0 || limit > RECOVERY_PAGE_LIMIT {
            return Err(locate_error!(DeliveryProblem::Capacity.error()));
        }
        let after = cursor
            .map(|cursor| cursor.parse::<i64>().map_err(|_| locate_error!(integrity())))
            .transpose()?
            .unwrap_or(0);
        if after < 0 {
            return Err(locate_error!(integrity()));
        }
        let journal = &self.journal;
        let mut statement = journal
            .prepare("SELECT ordinal,manifest,sha FROM ranges WHERE ordinal>?1 ORDER BY ordinal LIMIT ?2")
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        let mut rows = statement
            .query(params![after, limit + 1])
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        let mut ranges = Vec::new();
        let mut bytes = 0;
        let mut next = None;
        let mut last = after;
        while let Some(row) =
            rows.next().map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?
        {
            let json: String =
                row.get(1).map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
            if ranges.len() == limit as usize || bytes + json.len() > MAX_MANIFEST_BYTES {
                next = Some(last.to_string());
                break;
            }
            bytes += json.len();
            last = row.get(0).map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
            let manifest = Self::read_manifest(
                json,
                row.get(2).map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?,
            )?;
            if manifest.contract != self.contract {
                return Err(locate_error!(integrity()));
            }
            ranges.push(manifest);
        }
        let high_sequence: i64 = journal
            .query_row("SELECT high_sequence FROM identity", [], |row| row.get(0))
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        let high_sequence = u64::try_from(high_sequence).map_err(|_| locate_error!(integrity()))?;
        Ok(RecoveryPage { ranges, next_cursor: next, high_sequence })
    }
    fn open_object(&self, batch: &PayloadObject) -> Result<RecoveryReader> {
        let path = payload_path(&self.root, batch)?;
        let file = durable_fs::regular_file(&path).map_err(|io| io_failure_at(locate_error!(storage()), &io, &path))?;
        Ok(Box::pin(tokio::fs::File::from_std(file)))
    }
}

/// File-backed protocol adapter; blocking filesystem and SQLite work run outside the async executor.
pub struct FileRecoveryStore<P: RecoveryPolicy> {
    id: String,
    files: BlockingState<RecoveryFiles<P>>,
}
impl<P: RecoveryPolicy> FileRecoveryStore<P> {
    pub fn create(root: &Path, contract: Contract) -> Result<Self> {
        Ok(Self::from_files(RecoveryFiles::create(root, contract)?))
    }
    pub fn open(root: &Path, contract: Contract) -> Result<Self> {
        Ok(Self::from_files(RecoveryFiles::open(root, contract)?))
    }
    fn from_files(files: RecoveryFiles<P>) -> Self {
        Self {
            id: files.id.clone(),
            files: BlockingState::new(files, || locate_error!(DeliveryProblem::Storage.error())),
        }
    }
    pub async fn acquire(&self) -> Result<FileOwnership> {
        self.files.run(|| |files: &mut RecoveryFiles<P>| files.acquire()).await
    }
    pub async fn checkpoint(&self, key: &str) -> Result<Option<String>> {
        self.files
            .run(|| {
                let key = key.to_owned();
                move |files: &mut RecoveryFiles<P>| files.checkpoint(&key)
            })
            .await
    }
}
#[cfg(any(test, feature = "test-support"))]
impl<P: RecoveryPolicy> FileRecoveryStore<P> {
    #[doc(hidden)]
    pub async fn original_history_read_counts(&self) -> Result<(usize, std::collections::BTreeMap<String, usize>)> {
        self.files.run(|| |files| Ok((files.original_index_reads, files.object_reads.clone()))).await
    }
}
#[async_trait]
impl<P: RecoveryPolicy> RecoveryStore<P::Domain> for FileRecoveryStore<P> {
    async fn diagnostic_original_groups(
        &self,
        keys: &[String],
    ) -> Result<culprit_evidence::delivery::originals::OriginalHistoryLookup> {
        culprit_evidence::delivery::originals::validate_original_group_keys(keys)?;
        self.files
            .run(|| {
                let keys = keys.to_vec();
                move |files| {
                    #[cfg(any(test, feature = "test-support"))]
                    {
                        files.original_index_reads += 1;
                    }
                    let json: String = files
                        .journal
                        .query_row("SELECT original_groups FROM identity", [], |row| row.get(0))
                        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
                    if json.len() > culprit_evidence::delivery::originals::MAX_ORIGINAL_INDEX_BYTES {
                        return Err(locate_error!(DeliveryProblem::Capacity.error()));
                    }
                    let heads: culprit_evidence::delivery::originals::OriginalGroupHeads = serde_json::from_str(&json)
                        .map_err(|_| {
                            locate_error!(integrity(), "delivery.file_store.diagnostic_originals.index_decodes")
                        })?;
                    let mut entries = std::collections::BTreeMap::new();
                    for (key, hash) in heads.selected(&keys)? {
                        let pointer = if let Some(hash) = hash {
                            let path = files.root.join("diagnostic-originals").join(format!("{hash}.json"));
                            let mut bytes = Vec::new();
                            durable_fs::regular_file(&path)
                                .map_err(|io| io_failure_at(locate_error!(storage()), &io, &path))?
                                .take(culprit_evidence::delivery::originals::MAX_POINTER_BYTES as u64 + 1)
                                .read_to_end(&mut bytes)
                                .map_err(|io| io_failure(locate_error!(storage()), &io))?;
                            Some(culprit_evidence::delivery::originals::OriginalHistoryPointer::from_bytes(
                                &bytes, &hash,
                            )?)
                        } else {
                            None
                        };
                        entries.insert(key, pointer);
                    }
                    culprit_evidence::delivery::originals::OriginalHistoryLookup::new(&keys, entries)
                }
            })
            .await
    }
    async fn pending_ranges(
        &self,
        cursor: Option<&str>,
        limit: u32,
        order: RecoveryOrder,
    ) -> Result<RecoveryPage<P::Domain>> {
        if !(1..=128).contains(&limit) {
            return Err(locate_error!(DeliveryProblem::Capacity.error()));
        }
        self.files
            .run(|| {
                let cursor = cursor.map(str::to_owned);
                move |files| {
                    let (pending, high): (String, i64) = files
                        .journal
                        .query_row("SELECT pending,high_sequence FROM identity", [], |r| Ok((r.get(0)?, r.get(1)?)))
                        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
                    let pending: culprit_evidence::delivery::pending::PendingRanges =
                        serde_json::from_str(&pending).map_err(|_| locate_error!(integrity()))?;
                    // A native manifest may occupy the full 32 MiB page budget by itself.
                    let committed_order: i64 = files
                        .journal
                        .query_row("SELECT coalesce(max(ordinal),0) FROM ranges", [], |row| row.get(0))
                        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
                    let (ids, next_cursor) = pending.page(
                        cursor.as_deref(),
                        1,
                        &files.id,
                        u64::try_from(committed_order).map_err(|_| locate_error!(integrity()))?,
                        order,
                    )?;
                    let ranges = ids.iter().map(|id| files.load(id)).collect::<Result<_>>()?;
                    Ok(RecoveryPage {
                        ranges,
                        next_cursor,
                        high_sequence: u64::try_from(high).map_err(|_| locate_error!(integrity()))?,
                    })
                }
            })
            .await
    }
    async fn pending_diagnostic_inputs(&self, cursor: Option<&str>, limit: u32) -> Result<RecoveryPage<P::Domain>> {
        self.files
            .run(|| {
                let cursor = cursor.map(str::to_owned);
                move |files| {
                    let (pending, high): (String, i64) = files
                        .journal
                        .query_row("SELECT pending,high_sequence FROM identity", [], |row| {
                            Ok((row.get(0)?, row.get(1)?))
                        })
                        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
                    let pending: culprit_evidence::delivery::pending::PendingRanges =
                        serde_json::from_str(&pending).map_err(|_| locate_error!(integrity()))?;
                    let committed: i64 = files
                        .journal
                        .query_row("SELECT coalesce(MAX(ordinal),0) FROM ranges", [], |row| row.get(0))
                        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
                    let (ids, next_cursor) = pending.diagnostic_page(
                        cursor.as_deref(),
                        limit,
                        &files.id,
                        u64::try_from(committed).map_err(|_| locate_error!(integrity()))?,
                    )?;
                    let ranges = ids.iter().map(|id| files.load(id)).collect::<Result<Vec<_>>>()?;
                    Ok(RecoveryPage {
                        ranges,
                        next_cursor,
                        high_sequence: u64::try_from(high).map_err(|_| locate_error!(integrity()))?,
                    })
                }
            })
            .await
    }
    async fn diagnostic_input_pending(&self, input: &DiagnosticCaptureRef, controller_version: u32) -> Result<bool> {
        self.files
            .run(|| {
                let input = input.clone();
                move |files| {
                    let manifest = files.load(&range_id_for(&files.contract, &input.capture)?)?;
                    P::validate_pending_input(&manifest, &input, controller_version)?;
                    let json: String = files
                        .journal
                        .query_row("SELECT pending FROM identity", [], |row| row.get(0))
                        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
                    let pending: culprit_evidence::delivery::pending::PendingRanges =
                        serde_json::from_str(&json).map_err(|_| locate_error!(integrity()))?;
                    pending.diagnostic_input_pending(&input)
                }
            })
            .await
    }
    async fn retire(
        &self,
        fence: &Fence,
        publication: &culprit_collector::delivery::sink::PublishedRange,
    ) -> Result<()> {
        let receipt = publication.receipt();
        if publication.store_id() != self.id {
            return Err(locate_error!(
                DeliveryProblem::DestinationChanged.error(),
                "delivery.file_store.retire.store_matches"
            ));
        }
        self.files
            .run(|| {
                let fence = fence.clone();
                let receipt = receipt.clone();
                move |files| {
                    let tx = files
                        .journal
                        .transaction()
                        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
                    let (epoch, token, pending): (i64, String, String) = tx
                        .query_row("SELECT epoch,token,pending FROM identity", [], |r| {
                            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                        })
                        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
                    if u64::try_from(epoch)
                        .map_err(|_| locate_error!(integrity(), "delivery.file_store.retire.epoch_nonnegative"))?
                        != fence.epoch()
                        || token != fence.token()
                        || fence.store_id() != files.id
                    {
                        return Err(locate_error!(DeliveryProblem::Fenced.error()));
                    }
                    let sha: String = tx
                        .query_row("SELECT sha FROM ranges WHERE id=?1", [&receipt.range_id], |r| r.get(0))
                        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
                    if sha != receipt.manifest_digest {
                        return Err(locate_error!(integrity(), "delivery.file_store.retire.manifest_digest_matches"));
                    }
                    let mut pending: culprit_evidence::delivery::pending::PendingRanges =
                        serde_json::from_str(&pending).map_err(|_| {
                            locate_error!(integrity(), "delivery.file_store.retire.pending_ranges_decode")
                        })?;
                    pending.validate()?;
                    pending.retire(&receipt.range_id);
                    tx.execute(
                        "UPDATE identity SET pending=?1",
                        [serde_json::to_string(&pending).map_err(|_| locate_error!(storage()))?],
                    )
                    .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
                    tx.commit().map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))
                }
            })
            .await
    }

    async fn diagnostic_heads(
        &self,
        cursor: Option<&str>,
        limit: u32,
    ) -> Result<culprit_evidence::delivery::heads::DiagnosticHeadPage> {
        self.files
            .run(|| {
                let cursor = cursor.map(str::to_owned);
                move |files| {
                    let (json, high): (String, i64) = files
                        .journal
                        .query_row("SELECT diagnostic_heads,high_sequence FROM identity", [], |row| {
                            Ok((row.get(0)?, row.get(1)?))
                        })
                        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
                    let heads: culprit_evidence::delivery::heads::DiagnosticHeads =
                        serde_json::from_str(&json).map_err(|_| locate_error!(integrity()))?;
                    heads.page(cursor.as_deref(), limit, u64::try_from(high).map_err(|_| locate_error!(integrity()))?)
                }
            })
            .await
    }
    async fn checkpoint_head(&self) -> Result<Option<String>> {
        self.files.run(|| |files: &mut RecoveryFiles<P>| files.head()).await
    }
    async fn captured_range(
        &self,
        range: &culprit_protocol::CapturedRange,
    ) -> Result<Option<culprit_model::CaptureIdentity>> {
        let Some(key) = coverage_key(range)? else {
            return Ok(None);
        };
        self.files
            .run(|| {
                move |files| {
                    let id: Option<String> = files
                        .journal
                        .query_row("SELECT range_id FROM coverage WHERE range_key=?1", [&key], |row| row.get(0))
                        .optional()
                        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
                    let Some(id) = id else {
                        return Ok(None);
                    };
                    let manifest = files.load(&id)?;
                    if coverage_key(&P::Domain::captured_range(&manifest.source)?)?.as_deref() != Some(key.as_str()) {
                        return Err(locate_error!(integrity()));
                    }
                    Ok(Some(manifest.capture))
                }
            })
            .await
    }

    async fn recover(&self, cursor: Option<&str>, limit: u32) -> Result<RecoveryPage<P::Domain>> {
        self.files
            .run(|| {
                let cursor = cursor.map(str::to_owned);
                move |files: &mut RecoveryFiles<P>| files.recover(cursor.as_deref(), limit)
            })
            .await
    }
}
#[async_trait::async_trait]
#[async_trait::async_trait]
#[async_trait::async_trait]
impl<P: RecoveryPolicy> RecoveryRead<P::Domain> for FileRecoveryStore<P> {
    fn id(&self) -> &str {
        &self.id
    }
    async fn load(&self, range_id: &str) -> Result<RangeManifest<P::Domain>> {
        self.files
            .run(|| {
                let id = range_id.to_owned();
                move |files: &mut RecoveryFiles<P>| files.load(&id)
            })
            .await
    }
    async fn capture_manifest(&self, capture: &culprit_model::CaptureIdentity) -> Result<RangeManifest<P::Domain>> {
        self.files
            .run(|| {
                let capture = capture.clone();
                move |files| {
                    let manifest = files.load(&range_id_for(&files.contract, &capture)?)?;
                    if manifest.capture != capture {
                        return Err(locate_error!(integrity(), "delivery.file_store.capture_manifest.capture_matches"));
                    }
                    Ok(manifest)
                }
            })
            .await
    }
    async fn open_object(&self, batch: &PayloadObject) -> Result<RecoveryReader> {
        self.files
            .run(|| {
                let batch = batch.clone();
                move |files: &mut RecoveryFiles<P>| {
                    #[cfg(any(test, feature = "test-support"))]
                    {
                        *files.object_reads.entry(batch.object.clone()).or_default() += 1;
                    }
                    files.open_object(&batch)
                }
            })
            .await
    }
}
#[async_trait::async_trait]
impl<P: RecoveryPolicy> RecoveryWrite<P::Domain> for FileRecoveryStore<P> {
    async fn stage(&self, batch: &PayloadObject, path: &Path) -> Result<StagedBatch> {
        self.files
            .run(|| {
                let batch = batch.clone();
                let path = path.to_owned();
                move |files: &mut RecoveryFiles<P>| files.stage(&batch, &path)
            })
            .await
    }
    async fn commit(
        &self,
        fence: &Fence,
        expected_head: Option<&str>,
        manifest: &RangeManifest<P::Domain>,
        staged: &[StagedBatch],
    ) -> Result<CommitReceipt> {
        let original_heads = P::validate_staged(self, manifest).await?;
        self.files
            .run(|| {
                let fence = fence.clone();
                let head = expected_head.map(str::to_owned);
                let manifest = manifest.clone();
                let staged = staged.to_vec();
                move |files: &mut RecoveryFiles<P>| {
                    files.commit(&fence, head.as_deref(), &manifest, &staged, &original_heads)
                }
            })
            .await
    }
}

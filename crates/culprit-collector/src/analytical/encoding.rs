//! One bounded temporary batch at a time. Only complete native EOF verification creates an upload capability.
use crate::failure::{io_failure, ownership_failure};
use culprit_core::locate_error;
use culprit_core::{Result, telemetry::DeliveryProblem};
use culprit_evidence::analytical::{
    ProjectionCatalog,
    envelope::Envelope,
    indexes::{ExpectedRow, IndexKey},
    projection,
};
use culprit_evidence::delivery::contract::MAX_RANGE_BYTES;
use culprit_evidence::delivery::recovery::CommittedRange;
use culprit_evidence::delivery::recovery::RecoveryRead;
use culprit_evidence::delivery::recovery::RecoveryRecords;
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
};
use tokio::{
    io::AsyncWriteExt,
    sync::{OwnedSemaphorePermit, Semaphore},
};

pub const TEMP_PREFIX: &str = "culprit-analytical-projection-";

struct SpoolOwner {
    directory: PathBuf,
    _lock: crate::durable_fs::ExclusiveFile,
}
impl SpoolOwner {
    fn open(directory: &Path) -> Result<Self> {
        if !directory.try_exists().map_err(|io| io_failure(locate_error!(storage()), &io))? {
            crate::durable_fs::create_directory(directory).map_err(|io| io_failure(locate_error!(storage()), &io))?;
        }
        if !fs::symlink_metadata(directory)
            .map_err(|io| io_failure(locate_error!(storage()), &io))?
            .file_type()
            .is_dir()
        {
            return Err(locate_error!(invalid()));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(directory, fs::Permissions::from_mode(0o700))
                .map_err(|io| io_failure(locate_error!(storage()), &io))?;
        }
        // One owner may clean its abandoned projection files. Native recovery artifacts never enter this directory.
        let lock_path = directory.join("projection-owner.lock");
        match crate::durable_fs::create_file(&lock_path) {
            Ok(_) => (),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => (),
            Err(error) => return Err(io_failure(locate_error!(storage()), &error)),
        }
        let lock = crate::durable_fs::own_file(&lock_path)
            .map_err(|cause| ownership_failure(locate_error!(storage()), &cause))?;
        for entry in fs::read_dir(directory).map_err(|io| io_failure(locate_error!(storage()), &io))? {
            let entry = entry.map_err(|io| io_failure(locate_error!(storage()), &io))?;
            if entry.file_name().to_string_lossy().starts_with(TEMP_PREFIX) {
                if !entry.file_type().map_err(|io| io_failure(locate_error!(storage()), &io))?.is_file() {
                    return Err(locate_error!(invalid()));
                }
                fs::remove_file(entry.path()).map_err(|io| io_failure(locate_error!(storage()), &io))?;
            }
        }
        Ok(Self { directory: directory.into(), _lock: lock })
    }
}
pub struct BatchEncoder {
    catalog: Arc<dyn ProjectionCatalog>,
    recovery: Arc<dyn RecoveryRead>,
    spool: Arc<SpoolOwner>,
    batches: Arc<Semaphore>,
}
impl BatchEncoder {
    /// Use a dedicated scratch directory on a bounded volume, separate from the source outbox.
    pub fn new(catalog: Arc<dyn ProjectionCatalog>, recovery: Arc<dyn RecoveryRead>, scratch: &Path) -> Result<Self> {
        Ok(Self {
            catalog,
            recovery,
            spool: Arc::new(SpoolOwner::open(scratch)?),
            batches: Arc::new(Semaphore::new(1)),
        })
    }
    pub async fn encode(&self, range: &CommittedRange, batch_id: &str) -> Result<EncodedBatch> {
        if range.store_id() != self.recovery.id() {
            return Err(locate_error!(
                DeliveryProblem::DestinationChanged.error(),
                "delivery.encoding.range.store_matches"
            ));
        }
        if range.manifest().contract.schema_digest() != self.catalog.digest() {
            return Err(locate_error!(
                DeliveryProblem::UnsupportedSchema.error(),
                "delivery.encoding.range.schema_matches"
            ));
        }
        let permit = self.batches.clone().acquire_owned().await.map_err(|_| locate_error!(storage()))?;
        let batch = range
            .manifest()
            .batches
            .iter()
            .find(|batch| batch.batch_id == batch_id)
            .ok_or_else(|| locate_error!(invalid(), "delivery.encoding.batch.exists"))?;
        if !batch.delivery_required {
            return Err(locate_error!(
                DeliveryProblem::UnsupportedSchema.error(),
                "delivery.encoding.batch.requires_delivery"
            ));
        }
        let schema = self.catalog.schema(batch.stream)?;
        let envelope = Envelope::committed(range, batch_id)?;
        let temporary = tempfile::Builder::new()
            .prefix(TEMP_PREFIX)
            .tempfile_in(&self.spool.directory)
            .map_err(|io| io_failure(locate_error!(storage()), &io))?;
        let mut file =
            tokio::fs::File::from_std(temporary.reopen().map_err(|io| io_failure(locate_error!(storage()), &io))?);
        let mut rows = RecoveryRecords::open(self.recovery.as_ref(), batch).await?;
        let mut digests = Vec::with_capacity(batch.rows.len());
        let mut bytes = 0u64;
        let mut hash = Sha256::new();
        while let Some(row) = rows.next().await? {
            let input = envelope.input(digests.len() + 1, &row)?;
            let values = schema.project(&input)?;
            let wire = schema.encode(&values)?;
            bytes = bytes
                .checked_add(wire.len() as u64)
                .filter(|bytes| *bytes <= MAX_RANGE_BYTES)
                .ok_or_else(|| locate_error!(DeliveryProblem::Capacity.error()))?;
            file.write_all(&wire).await.map_err(|io| io_failure(locate_error!(storage()), &io))?;
            hash.update(&wire);
            digests.push(ExpectedRow::new(projection::digest(&values)?, wire.len())?);
        }
        if digests.len() != batch.rows.len() {
            return Err(locate_error!(invalid(), "delivery.encoding.batch.row_count_matches"));
        }
        file.flush().await.map_err(|io| io_failure(locate_error!(storage()), &io))?;
        drop(file);
        let index_key = IndexKey::for_batch(range, batch_id, schema.digest())?;
        let sha256 = hash.finalize().iter().map(|byte| format!("{byte:02x}")).collect();
        Ok(EncodedBatch {
            file: temporary,
            table: schema.table().into(),
            batch_id: batch_id.into(),
            bytes,
            sha256,
            index_key,
            digests,
            _permit: permit,
            _spool: self.spool.clone(),
        })
    }
}
/// Its private constructor is reached only after source EOF, checksum, membership and projection validation.
pub struct EncodedBatch {
    file: tempfile::NamedTempFile,
    pub table: String,
    pub batch_id: String,
    pub bytes: u64,
    pub sha256: String,
    pub index_key: IndexKey,
    pub digests: Vec<ExpectedRow>,
    _permit: OwnedSemaphorePermit,
    _spool: Arc<SpoolOwner>,
}
impl EncodedBatch {
    pub fn path(&self) -> &Path {
        self.file.path()
    }
}
fn invalid() -> culprit_core::Error {
    DeliveryProblem::Integrity.error()
}
fn storage() -> culprit_core::Error {
    DeliveryProblem::Storage.error()
}

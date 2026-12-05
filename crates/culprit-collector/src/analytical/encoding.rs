//! One bounded temporary batch at a time. Only complete native EOF verification creates an upload capability.
use crate::failure::{io_failure, io_failure_at, ownership_failure};
use culprit_evidence::analytical::ProjectionCatalog;
use culprit_evidence::analytical::envelope::Envelope;
use culprit_evidence::analytical::evidence::EvidenceDomain;
use culprit_evidence::analytical::indexes::ExpectedRow;
use culprit_evidence::analytical::indexes::IndexKey;
use culprit_evidence::analytical::projection;
use culprit_evidence::analytical::publication::PublicationDomain;
use culprit_evidence::delivery::contract::MAX_RANGE_BYTES;
use culprit_evidence::delivery::range::RangeDomain;
use culprit_evidence::delivery::recovery::{CommittedRange, RecoveryRead, TypedRecoveryRecords};
use culprit_model::Result;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
use culprit_protocol::ExportedRecord;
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
        if !directory.try_exists().map_err(|io| io_failure_at(locate_error!(storage()), &io, directory))? {
            crate::durable_fs::create_directory(directory)
                .map_err(|io| io_failure_at(locate_error!(storage()), &io, directory))?;
        }
        if !fs::symlink_metadata(directory)
            .map_err(|io| io_failure_at(locate_error!(storage()), &io, directory))?
            .file_type()
            .is_dir()
        {
            return Err(locate_error!(invalid()));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(directory, fs::Permissions::from_mode(0o700))
                .map_err(|io| io_failure_at(locate_error!(storage()), &io, directory))?;
        }
        // One owner may clean its abandoned projection files. Native recovery artifacts never enter this directory.
        let lock_path = directory.join("projection-owner.lock");
        match crate::durable_fs::create_file(&lock_path) {
            Ok(_) => (),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => (),
            Err(error) => return Err(io_failure_at(locate_error!(storage()), &error, &lock_path)),
        }
        let lock = crate::durable_fs::own_file(&lock_path)
            .map_err(|cause| ownership_failure(locate_error!(storage()), &cause, &lock_path))?;
        for entry in fs::read_dir(directory).map_err(|io| io_failure_at(locate_error!(storage()), &io, directory))? {
            let entry = entry.map_err(|io| io_failure(locate_error!(storage()), &io))?;
            if entry.file_name().to_string_lossy().starts_with(TEMP_PREFIX) {
                if !entry
                    .file_type()
                    .map_err(|io| io_failure_at(locate_error!(storage()), &io, entry.path()))?
                    .is_file()
                {
                    return Err(locate_error!(invalid()));
                }
                let path = entry.path();
                fs::remove_file(&path).map_err(|io| io_failure_at(locate_error!(storage()), &io, &path))?;
            }
        }
        Ok(Self { directory: directory.into(), _lock: lock })
    }

    fn create_batch(&self) -> Result<tempfile::NamedTempFile> {
        // make_in retains the exclusive create's io::Error. Use its open handle for writing.
        tempfile::Builder::new()
            .prefix(TEMP_PREFIX)
            .make_in(&self.directory, crate::durable_fs::create_file)
            .map_err(|io| io_failure_at(locate_error!(storage()), &io, &self.directory))
    }
}
/// The host supplies the same source and row projection for every batch.
pub type BatchPublication<D> =
    dyn PublicationDomain<<D as RangeDomain>::Source, ExportedRecord<<D as EvidenceDomain>::Row>>;

pub struct BatchEncoder<D: EvidenceDomain> {
    catalog: Arc<dyn ProjectionCatalog>,
    recovery: Arc<dyn RecoveryRead<D>>,
    publication: Arc<BatchPublication<D>>,
    spool: Arc<SpoolOwner>,
    batches: Arc<Semaphore>,
}
impl<D: EvidenceDomain> BatchEncoder<D> {
    /// Use a dedicated scratch directory on a bounded volume, separate from the source outbox.
    pub fn new(
        catalog: Arc<dyn ProjectionCatalog>,
        recovery: Arc<dyn RecoveryRead<D>>,
        scratch: &Path,
        publication: Arc<BatchPublication<D>>,
    ) -> Result<Self> {
        Ok(Self {
            catalog,
            recovery,
            publication,
            spool: Arc::new(SpoolOwner::open(scratch)?),
            batches: Arc::new(Semaphore::new(1)),
        })
    }
    pub async fn encode(&self, range: &CommittedRange<D>, batch_id: &str) -> Result<EncodedBatch> {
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
        let (file, path) = self.spool.create_batch()?.into_parts();
        let mut file = tokio::fs::File::from_std(file);
        let mut rows = TypedRecoveryRecords::<ExportedRecord<D::Row>>::open(self.recovery.as_ref(), batch).await?;
        let mut digests = Vec::with_capacity(batch.rows.len());
        let mut bytes = 0u64;
        let mut hash = Sha256::new();
        while let Some(row) = rows.next().await? {
            let input = envelope.input_in(digests.len() + 1, &row, self.publication.as_ref())?;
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
            path,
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
    path: tempfile::TempPath,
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
        &self.path
    }
}
impl culprit_evidence::analytical::write_store::BatchUpload for EncodedBatch {
    fn path(&self) -> &Path {
        self.path()
    }
    fn table(&self) -> &str {
        &self.table
    }
    fn batch_id(&self) -> &str {
        &self.batch_id
    }
    fn bytes(&self) -> u64 {
        self.bytes
    }
    fn sha256(&self) -> &str {
        &self.sha256
    }
}
fn invalid() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}
fn storage() -> culprit_model::Error {
    DeliveryProblem::Storage.error()
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::error::{FailureClass, IoFailure, StorageCode, local_operation_error_detail};

    #[test]
    fn a_failed_spool_file_create_keeps_the_native_error() {
        let root = tempfile::tempdir().unwrap();
        let mut spool = SpoolOwner::open(root.path()).unwrap();
        spool.directory = root.path().join("private-spool-path-canary").join("missing");
        let cause = crate::durable_fs::create_file(&spool.directory.join("batch")).unwrap_err();
        let error = spool.create_batch().unwrap_err();
        assert_eq!(
            error.diagnostic().unwrap().class,
            Some(FailureClass::Io { kind: IoFailure::NotFound, code: cause.raw_os_error().map(StorageCode::Os) })
        );
        let local = local_operation_error_detail(&error).unwrap();
        assert!(local.contains("private-spool-path-canary"));
        assert!(local.contains(&cause.to_string()));
    }
}

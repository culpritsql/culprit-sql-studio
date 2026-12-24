//! Bounded temporary batches. Only complete native EOF verification creates an upload capability.
use crate::failure::{io_failure, io_failure_at, ownership_failure};
use culprit_evidence::analytical::ProjectionCatalog;
use culprit_evidence::analytical::envelope::Envelope;
use culprit_evidence::analytical::evidence::EvidenceDomain;
use culprit_evidence::analytical::indexes::ExpectedRow;
use culprit_evidence::analytical::indexes::IndexKey;
use culprit_evidence::analytical::projection;
use culprit_evidence::analytical::publication::PublicationDomain;
use culprit_evidence::delivery::contract::MAX_RANGE_BYTES;
use culprit_evidence::delivery::evidence::BatchManifest;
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

const MIB: u64 = 1024 * 1024;
/// Batches are encoded and uploaded side by side while their files together are no larger than the largest one may be.
const MAX_OPEN_MIB: u32 = (MAX_RANGE_BYTES / MIB) as u32;
pub const TEMP_PREFIX: &str = "culprit-analytical-projection-";

struct SpoolOwner {
    directory: PathBuf,
    _lock: crate::durable_fs::FileLock,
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
    /// One permit for each MiB of `allowance` that no file has reserved.
    open: Arc<Semaphore>,
    allowance: u32,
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
            open: Arc::new(Semaphore::new(MAX_OPEN_MIB as usize)),
            allowance: MAX_OPEN_MIB,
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
        // The projection adds columns to every row, so the file of a batch with many small rows is several times larger.
        let share = batch.bytes.div_ceil(MIB).clamp(1, u64::from(self.allowance)) as u32;
        if let Some(encoded) = self.encode_within(share, range, batch).await? {
            return Ok(encoded);
        }
        let alone = self.encode_within(self.allowance, range, batch).await?;
        alone.ok_or_else(|| locate_error!(DeliveryProblem::Capacity.error()))
    }

    /// `None` when the file outgrew its share while no more was free. The file and its permits are gone by then, so
    /// nobody waits for more of them while holding some.
    async fn encode_within(
        &self,
        share: u32,
        range: &CommittedRange<D>,
        batch: &BatchManifest,
    ) -> Result<Option<EncodedBatch>> {
        let batch_id = batch.batch_id.as_str();
        // Declared before the file, so that a file that is given up is deleted before its permits are free.
        let mut permit = self.open.clone().acquire_many_owned(share).await.map_err(|_| locate_error!(storage()))?;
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
            let missing = (bytes.div_ceil(MIB) as usize).saturating_sub(permit.num_permits());
            if missing > 0 {
                let Ok(more) = self.open.clone().try_acquire_many_owned(missing as u32) else {
                    // A write that is still running would keep the file on the disk.
                    file.flush().await.map_err(|io| io_failure(locate_error!(storage()), &io))?;
                    return Ok(None);
                };
                permit.merge(more);
            }
            file.write_all(&wire).await.map_err(|io| io_failure(locate_error!(storage()), &io))?;
            hash.update(&wire);
            digests.push(ExpectedRow::new(projection::digest(&values)?, wire.len())?);
        }
        if digests.len() != batch.rows.len() {
            return Err(locate_error!(invalid(), "delivery.encoding.batch.row_count_matches"));
        }
        file.flush().await.map_err(|io| io_failure(locate_error!(storage()), &io))?;
        drop(file);
        drop(permit.split(permit.num_permits() - bytes.div_ceil(MIB) as usize));
        let index_key = IndexKey::for_batch(range, batch_id, schema.digest())?;
        let sha256 = hash.finalize().iter().map(|byte| format!("{byte:02x}")).collect();
        Ok(Some(EncodedBatch {
            path,
            table: schema.table().into(),
            batch_id: batch_id.into(),
            bytes,
            sha256,
            index_key,
            digests,
            _permit: permit,
            _spool: self.spool.clone(),
        }))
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
    use async_trait::async_trait;
    use culprit_evidence::analytical::{
        catalog::PhysicalCatalog,
        publication::{PublicationRow, PublicationSource},
        schema::ProjectedRow,
        test_support::{FixtureDomain, FixtureRecovery, FixtureRow, FixtureSource, JsonProjection},
    };
    use culprit_evidence::delivery::{
        range::RangeManifest,
        recovery::{PayloadObject, RecoveryReader, reopen},
    };
    use culprit_model::error::{FailureClass, IoFailure, StorageCode, local_operation_error_detail};
    use std::{
        pin::Pin,
        sync::{
            OnceLock,
            atomic::{AtomicUsize, Ordering},
        },
        task::{Context, Poll},
        time::Duration,
    };
    use tokio::io::AsyncRead;

    struct Rows;
    impl PublicationDomain<FixtureSource, ExportedRecord<FixtureRow>> for Rows {
        fn observation(&self, _: PublicationSource<'_, FixtureSource>) -> Result<serde_json::Value> {
            unreachable!()
        }
        fn prepare_row(
            &self,
            input: &mut ProjectedRow,
            row: PublicationRow<'_, FixtureSource, ExportedRecord<FixtureRow>>,
        ) -> Result<()> {
            FixtureDomain::prepare_row(input, row)
        }
    }

    /// What the files take on the disk, against what is reserved for them.
    struct Disk {
        directory: PathBuf,
        open: OnceLock<Arc<Semaphore>>,
        allowance: u32,
    }
    impl Disk {
        fn files(&self) -> Vec<u64> {
            let entries = fs::read_dir(&self.directory).unwrap().map(|entry| entry.unwrap());
            let files = entries.filter(|entry| entry.file_name().to_string_lossy().starts_with(TEMP_PREFIX));
            files.map(|entry| entry.metadata().map_or(0, |file| file.len())).collect()
        }
        fn check(&self) {
            let written = self.files().iter().sum::<u64>();
            let reserved = u64::from(self.allowance) - self.open.get().unwrap().available_permits() as u64;
            assert!(written <= reserved * MIB, "{written} bytes on the disk, {reserved} MiB reserved");
        }
    }

    /// Checks the disk again and again while a batch is read, and lets the others go on in between.
    struct Watched {
        payload: RecoveryReader,
        disk: Arc<Disk>,
        paused: bool,
    }
    impl AsyncRead for Watched {
        fn poll_read(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
            buffer: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            self.disk.check();
            self.paused = !self.paused;
            if self.paused {
                context.waker().wake_by_ref();
                return Poll::Pending;
            }
            let mut part = buffer.take(8 * 1024);
            let read = self.payload.as_mut().poll_read(context, &mut part);
            let count = part.filled().len();
            buffer.advance(count);
            read
        }
    }

    struct Archive {
        captures: Vec<FixtureRecovery>,
        disk: Arc<Disk>,
        opened: AtomicUsize,
    }
    #[async_trait]
    impl RecoveryRead<FixtureDomain> for Archive {
        fn id(&self) -> &str {
            self.captures[0].id()
        }
        async fn load(&self, range_id: &str) -> Result<RangeManifest<FixtureDomain>> {
            let held = self.captures.iter().find(|capture| capture.manifest.range_id == range_id);
            held.unwrap().load(range_id).await
        }
        async fn capture_manifest(&self, _: &culprit_model::CaptureIdentity) -> Result<RangeManifest<FixtureDomain>> {
            unreachable!()
        }
        async fn open_object(&self, batch: &PayloadObject) -> Result<RecoveryReader> {
            self.opened.fetch_add(1, Ordering::SeqCst);
            let held = self.captures.iter().find(|capture| capture.manifest.batches[0].object == batch.object);
            let payload = held.unwrap().open_object(batch).await?;
            Ok(Box::pin(Watched { payload, disk: self.disk.clone(), paused: false }))
        }
    }

    /// Encodes all batches at once, each with a file of more than 3 MiB from less than 1 MiB. Returns how often one was
    /// read.
    async fn encode_side_by_side(batches: u32, allowance: u32) -> usize {
        const ROWS: u32 = 2_000;
        let root = tempfile::tempdir().unwrap();
        let catalog = Arc::new(PhysicalCatalog::<JsonProjection>::new().unwrap());
        let captures = (1..=batches)
            .map(|sequence| FixtureRecovery::with_rows("file:warehouse", &*catalog, sequence, ROWS).unwrap())
            .collect::<Vec<_>>();
        let disk = Arc::new(Disk { directory: root.path().into(), open: OnceLock::new(), allowance });
        let archive = Arc::new(Archive { captures, disk: disk.clone(), opened: AtomicUsize::new(0) });
        let mut encoder = BatchEncoder::new(catalog, archive.clone(), root.path(), Arc::new(Rows)).unwrap();
        encoder.open = Arc::new(Semaphore::new(allowance as usize));
        encoder.allowance = allowance;
        disk.open.set(encoder.open.clone()).unwrap();

        let (archive, encoder, disk) = (&archive, &encoder, &disk);
        let encoded = archive.captures.iter().map(|capture| async move {
            let range = reopen(&**archive, &capture.manifest.range_id).await.unwrap();
            let batch = &capture.manifest.batches[0];
            let encoded = encoder.encode(&range, &batch.batch_id).await.unwrap();
            assert!(batch.bytes < MIB && encoded.bytes > 3 * MIB, "{} from {} bytes", encoded.bytes, batch.bytes);
            assert_eq!(fs::metadata(encoded.path()).unwrap().len(), encoded.bytes);
            assert_eq!(encoded._permit.num_permits() as u64, encoded.bytes.div_ceil(MIB));
            // Its upload.
            tokio::time::sleep(Duration::from_millis(20)).await;
            disk.check();
        });
        let all = futures_util::future::join_all(encoded);
        tokio::time::timeout(Duration::from_secs(120), all).await.expect("no batch waits for another one for ever");
        assert_eq!((disk.files(), encoder.open.available_permits()), (vec![], allowance as usize));
        archive.opened.load(Ordering::SeqCst)
    }

    #[tokio::test]
    async fn files_that_outgrow_their_source_stay_within_what_is_reserved_for_them() {
        assert_eq!(encode_side_by_side(4, 32).await, 4, "there is room for all of them");
        assert!(encode_side_by_side(4, 9).await > 4, "some have to start again");
    }

    #[tokio::test]
    async fn two_batches_that_outgrow_their_share_together_finish_one_after_the_other() {
        assert!(encode_side_by_side(2, 5).await > 2, "at least one of them starts again");
    }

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

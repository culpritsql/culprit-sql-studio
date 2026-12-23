//! Fenced recovery writer, composed over the sole immutable recovery reader.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod files;
mod recovery;
#[cfg(test)]
mod tests;
mod watched;
use async_trait::async_trait;
use culprit_collector::delivery::recovery::{RangeManifest, RecoveryStore};
use culprit_evidence::delivery::contract::*;
use culprit_evidence::delivery::coverage::coverage_key;
use culprit_evidence::delivery::evidence::*;
use culprit_evidence::delivery::object_store::{TypedRecoveryReader, encode, read_bytes, validate_payload};
use culprit_evidence::delivery::object_store::{state::*, transport::*};
use culprit_evidence::delivery::{heads::DiagnosticCompletion, originals::OriginalHistoryPointer};
use culprit_evidence::delivery::{mutations::*, recovery::*};
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::plan::digest;
use culprit_model::{Result, locate_error};
use culprit_protocol::{DiagnosticCaptureRef, RangeDomain};
use sha2::{Digest, Sha256};
use std::{path::Path, sync::Arc};
use tokio::io::{AsyncRead, AsyncReadExt};
use watched::Watched;
fn integrity() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}
fn transport_error() -> culprit_model::Error {
    DeliveryProblem::Transport.error()
}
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

pub struct ObjectRecoveryStore<P: RecoveryPolicy> {
    reader: TypedRecoveryReader<P::Domain>,
    transport: Arc<Watched>,
    root_writer: tokio::sync::Mutex<()>,
    /// The newest commit whose indexes this process has written or checked.
    indexed: std::sync::Mutex<Option<CommitIndex>>,
}

/// One local writer owns the read, change and conditional write. The remote ETag
/// and owner fence still protect us from another process replacing this owner.
struct RootUpdate<'a, P: RecoveryPolicy> {
    store: &'a ObjectRecoveryStore<P>,
    _guard: tokio::sync::MutexGuard<'a, ()>,
    root: Root,
    etag: String,
}

impl<P: RecoveryPolicy> RootUpdate<'_, P> {
    async fn save(self) -> Result<Root> {
        self.root.validate(self.store.reader.contract())?;
        let bytes = encode(&self.root, MAX_ROOT_BYTES)?;
        match self.store.transport.put(ROOT_KEY, bytes, WriteCondition::Matches(&self.etag)).await? {
            ObjectWrite::Written => Ok(self.root),
            ObjectWrite::ConditionNotMet => Err(locate_error!(DeliveryProblem::Conflict.error())),
        }
    }
}
impl<P: RecoveryPolicy> std::ops::Deref for ObjectRecoveryStore<P> {
    type Target = TypedRecoveryReader<P::Domain>;
    fn deref(&self) -> &Self::Target {
        &self.reader
    }
}
impl<P: RecoveryPolicy> ObjectRecoveryStore<P> {
    /// Explicit provisioning. Opening a missing namespace never silently creates a replacement history.
    pub async fn create(transport: Arc<dyn ObjectTransport>, contract: Contract) -> Result<Self> {
        let transport = Arc::new(Watched::new(transport));
        let root = Root::new(contract.clone())?;
        let bytes = encode(&root, MAX_ROOT_BYTES)?;
        if !matches!(transport.put(ROOT_KEY, bytes, WriteCondition::Absent).await?, ObjectWrite::Written) {
            return Err(locate_error!(DeliveryProblem::Conflict.error()));
        }
        let reader = TypedRecoveryReader::from_namespace(transport.clone(), contract, root.store_id)?;
        Ok(Self::new(reader, transport))
    }

    fn new(reader: TypedRecoveryReader<P::Domain>, transport: Arc<Watched>) -> Self {
        Self { reader, transport, root_writer: tokio::sync::Mutex::new(()), indexed: std::sync::Mutex::default() }
    }

    async fn begin_update(&self) -> Result<RootUpdate<'_, P>> {
        let guard = self.root_writer.lock().await;
        let (root, etag) = self.root().await?;
        Ok(RootUpdate { store: self, _guard: guard, root, etag })
    }
    /// Call once during explicit owner startup. There is no lease-expiry takeover or automatic reacquisition.
    pub async fn acquire(&self) -> Result<Fence> {
        let mut update = self.begin_update().await?;
        update.root.epoch = update.root.epoch.checked_add(1).ok_or_else(|| locate_error!(integrity()))?;
        let token = crate::durable_fs::random_id()?;
        update.root.token = Some(token.clone());
        let root = update.save().await?;
        Fence::issued(root.epoch, token, self.reader.id().to_owned())
    }
    pub async fn checkpoint(&self, key: &str) -> Result<Option<String>> {
        Ok(self.root().await?.0.checkpoints.get(key).cloned())
    }
    async fn immutable(&self, key: &str, bytes: Vec<u8>) -> Result<()> {
        let expected = digest(&bytes);
        let count = bytes.len();
        match self.transport.put(key, bytes, WriteCondition::Absent).await? {
            ObjectWrite::Written => Ok(()),
            ObjectWrite::ConditionNotMet => {
                let value = self
                    .transport
                    .get(key)
                    .await?
                    .ok_or_else(|| locate_error!(integrity(), "delivery.object_store.immutable.object_exists"))?;
                let existing = read_bytes(value, count).await?;
                if existing.len() != count || digest(&existing) != expected {
                    return Err(locate_error!(integrity(), "delivery.object_store.immutable.contents_match"));
                }
                Ok(())
            }
        }
    }
    async fn verify_payload(&self, batch: &PayloadObject) -> Result<()> {
        validate_payload(batch)?;
        if batch.is_empty() {
            return Ok(());
        }
        let value = self
            .transport
            .get(&batch.object)
            .await?
            .ok_or_else(|| locate_error!(integrity(), "delivery.object_store.payload.exists"))?;
        if value.bytes != batch.bytes {
            return Err(locate_error!(integrity(), "delivery.object_store.payload.advertised_size_matches"));
        }
        check_payload(value.body, batch).await
    }
    /// A crash can leave the newest commit without its indexes, so the next one writes them first. One that this
    /// process has indexed needs no second look.
    async fn repair_indexes(&self, root: &Root) -> Result<()> {
        let Some(head) = &root.head else {
            return Ok(());
        };
        if root.indexed_order == head.order || self.is_indexed(head) {
            return Ok(());
        }
        let manifest = self.manifest(head).await?;
        self.write_indexes(root, head, &manifest).await
    }
    fn is_indexed(&self, head: &CommitIndex) -> bool {
        self.indexed.lock().is_ok_and(|indexed| indexed.as_ref() == Some(head))
    }
    async fn write_indexes(&self, root: &Root, head: &CommitIndex, manifest: &RangeManifest<P::Domain>) -> Result<()> {
        let bytes = encode(head, MAX_INDEX_BYTES)?;
        self.immutable(&head.range_key(), bytes.clone()).await?;
        self.immutable(&head.order_key(), bytes.clone()).await?;
        let range = P::Domain::captured_range(&manifest.source)?;
        if let Some(key) = coverage_key(&range)? {
            let key = format!("coverage/{key}.json");
            if matches!(self.transport.put(&key, bytes, WriteCondition::Absent).await?, ObjectWrite::ConditionNotMet) {
                let existing = self
                    .index(&key, root)
                    .await?
                    .ok_or_else(|| locate_error!(integrity(), "delivery.object_store.coverage.index_exists"))?;
                self.capture_for_index(&existing, &range, root).await?;
            }
        }
        if let Ok(mut indexed) = self.indexed.lock() {
            *indexed = Some(head.clone());
        }
        Ok(())
    }

    pub async fn open(transport: Arc<dyn ObjectTransport>, contract: Contract) -> Result<Self> {
        let transport = Arc::new(Watched::new(transport));
        let reader = TypedRecoveryReader::open(transport.clone(), contract).await?;
        Ok(Self::new(reader, transport))
    }
}

async fn check_payload(mut reader: impl AsyncRead + Unpin, batch: &PayloadObject) -> Result<()> {
    let mut hash = Sha256::new();
    let mut total = 0u64;
    let mut buffer = vec![0u8; culprit_evidence::delivery::object::RECOVERY_CHUNK_BYTES];
    loop {
        let count = reader.read(&mut buffer).await.map_err(|_| locate_error!(transport_error()))?;
        if count == 0 {
            break;
        }
        total = total
            .checked_add(count as u64)
            .filter(|total| *total <= batch.bytes)
            .ok_or_else(|| locate_error!(integrity(), "delivery.object_store.payload.read_size_bounded"))?;
        hash.update(&buffer[..count]);
    }
    let hash = hash.finalize().iter().map(|byte| format!("{byte:02x}")).collect::<String>();
    if total != batch.bytes || hash != batch.sha256 {
        return Err(locate_error!(integrity(), "delivery.object_store.payload.bytes_and_digest_match"));
    }
    Ok(())
}

#[async_trait]
impl<P: RecoveryPolicy> culprit_collector::delivery::recovery::StreamCheckpointRead for ObjectRecoveryStore<P> {
    fn store_id(&self) -> &str {
        self.reader.id()
    }
    async fn stream_checkpoint(&self, key: &str) -> Result<Option<String>> {
        self.checkpoint(key).await
    }
}

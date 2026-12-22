//! Existing fenced recovery writer, composed over the sole immutable recovery reader.
use culprit_evidence::delivery::{mutations::*, recovery::*};
use culprit_model::locate_error;
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod memory_fixture;
mod recovery;
#[cfg(test)]
pub(crate) mod tests;
use super::recovery::*;
use culprit_core::evidence::ObjectRecoveryReader;
use culprit_evidence::delivery::contract::*;
use culprit_evidence::delivery::coverage::coverage_key;
use culprit_evidence::delivery::evidence::*;
use culprit_evidence::delivery::object_store::encode;
use culprit_evidence::delivery::object_store::read_bytes;
use culprit_evidence::delivery::object_store::state::*;
use culprit_evidence::delivery::object_store::transport::*;
use culprit_evidence::delivery::object_store::validate_payload;
use culprit_model::Result;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::plan::digest;
use sha2::{Digest, Sha256};
use std::{path::Path, sync::Arc};
use tokio::io::AsyncReadExt;
fn integrity() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}
fn transport_error() -> culprit_model::Error {
    DeliveryProblem::Transport.error()
}
pub struct ObjectRecoveryStore {
    reader: ObjectRecoveryReader,
    transport: Arc<dyn ObjectTransport>,
    root_writer: tokio::sync::Mutex<()>,
}

/// One local writer owns the read, change and conditional write. The remote ETag
/// and owner fence still protect us from another process replacing this owner.
struct RootUpdate<'a> {
    store: &'a ObjectRecoveryStore,
    _guard: tokio::sync::MutexGuard<'a, ()>,
    root: Root,
    etag: String,
}

impl RootUpdate<'_> {
    async fn save(self) -> Result<Root> {
        self.root.validate(self.store.reader.contract())?;
        let bytes = encode(&self.root, MAX_ROOT_BYTES)?;
        match self.store.transport.put(ROOT_KEY, bytes, WriteCondition::Matches(&self.etag)).await? {
            ObjectWrite::Written => Ok(self.root),
            ObjectWrite::ConditionNotMet => Err(locate_error!(DeliveryProblem::Conflict.error())),
        }
    }
}
impl std::ops::Deref for ObjectRecoveryStore {
    type Target = ObjectRecoveryReader;
    fn deref(&self) -> &Self::Target {
        &self.reader
    }
}
impl ObjectRecoveryStore {
    /// Explicit provisioning. Opening a missing namespace never silently creates a replacement history.
    pub async fn create(transport: Arc<dyn ObjectTransport>, contract: Contract) -> Result<Self> {
        let root = Root::new(contract.clone())?;
        let bytes = encode(&root, MAX_ROOT_BYTES)?;
        if !matches!(transport.put(ROOT_KEY, bytes, WriteCondition::Absent).await?, ObjectWrite::Written) {
            return Err(locate_error!(DeliveryProblem::Conflict.error()));
        }
        let reader = ObjectRecoveryReader::from_namespace(transport.clone(), contract, root.store_id)?;
        Ok(Self::new(reader, transport))
    }

    fn new(reader: ObjectRecoveryReader, transport: Arc<dyn ObjectTransport>) -> Self {
        Self { reader, transport, root_writer: tokio::sync::Mutex::new(()) }
    }

    async fn begin_update(&self) -> Result<RootUpdate<'_>> {
        let guard = self.root_writer.lock().await;
        let (root, etag) = self.root().await?;
        Ok(RootUpdate { store: self, _guard: guard, root, etag })
    }
    /// Call once during explicit owner startup. There is no lease-expiry takeover or automatic reacquisition.
    pub async fn acquire(&self) -> Result<Fence> {
        let mut update = self.begin_update().await?;
        update.root.epoch = update.root.epoch.checked_add(1).ok_or_else(|| locate_error!(integrity()))?;
        let token = crate::collector::durable_fs::random_id()?;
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
        let value = self
            .transport
            .get(&batch.object)
            .await?
            .ok_or_else(|| locate_error!(integrity(), "delivery.object_store.payload.exists"))?;
        if value.bytes != batch.bytes {
            return Err(locate_error!(integrity(), "delivery.object_store.payload.advertised_size_matches"));
        }
        let mut reader = value.body;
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
    async fn repair_indexes(&self, root: &Root) -> Result<()> {
        let Some(head) = &root.head else {
            return Ok(());
        };
        if root.indexed_order == head.order {
            return Ok(());
        }
        let bytes = encode(head, MAX_INDEX_BYTES)?;
        self.immutable(&head.range_key(), bytes.clone()).await?;
        self.immutable(&head.order_key(), bytes.clone()).await?;
        let manifest = self.manifest(head).await?;
        let range = manifest.source.captured_range()?;
        let Some(key) = coverage_key(&range)? else {
            return Ok(());
        };
        let key = format!("coverage/{key}.json");
        match self.transport.put(&key, bytes, WriteCondition::Absent).await? {
            ObjectWrite::Written => Ok(()),
            ObjectWrite::ConditionNotMet => {
                let existing = self
                    .index(&key, root)
                    .await?
                    .ok_or_else(|| locate_error!(integrity(), "delivery.object_store.coverage.index_exists"))?;
                self.capture_for_index(&existing, &range, root).await.map(|_| ())
            }
        }
    }

    pub async fn open(transport: Arc<dyn ObjectTransport>, contract: Contract) -> Result<Self> {
        let reader = ObjectRecoveryReader::open(transport.clone(), contract).await?;
        Ok(Self::new(reader, transport))
    }
}

#[async_trait::async_trait]
impl culprit_collector::delivery::recovery::StreamCheckpointRead for ObjectRecoveryStore {
    fn store_id(&self) -> &str {
        self.reader.id()
    }
    async fn stream_checkpoint(&self, key: &str) -> Result<Option<String>> {
        self.checkpoint(key).await
    }
}

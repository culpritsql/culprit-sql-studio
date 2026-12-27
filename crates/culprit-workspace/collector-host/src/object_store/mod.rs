//! Fenced recovery writer, composed over the sole immutable recovery reader.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod files;
mod numbers;
mod plans;
mod recovery;
#[cfg(test)]
mod tests;
mod watched;
use async_trait::async_trait;
use culprit_collector::delivery::recovery::{RangeManifest, RecoveryStore, is_lost};
use culprit_evidence::delivery::contract::*;
use culprit_evidence::delivery::coverage::coverage_key;
use culprit_evidence::delivery::evidence::*;
use culprit_evidence::delivery::object_store::{TypedRecoveryReader, encode, read_bytes, validate_payload};
use culprit_evidence::delivery::object_store::{state::*, transport::*};
use culprit_evidence::delivery::{heads::DiagnosticCompletion, originals::*};
use culprit_evidence::delivery::{mutations::*, recovery::*};
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::plan::digest;
use culprit_model::{Result, locate_error};
use culprit_protocol::{DiagnosticCaptureRef, RangeDomain};
use sha2::{Digest, Sha256};
use std::{
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};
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
    async fn validate_staged_in(
        roster: Option<&culprit_model::Roster>,
        store: &dyn RecoveryStore<Self::Domain>,
        manifest: &RangeManifest<Self::Domain>,
    ) -> Result<Vec<OriginalHistoryPointer>> {
        let _ = roster;
        Self::validate_staged(store, manifest).await
    }
}

pub struct ObjectRecoveryStore<P: RecoveryPolicy> {
    reader: TypedRecoveryReader<P::Domain>,
    transport: Arc<Watched>,
    roster: Option<Arc<culprit_model::Roster>>,
    /// The root and its ETag as this process last saw them. Only a conditional write proves that they are still the
    /// archive's, so whoever answers without one reads the root itself.
    kept_root: tokio::sync::Mutex<Option<(Root, String)>>,
    /// The newest commit has its indexes. Until this owner knows it, the next commit looks after them.
    indexed: AtomicBool,
    undelivered: AtomicU64,
    root_bytes: AtomicU64,
    numbers: numbers::CommitNumbers,
    plan_writers: plans::ScopeWriters,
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
        if !matches!(transport.put(ROOT_KEY, bytes, WriteCondition::Absent).await?, ObjectWrite::Written(_)) {
            return Err(locate_error!(DeliveryProblem::Conflict.error()));
        }
        let reader = TypedRecoveryReader::from_namespace(transport.clone(), contract, root.store_id)?;
        Ok(Self::new(reader, transport))
    }

    fn new(reader: TypedRecoveryReader<P::Domain>, transport: Arc<Watched>) -> Self {
        let (kept_root, indexed, undelivered, root_bytes, numbers) = Default::default();
        Self {
            reader,
            transport,
            roster: None,
            kept_root,
            indexed,
            undelivered,
            root_bytes,
            numbers,
            plan_writers: Default::default(),
        }
    }
    pub fn with_roster(mut self, roster: Arc<culprit_model::Roster>) -> Self {
        self.roster = Some(roster);
        self
    }
    /// How many ranges the warehouse didn't have when this owner last wrote the root, which it does before anything
    /// else. Asks nobody, so an archive that is silent holds nobody up.
    pub fn undelivered(&self) -> u64 {
        self.undelivered.load(Ordering::SeqCst)
    }
    /// The size of the root that this owner last wrote. Every commit writes all of it again.
    pub fn root_bytes(&self) -> u64 {
        self.root_bytes.load(Ordering::SeqCst)
    }

    /// One local writer at a time changes the root. The remote ETag and the owner fence protect us from another process
    /// that replaces this owner. Whatever fails on the kept root is tried once more on the root itself. A write without
    /// a clear answer is not repeated, and leaves no kept root.
    async fn update_root<T: Send>(&self, change: impl Fn(&mut Root) -> Result<T> + Send) -> Result<T> {
        let mut kept = self.kept_root.lock().await;
        let mut first = kept.take();
        loop {
            let was_kept = first.is_some();
            let (mut root, etag) = match first.take() {
                Some(known) => known,
                None => self.root().await?,
            };
            let changed = change(&mut root).and_then(|value| {
                root.validate(self.reader.contract())?;
                Ok((value, encode(&root, MAX_ROOT_BYTES)?))
            });
            let refused = match changed {
                Ok((value, bytes)) => {
                    let size = bytes.len() as u64;
                    match self.transport.put(ROOT_KEY, bytes, WriteCondition::Matches(&etag)).await? {
                        ObjectWrite::Written(etag) => {
                            self.undelivered.store(root.pending.unpublished(), Ordering::SeqCst);
                            self.root_bytes.store(size, Ordering::SeqCst);
                            *kept = etag.map(|etag| (root, etag));
                            return Ok(value);
                        }
                        ObjectWrite::ConditionNotMet => locate_error!(DeliveryProblem::Conflict.error()),
                    }
                }
                Err(error) => error,
            };
            if !was_kept {
                return Err(refused);
            }
        }
    }
    /// What the kept root says, or the root itself if there is none. Only a commit may follow from the answer: its
    /// conditional write fails when the kept root is no longer the archive's.
    async fn last_known<T: Send>(&self, answer: impl Fn(&Root) -> T + Send) -> Result<T> {
        let mut kept = self.kept_root.lock().await;
        let known = match kept.take() {
            Some(known) => known,
            None => self.root().await?,
        };
        let answer = answer(&known.0);
        *kept = Some(known);
        Ok(answer)
    }
    /// Whether the archive has an index of this range, or its root names it.
    async fn may_have(&self, range_id: &str) -> Result<bool> {
        let is_head = self.last_known(|root| root.head_id() == Some(range_id)).await?;
        Ok(is_head || self.saved_range_index(range_id).await?.is_some())
    }
    /// Call once during explicit owner startup. There is no lease-expiry takeover or automatic reacquisition.
    pub async fn acquire(&self) -> Result<Fence> {
        let token = crate::durable_fs::random_id()?;
        let take_over = |root: &mut Root| {
            root.epoch = root.epoch.checked_add(1).ok_or_else(|| locate_error!(integrity()))?;
            root.token = Some(token.clone());
            Ok(root.epoch)
        };
        let epoch = self.update_root(take_over).await?;
        self.indexed.store(false, Ordering::SeqCst);
        Fence::issued(epoch, token, self.reader.id().to_owned())
    }
    pub async fn checkpoint(&self, key: &str) -> Result<Option<String>> {
        Ok(self.root().await?.0.checkpoints.get(key).cloned())
    }
    async fn immutable(&self, key: &str, bytes: Vec<u8>) -> Result<()> {
        let expected = digest(&bytes);
        let count = bytes.len();
        match self.transport.put(key, bytes, WriteCondition::Absent).await? {
            ObjectWrite::Written(_) => Ok(()),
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
        let reader = self.reader.open_object(batch).await?;
        check_payload(reader, batch).await
    }
    /// A crash can leave the newest commit without its indexes, so the next one writes them first.
    async fn repair_indexes(&self) -> Result<()> {
        if self.indexed.load(Ordering::SeqCst) {
            return Ok(());
        }
        let (root, _) = self.root().await?;
        let Some(head) = root.head.as_ref().filter(|head| root.indexed_order != head.order) else {
            return Ok(());
        };
        match self.manifest(head).await {
            Ok(manifest) => self.write_indexes(head, Some(&manifest)).await,
            // Later ranges don't wait for a manifest that is gone.
            Err(error) if is_lost(&error) => self.write_indexes(head, None).await,
            Err(error) => Err(error),
        }
    }
    /// All of them have to be there before the next commit. Without its manifest nobody knows what a range covers.
    async fn write_indexes(&self, head: &CommitIndex, manifest: Option<&RangeManifest<P::Domain>>) -> Result<()> {
        let bytes = encode(head, MAX_INDEX_BYTES)?;
        let (range_key, order_key) = (head.range_key(), head.order_key());
        tokio::try_join!(
            self.immutable(&range_key, bytes.clone()),
            self.immutable(&order_key, bytes.clone()),
            async {
                match manifest {
                    Some(manifest) => self.write_coverage(manifest, bytes.clone()).await,
                    None => Ok(()),
                }
            }
        )?;
        self.indexed.store(true, Ordering::SeqCst);
        Ok(())
    }
    async fn write_coverage(&self, manifest: &RangeManifest<P::Domain>, index: Vec<u8>) -> Result<()> {
        let range = P::Domain::captured_range(&manifest.source)?;
        let Some(key) = coverage_key(&range)? else { return Ok(()) };
        let key = format!("coverage/{key}.json");
        if matches!(self.transport.put(&key, index, WriteCondition::Absent).await?, ObjectWrite::ConditionNotMet) {
            let (root, _) = self.root().await?;
            let existing = self
                .index(&key, &root)
                .await?
                .ok_or_else(|| locate_error!(integrity(), "delivery.object_store.coverage.index_exists"))?;
            self.capture_for_index(&existing, &range, &root).await?;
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
        let count = reader.read(&mut buffer).await.map_err(|error| {
            culprit_evidence::delivery::object::recovery_read_error(error, DeliveryProblem::Transport)
        })?;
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

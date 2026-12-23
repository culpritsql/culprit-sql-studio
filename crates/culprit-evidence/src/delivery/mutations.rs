//! Explicit recovery mutation capability; read-only callers receive only RecoveryRead.
use super::{
    contract::*,
    range::{RangeDomain, RangeManifest},
    recovery::*,
};
use async_trait::async_trait;
use culprit_model::Result;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
use std::{path::Path, sync::Arc};
/// Returned by the recovery provider. Implementations must fence every authoritative mutation against this epoch.
#[derive(Clone)]
pub struct Fence {
    epoch: u64,
    token: String,
    store_id: String,
}
impl Fence {
    pub fn issued(epoch: u64, token: String, store_id: String) -> Result<Self> {
        if epoch == 0 || !bounded_id(&token) || !valid_digest(&store_id) {
            return Err(locate_error!(DeliveryProblem::Integrity.error()));
        }
        Ok(Self { epoch, token, store_id })
    }
    pub fn epoch(&self) -> u64 {
        self.epoch
    }
    pub fn token(&self) -> &str {
        &self.token
    }
    pub fn store_id(&self) -> &str {
        &self.store_id
    }
}
#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StagedBatch {
    pub store_id: String,
    pub object: String,
    pub sha256: String,
    pub bytes: u64,
}
#[derive(Clone)]
pub struct CommitReceipt {
    pub store_id: String,
    pub manifest_digest: String,
    pub head: String,
}

#[async_trait]
pub trait RecoveryWrite<D: RangeDomain>: RecoveryRead<D> {
    async fn stage(&self, batch: &PayloadObject, path: &Path) -> Result<StagedBatch>;
    /// The receipt of a range that the store already has. Its commit may have been another process's, or one of this
    /// process whose answer was lost.
    async fn earlier_commit(&self, fence: &Fence, manifest: &RangeManifest<D>) -> Result<Option<CommitReceipt>>;
    /// Reads every payload back and stores the manifest. Several ranges may do this at the same time, and each of them
    /// again after a failure.
    async fn prepare(&self, manifest: &RangeManifest<D>, staged: &[StagedBatch]) -> Result<()>;
    /// Appends a prepared range that had no earlier commit. One range follows the other.
    async fn commit(
        &self,
        fence: &Fence,
        expected_head: Option<&str>,
        range: &PreparedCommit<D>,
    ) -> Result<CommitReceipt>;
}
/// The store has given back every payload of this range, or it had committed it before. Only `prepare_commit` and
/// `find_commit` can say so.
pub struct PreparedCommit<D: RangeDomain> {
    manifest: Arc<RangeManifest<D>>,
    digest: String,
    earlier: Option<CommitReceipt>,
}
impl<D: RangeDomain> PreparedCommit<D> {
    pub fn manifest(&self) -> &RangeManifest<D> {
        &self.manifest
    }
    pub fn digest(&self) -> &str {
        &self.digest
    }
    pub fn was_committed(&self) -> bool {
        self.earlier.is_some()
    }
}
pub async fn stage_payload<D: RangeDomain>(
    store: &dyn RecoveryWrite<D>,
    payload: &PayloadObject,
    path: &Path,
) -> Result<StagedBatch> {
    let receipt = store.stage(payload, path).await?;
    check_staged(store.id(), payload, &receipt)?;
    Ok(receipt)
}
fn check_staged(store: &str, batch: &PayloadObject, receipt: &StagedBatch) -> Result<()> {
    if receipt.store_id != store
        || receipt.object != batch.object
        || receipt.sha256 != batch.sha256
        || receipt.bytes != batch.bytes
    {
        return Err(locate_error!(DeliveryProblem::Integrity.error(), "evidence.staged_batch.receipt_binding"));
    }
    Ok(())
}
pub async fn commit_staged<D: RangeDomain>(
    store: &dyn RecoveryWrite<D>,
    fence: &Fence,
    expected_head: Option<&str>,
    manifest: Arc<RangeManifest<D>>,
    staged: &[StagedBatch],
) -> Result<CommittedRange<D>> {
    let prepared = prepare_commit(store, fence, manifest, staged).await?;
    commit_prepared(store, fence, expected_head, prepared).await
}
pub async fn find_commit<D: RangeDomain>(
    store: &dyn RecoveryWrite<D>,
    fence: &Fence,
    manifest: &Arc<RangeManifest<D>>,
) -> Result<Option<PreparedCommit<D>>> {
    manifest.validate()?;
    if store.id() != fence.store_id() {
        return Err(locate_error!(DeliveryProblem::Fenced.error()));
    }
    let Some(earlier) = store.earlier_commit(fence, manifest).await? else { return Ok(None) };
    Ok(Some(PreparedCommit { manifest: manifest.clone(), digest: manifest.digest()?, earlier: Some(earlier) }))
}
pub async fn prepare_commit<D: RangeDomain>(
    store: &dyn RecoveryWrite<D>,
    fence: &Fence,
    manifest: Arc<RangeManifest<D>>,
    staged: &[StagedBatch],
) -> Result<PreparedCommit<D>> {
    if let Some(found) = find_commit(store, fence, &manifest).await? {
        return Ok(found);
    }
    let payloads = manifest.payloads().collect::<Vec<_>>();
    if staged.len() != payloads.len() {
        return Err(locate_error!(DeliveryProblem::Integrity.error(), "evidence.staged_commit.batch_count"));
    }
    for (batch, receipt) in payloads.iter().zip(staged) {
        check_staged(store.id(), batch, receipt)?;
    }
    store.prepare(&manifest, staged).await?;
    let digest = manifest.digest()?;
    Ok(PreparedCommit { manifest, digest, earlier: None })
}
/// An earlier commit counts, whatever the head is now.
pub async fn commit_prepared<D: RangeDomain>(
    store: &dyn RecoveryWrite<D>,
    fence: &Fence,
    expected_head: Option<&str>,
    range: PreparedCommit<D>,
) -> Result<CommittedRange<D>> {
    let receipt = match &range.earlier {
        Some(receipt) => receipt.clone(),
        None => store.commit(fence, expected_head, &range).await?,
    };
    let PreparedCommit { manifest, digest, .. } = range;
    if receipt.store_id != store.id() || receipt.manifest_digest != digest || receipt.head != manifest.range_id {
        return Err(locate_error!(DeliveryProblem::Integrity.error(), "evidence.staged_commit.receipt_binding"));
    }
    Ok(CommittedRange::acknowledged(manifest, receipt.store_id, digest))
}

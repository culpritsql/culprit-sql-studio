//! Read-only committed recovery capabilities. No local journal, source or scheduler is linked here.
use super::evidence::BatchManifest;
pub use super::object::TypedRecoveryRecords;
use super::range::{RangeDomain, RangeManifest};
use async_trait::async_trait;
use culprit_model::Result;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
use culprit_model::plan::{REDACTION_VERSION, digest};
use culprit_protocol::TelemetryStream;
use std::{pin::Pin, sync::Arc};
/// The recovery provider owns transport; common consumers bound and verify the stream at EOF.
pub type RecoveryReader = Pin<Box<dyn tokio::io::AsyncRead + Send>>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PayloadObject {
    pub object: String,
    pub sha256: String,
    pub bytes: u64,
}
impl PayloadObject {
    /// The batch digest and length describe the original NDJSON, even when plans are shared.
    pub fn batch_key(stream: TelemetryStream, scope: &str, sha256: &str) -> String {
        if stream == TelemetryStream::PlanDefinitions {
            let domain = digest(format!("plan-bodies-v1/{REDACTION_VERSION}/{scope}").as_bytes());
            format!("plan-batches/{domain}/{sha256}.json")
        } else {
            format!("payloads/{sha256}.ndjson")
        }
    }

    pub fn plan_scope(&self) -> Option<&str> {
        let (scope, name) = self.object.strip_prefix("plan-batches/")?.split_once('/')?;
        (culprit_model::valid_digest(scope) && name.strip_suffix(".json") == Some(self.sha256.as_str()))
            .then_some(scope)
    }

    /// Its digest says all there is to know about it, so a store neither keeps it nor asks for it.
    pub fn is_empty(&self) -> bool {
        self.bytes == 0
    }
}
impl From<&BatchManifest> for PayloadObject {
    fn from(batch: &BatchManifest) -> Self {
        Self { object: batch.object.clone(), sha256: batch.sha256.clone(), bytes: batch.bytes }
    }
}

#[async_trait]
pub trait RecoveryRead<D: RangeDomain>: Send + Sync {
    fn id(&self) -> &str;
    async fn load(&self, range_id: &str) -> Result<RangeManifest<D>>;
    async fn capture_manifest(&self, capture: &culprit_model::CaptureIdentity) -> Result<RangeManifest<D>>;
    async fn open_object(&self, batch: &PayloadObject) -> Result<RecoveryReader>;
}
/// Deliberately not deserializable: reopening a journal requires asking the recovery store for the committed manifest.
#[derive(Clone)]
pub struct CommittedRange<D: RangeDomain> {
    manifest: Arc<RangeManifest<D>>,
    store_id: String,
    digest: String,
}
impl<D: RangeDomain> CommittedRange<D> {
    pub(crate) fn acknowledged(manifest: Arc<RangeManifest<D>>, store_id: String, digest: String) -> Self {
        Self { manifest, store_id, digest }
    }
    pub fn manifest(&self) -> &RangeManifest<D> {
        &self.manifest
    }
    pub fn store_id(&self) -> &str {
        &self.store_id
    }
    pub fn manifest_digest(&self) -> &str {
        &self.digest
    }
}
/// Authenticated range metadata available to a physical reader, independent of the capture domain.
pub trait RangeProof: sealed::Committed + Send + Sync {
    fn contract(&self) -> &super::contract::Contract;
    fn range_id(&self) -> &str;
    fn manifest_digest(&self) -> &str;
    fn batches(&self) -> &[BatchManifest];
}

mod sealed {
    pub trait Committed {}
    impl<D: super::RangeDomain> Committed for super::CommittedRange<D> {}
}

impl<D: RangeDomain> RangeProof for CommittedRange<D> {
    fn contract(&self) -> &super::contract::Contract {
        &self.manifest.contract
    }

    fn range_id(&self) -> &str {
        &self.manifest.range_id
    }

    fn manifest_digest(&self) -> &str {
        &self.digest
    }

    fn batches(&self) -> &[BatchManifest] {
        &self.manifest.batches
    }
}

pub async fn reopen<D: RangeDomain>(store: &dyn RecoveryRead<D>, range_id: &str) -> Result<CommittedRange<D>> {
    let manifest = store.load(range_id).await?;
    manifest.validate()?;
    if manifest.range_id != range_id {
        return Err(locate_error!(DeliveryProblem::Integrity.error(), "evidence.reopen.range_id"));
    }
    let digest = manifest.digest()?;
    Ok(CommittedRange { manifest: Arc::new(manifest), store_id: store.id().into(), digest })
}

/// Commit order controls scheduling only; it never changes native source ordering or identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryOrder {
    OldestFirst,
    NewestFirst,
}
/// Unpublished ranges in the order asked for. Whoever scans them opens only the manifests that it doesn't hold yet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingPage {
    pub range_ids: Vec<String>,
    /// Commits whose index the archive has lost, by its key. Nothing else says which ranges these were.
    pub lost: Vec<String>,
    pub next_cursor: Option<String>,
}
#[derive(Clone)]
pub struct RecoveryPage<D: RangeDomain> {
    pub ranges: Vec<RangeManifest<D>>,
    pub next_cursor: Option<String>,
    pub high_sequence: u64,
}

//! Exact committed-root/index/manifest reading; no provisioning, acquisition, PUT or scheduler capability.
pub mod bridge;
mod known_root;
pub mod plans;
pub mod provider;
#[doc(hidden)]
pub mod state;
pub mod transport;
use super::{
    contract::*,
    coverage::coverage_key,
    evidence::range_id_for,
    range::{RangeDomain, RangeManifest},
    recovery::*,
};
use async_trait::async_trait;
use culprit_model::Result;
use culprit_model::advice_sql::for_the_store;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
use culprit_model::plan::digest;
pub use known_root::KnownRoot;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use state::*;
use std::sync::Arc;
use tokio::io::AsyncReadExt;
use transport::*;
fn integrity() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}
pub struct TypedRecoveryReader<D: RangeDomain> {
    id: String,
    contract: Contract,
    transport: Arc<dyn ObjectReadTransport>,
    /// Without it, each range is asked for in the root of that moment.
    known: Option<Arc<KnownRoot>>,
    domain: std::marker::PhantomData<D>,
}
impl<D: RangeDomain> TypedRecoveryReader<D> {
    /// Constructing a reference proves no remote state. Each read validates the current authoritative root.
    pub fn from_namespace(
        transport: Arc<dyn ObjectReadTransport>,
        contract: Contract,
        store_id: String,
    ) -> Result<Self> {
        contract.validate()?;
        if !valid_digest(&store_id) {
            return Err(locate_error!(integrity()));
        }
        Ok(Self { id: store_id, contract, transport, known: None, domain: std::marker::PhantomData })
    }
    pub fn contract(&self) -> &Contract {
        &self.contract
    }
    pub async fn open(transport: Arc<dyn ObjectReadTransport>, contract: Contract) -> Result<Self> {
        contract.validate()?;
        let StoredRoot { root, .. } =
            read_root(&*transport).await?.ok_or_else(|| locate_error!(DeliveryProblem::NotReady.error()))?;
        root.validate(&contract)?;
        Ok(Self { id: root.store_id, contract, transport, known: None, domain: std::marker::PhantomData })
    }
    /// For an answer that reads many ranges and opens the archive for each: `known` has the root from the first one on.
    pub async fn open_known(
        transport: Arc<dyn ObjectReadTransport>,
        contract: Contract,
        known: Arc<KnownRoot>,
    ) -> Result<Self> {
        contract.validate()?;
        let id = known.store_id(&*transport, &contract).await?;
        Ok(Self { id, contract, transport, known: Some(known), domain: std::marker::PhantomData })
    }
    /// Every other object hangs on this one. Without it the archive as a whole isn't there, so a caller waits for it.
    pub async fn root(&self) -> Result<(Root, String)> {
        let StoredRoot { root, etag, .. } = read_root(&*self.transport)
            .await?
            .ok_or_else(|| locate_error!(DeliveryProblem::Transport.error(), "evidence.committed_root.missing"))?;
        root.validate(&self.contract)?;
        if root.store_id != self.id {
            return Err(locate_error!(integrity(), "evidence.committed_root.store_identity"));
        }
        Ok((root, etag))
    }
    pub async fn index(&self, key: &str, root: &Root) -> Result<Option<CommitIndex>> {
        let index = self.saved_index(key).await?;
        index.iter().try_for_each(|index| root.require_committed(index))?;
        Ok(index)
    }
    /// What the object says. Only a root that is as new confirms it.
    async fn saved_index(&self, key: &str) -> Result<Option<CommitIndex>> {
        let index = read_json::<CommitIndex>(&*self.transport, key, MAX_INDEX_BYTES).await?.map(|(index, _)| index);
        index.iter().try_for_each(|index| index.validate(&self.id))?;
        Ok(index)
    }
    /// Which range was this commit. The newest one may still lack its index, but the root names it.
    pub async fn index_at(&self, order: u64, root: &Root) -> Result<CommitIndex> {
        let index = match root.head.as_ref().filter(|head| head.order == order) {
            Some(head) => Some(head.clone()),
            None => self.index(&order_key(order), root).await?,
        };
        index
            .filter(|index| index.order == order)
            .ok_or_else(|| locate_error!(integrity(), "evidence.commit_index.of_this_order"))
    }
    pub async fn saved_range_index(&self, range_id: &str) -> Result<Option<CommitIndex>> {
        let index = self.saved_index(&format!("ranges/{range_id}.json")).await?;
        if index.as_ref().is_some_and(|index| index.range_id != range_id) {
            return Err(locate_error!(integrity(), "evidence.committed_index.range_id"));
        }
        Ok(index)
    }
    pub async fn manifest(&self, index: &CommitIndex) -> Result<RangeManifest<D>> {
        let value = self
            .transport
            .get(&index.manifest_key())
            .await?
            .ok_or_else(|| locate_error!(integrity(), "evidence.committed_manifest.missing"))?;
        let bytes = read_bytes(value, MAX_MANIFEST_BYTES).await?;
        if digest(&bytes) != index.manifest_digest {
            return Err(locate_error!(integrity(), "evidence.committed_manifest.digest"));
        }
        #[derive(Deserialize)]
        struct ManifestHeader {
            contract: Contract,
        }
        let header: ManifestHeader = serde_json::from_slice(&bytes)
            .map_err(|_| locate_error!(integrity(), "evidence.committed_manifest.header_json"))?;
        header.contract.validate()?;
        if header.contract != self.contract {
            return Err(locate_error!(integrity(), "evidence.committed_manifest.contract"));
        }
        let manifest: RangeManifest<D> = serde_json::from_slice(&bytes)
            .map_err(|_| locate_error!(integrity(), "evidence.committed_manifest.json"))?;
        manifest.validate()?;
        if manifest.range_id != index.range_id {
            return Err(locate_error!(integrity(), "evidence.committed_manifest.binding"));
        }
        Ok(manifest)
    }
    pub async fn committed_index(&self, range_id: &str, root: &Root) -> Result<Option<CommitIndex>> {
        root.committed(range_id, self.saved_range_index(range_id).await?)
    }
    /// Every committed range from the first to the newest, along the links from each commit to the one before it.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub async fn committed_ranges(&self) -> Result<Vec<RangeManifest<D>>> {
        let (root, _) = self.root().await?;
        let mut next = root.head_id().map(str::to_owned);
        let mut ranges = vec![];
        while let Some(id) = next {
            let index = self.committed_index(&id, &root).await?.ok_or_else(|| locate_error!(integrity()))?;
            ranges.push(self.manifest(&index).await?);
            next = index.previous;
        }
        if ranges.len() as u64 != root.head.map_or(0, |head| head.order) {
            return Err(locate_error!(integrity()));
        }
        ranges.reverse();
        Ok(ranges)
    }
    pub async fn capture_for_index(
        &self,
        index: &CommitIndex,
        requested: &culprit_protocol::CapturedRange,
        root: &Root,
    ) -> Result<culprit_model::CaptureIdentity> {
        let committed = self
            .committed_index(&index.range_id, root)
            .await?
            .ok_or_else(|| locate_error!(integrity(), "evidence.coverage_index.committed_entry"))?;
        if &committed != index {
            return Err(locate_error!(integrity(), "evidence.coverage_index.commit_binding"));
        }
        let manifest = self.manifest(index).await?;
        if coverage_key(&D::captured_range(&manifest.source)?)? != coverage_key(requested)? {
            return Err(locate_error!(integrity(), "evidence.coverage_index.range_binding"));
        }
        Ok(manifest.capture)
    }
}
#[async_trait]
impl<D: RangeDomain> RecoveryRead<D> for TypedRecoveryReader<D> {
    fn id(&self) -> &str {
        &self.id
    }
    async fn load(&self, range_id: &str) -> Result<RangeManifest<D>> {
        if !valid_digest(range_id) {
            return Err(locate_error!(integrity(), "evidence.recovery_load.range_id"));
        }
        let index = match &self.known {
            Some(known) => {
                let saved = self.saved_range_index(range_id).await?;
                known.committed(range_id, saved, &*self.transport, &self.contract).await?
            }
            None => self.committed_index(range_id, &self.root().await?.0).await?,
        };
        self.manifest(&index.ok_or_else(|| locate_error!(DeliveryProblem::NotReady.error()))?).await
    }
    async fn capture_manifest(&self, capture: &culprit_model::CaptureIdentity) -> Result<RangeManifest<D>> {
        let manifest = self.load(&range_id_for(&self.contract, capture)?).await?;
        if &manifest.capture != capture {
            return Err(locate_error!(integrity(), "evidence.recovery_capture.identity"));
        }
        Ok(manifest)
    }
    async fn open_object(&self, batch: &PayloadObject) -> Result<RecoveryReader> {
        validate_payload(batch)?;
        if batch.is_empty() {
            return Ok(Box::pin(tokio::io::empty()));
        }
        if let Some(scope) = batch.plan_scope() {
            return plans::open(self.transport.clone(), scope, batch).await;
        }
        let value = self
            .transport
            .get(&batch.object)
            .await?
            .ok_or_else(|| locate_error!(integrity(), "evidence.recovery_object.missing"))?;
        if value.bytes != batch.bytes {
            return Err(locate_error!(integrity(), "evidence.recovery_object.content_length"));
        }
        // The common RecoveryRead reader checks the complete length and digest at EOF.
        Ok(value.body)
    }
}
/// Transport cost of a native original, including every immutable part of a shared plan batch.
/// The writer's mutable lookup directory is never used to recover an original.
pub fn is_payload_key(key: &str) -> bool {
    matches!(key.split_once('/'), Some(("payloads" | "plan-batches" | "plan-pages" | "plan-bodies", _)))
}

pub fn validate_payload(batch: &PayloadObject) -> Result<()> {
    if !valid_digest(&batch.sha256)
        || (batch.plan_scope().is_none() && batch.object != format!("payloads/{}.ndjson", batch.sha256))
        || batch.bytes > MAX_RANGE_BYTES
        || (batch.is_empty() && batch.sha256 != digest(b""))
    {
        return Err(locate_error!(integrity(), "evidence.recovery_object.payload_shape"));
    }
    Ok(())
}
pub fn encode(value: &impl Serialize, limit: usize) -> Result<Vec<u8>> {
    let bytes = for_the_store(|| serde_json::to_vec(value))
        .map_err(|_| locate_error!(integrity(), "evidence.recovery_object.json_serialize"))?;
    if bytes.len() > limit {
        return Err(locate_error!(DeliveryProblem::Capacity.error()));
    }
    Ok(bytes)
}
struct StoredRoot {
    root: Root,
    etag: String,
    bytes: u64,
}
/// The format comes first, because nothing else in the root of another collector means what it says here.
async fn read_root(transport: &dyn ObjectReadTransport) -> Result<Option<StoredRoot>> {
    #[derive(Deserialize)]
    struct Header {
        #[serde(default)]
        format: u32,
    }
    let Some((bytes, etag)) = read_object(transport, ROOT_KEY, MAX_ROOT_BYTES).await? else { return Ok(None) };
    if parse::<Header>(&bytes)?.format != ROOT_FORMAT {
        let message = culprit_model::message!("evidence.archive.other_format");
        let refused = DeliveryProblem::UnsupportedSchema.error().with_message(message);
        return Err(locate_error!(refused, "evidence.recovery_root.format"));
    }
    Ok(Some(StoredRoot { root: parse(&bytes)?, etag, bytes: bytes.len() as u64 }))
}
pub async fn read_json<T: DeserializeOwned>(
    transport: &dyn ObjectReadTransport,
    key: &str,
    limit: usize,
) -> Result<Option<(T, String)>> {
    let Some((bytes, etag)) = read_object(transport, key, limit).await? else { return Ok(None) };
    Ok(Some((parse(&bytes)?, etag)))
}
fn parse<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    serde_json::from_slice(bytes).map_err(|_| locate_error!(integrity(), "evidence.recovery_object.json"))
}
/// Read a bounded object and its validated version for a conditional update. The caller owns decoding.
pub async fn read_object(
    transport: &dyn ObjectReadTransport,
    key: &str,
    limit: usize,
) -> Result<Option<(Vec<u8>, String)>> {
    let Some(value) = transport.get(key).await? else {
        return Ok(None);
    };
    if value.etag.is_empty() || value.etag.len() > 256 || value.etag.bytes().any(|b| b.is_ascii_control()) {
        return Err(locate_error!(integrity(), "evidence.recovery_object.etag"));
    }
    let etag = value.etag.clone();
    Ok(Some((read_bytes(value, limit).await?, etag)))
}
pub async fn read_bytes(mut value: ObjectRead, limit: usize) -> Result<Vec<u8>> {
    if value.bytes > limit as u64 {
        // The collector writes nothing of this kind that is larger.
        return Err(locate_error!(integrity(), "evidence.recovery_object.size"));
    }
    let mut bytes = Vec::with_capacity(value.bytes as usize);
    (&mut value.body)
        .take(value.bytes + 1)
        .read_to_end(&mut bytes)
        .await
        .map_err(|_| locate_error!(DeliveryProblem::Transport.error()))?;
    if bytes.len() as u64 != value.bytes {
        return Err(locate_error!(integrity(), "evidence.recovery_object.body_length"));
    }
    Ok(bytes)
}

#[cfg(test)]
mod typed_reader_tests;

#[cfg(test)]
mod tests {
    use super::encode;
    use culprit_model::{ClientName, advice_sql::for_any_reader};

    #[test]
    fn the_archive_gets_the_whole_record_even_while_an_answer_is_being_written() {
        let client: ClientName = serde_json::from_value("Server=zz;Pwd=ZzqPw5hT2kWd".into()).unwrap();
        let written = for_any_reader(|| encode(&client, 100)).unwrap();
        assert_eq!(written, br#""Server=zz;Pwd=ZzqPw5hT2kWd""#);
    }
}

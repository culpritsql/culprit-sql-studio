//! The transport admits archive proofs and physical payload reads separately. The verifier still checks each original.
use super::{EvidenceReadBudget, ReadFence};
use culprit_evidence::delivery::object_store::{
    is_payload_key,
    state::ROOT_KEY,
    transport::{ObjectRead, ObjectReadTransport},
};
use culprit_model::{Error, Result, error_detail::DeliveryProblem};
use std::sync::{Arc, Mutex};

/// A range takes an index and a manifest before its warehouse proof query. The first one of an answer takes the root as
/// well, and one that is newer than this root takes it again.
const METADATA_READS_PER_QUERY: u32 = 4;
#[derive(Clone, Copy, Default)]
pub(in crate::replay) struct MetadataWork {
    pub reads: u32,
    pub bytes: u64,
}

pub(super) struct TransportAllowance {
    max_reads: u32,
    max_bytes: u64,
    work: Mutex<MetadataWork>,
}

impl TransportAllowance {
    fn new(max_reads: u32, max_bytes: u64) -> Self {
        Self { max_reads, max_bytes, work: Mutex::new(MetadataWork::default()) }
    }

    /// The caller admits complete original batches. A shared plan may also download unrelated bodies from a pack.
    /// Bound those physical bytes independently at the same ceiling, across every read of the answer.
    pub(super) fn payloads(budget: EvidenceReadBudget) -> Arc<Self> {
        let Some(payloads) = budget.recovery_payloads else { return Arc::new(Self::new(0, 0)) };
        // One request per original, plus the same finite request allowance that previously covered the package parts.
        let parts = budget.max_queries.saturating_mul(METADATA_READS_PER_QUERY);
        Arc::new(Self::new(payloads.max_objects.saturating_add(parts), payloads.max_bytes))
    }

    fn admit(&self, payload: bool) -> Result<()> {
        let mut work = self.work.lock().map_err(|_| capacity())?;
        if payload && work.bytes >= self.max_bytes {
            return Err(capacity());
        }
        work.reads = work.reads.checked_add(1).filter(|reads| *reads <= self.max_reads).ok_or_else(capacity)?;
        Ok(())
    }

    fn charge(&self, bytes: u64) -> Result<()> {
        let mut work = self.work.lock().map_err(|_| capacity())?;
        work.bytes = work.bytes.checked_add(bytes).filter(|bytes| *bytes <= self.max_bytes).ok_or_else(capacity)?;
        Ok(())
    }
}

pub(in crate::replay) struct MetadataAccounting {
    transport: Arc<dyn ObjectReadTransport>,
    proofs: TransportAllowance,
    payloads: Arc<TransportAllowance>,
    fence: ReadFence,
}
impl MetadataAccounting {
    pub(super) fn new(
        transport: Arc<dyn ObjectReadTransport>,
        budget: EvidenceReadBudget,
        payloads: Arc<TransportAllowance>,
        fence: ReadFence,
    ) -> Arc<Self> {
        let reads = budget.max_queries.saturating_mul(METADATA_READS_PER_QUERY);
        let proofs = TransportAllowance::new(reads, budget.max_proof_bytes);
        Arc::new(Self { transport, proofs, payloads, fence })
    }
    pub fn work(&self) -> Result<MetadataWork> {
        self.proofs.work.lock().map(|work| *work).map_err(|_| capacity())
    }
}
#[async_trait::async_trait]
impl ObjectReadTransport for MetadataAccounting {
    async fn get(&self, key: &str) -> Result<Option<ObjectRead>> {
        self.fence.check()?;
        let payload = is_payload_key(key);
        let allowance = if payload { &*self.payloads } else { &self.proofs };
        allowance.admit(payload)?;
        let value = self.transport.get(key).await?;
        self.fence.check()?;
        // The root covers the archive as a whole. Its reader separately enforces the writer's root size limit.
        if let Some(value) = value.as_ref().filter(|_| key != ROOT_KEY) {
            allowance.charge(value.bytes)?;
        }
        // The existing reader checks actual length and EOF before success.
        Ok(value)
    }
}
fn capacity() -> Error {
    DeliveryProblem::Capacity.error()
}

#[cfg(test)]
mod tests;

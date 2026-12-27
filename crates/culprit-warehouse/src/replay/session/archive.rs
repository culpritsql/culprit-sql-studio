//! What one action knows of the archive that it reads: the root, and the manifests that it has opened. The root is read
//! once. A manifest is immutable and named by its digest, so the header of a capture, its body and
//! single rows of it need it only once. It is the largest part of what the proofs of an answer cost.
use super::metadata::TransportAllowance;
use super::{
    ArchiveDomain, CommittedRange, EvidenceReadBudget, EvidenceService, MetadataAccounting, ReadFence, Result, capacity,
};
use culprit_evidence::delivery::{
    object_store::{KnownRoot, TypedRecoveryReader},
    recovery::reopen,
};
use culprit_protocol::ArchiveRootRead;
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};

pub(in crate::replay) struct KnownArchive<'a, D: ArchiveDomain> {
    pub(in crate::replay) service: &'a EvidenceService<D>,
    root: Arc<KnownRoot>,
    payloads: Arc<TransportAllowance>,
    ranges: Mutex<BTreeMap<String, CommittedRange<D>>>,
}

impl<'a, D: ArchiveDomain> KnownArchive<'a, D> {
    pub(super) fn new(service: &'a EvidenceService<D>, budget: EvidenceReadBudget) -> Self {
        Self { service, root: Arc::default(), payloads: TransportAllowance::payloads(budget), ranges: Mutex::default() }
    }

    /// For one read, with the account of what the read takes from it.
    pub(in crate::replay) async fn open(
        &self,
        budget: EvidenceReadBudget,
        fence: &ReadFence,
    ) -> Result<(TypedRecoveryReader<D>, Arc<MetadataAccounting>)> {
        let accounting =
            MetadataAccounting::new(self.service.recovery.clone(), budget, self.payloads.clone(), fence.clone());
        let (transport, contract) = (accounting.clone(), self.service.contract.clone());
        Ok((TypedRecoveryReader::open_known(transport, contract, self.root.clone()).await?, accounting))
    }

    pub(in crate::replay) fn root(&self) -> Option<ArchiveRootRead> {
        self.root.last_read()
    }

    /// From the store that this action has just opened. Another store never answers with the ranges of this one.
    pub(super) async fn range(&self, recovery: &TypedRecoveryReader<D>, range_id: &str) -> Result<CommittedRange<D>> {
        use culprit_evidence::delivery::recovery::RecoveryRead as _;
        let known = self.ranges.lock().map_err(|_| capacity())?.get(range_id).cloned();
        if let Some(range) = known.filter(|range| range.store_id() == recovery.id()) {
            return Ok(range);
        }
        let range = reopen(recovery, range_id).await?;
        self.ranges.lock().map_err(|_| capacity())?.insert(range_id.into(), range.clone());
        Ok(range)
    }
}

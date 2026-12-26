//! The manifests that one action has opened. A manifest is immutable and named by its digest, so the header of a capture,
//! its body and single rows of it need it only once. It is the largest part of what the proofs of an answer cost.
use super::{ArchiveDomain, CommittedRange, Result, capacity};
use culprit_evidence::delivery::{object_store::TypedRecoveryReader, recovery::reopen};
use std::{collections::BTreeMap, sync::Mutex};

pub(super) struct KnownRanges<D: ArchiveDomain>(Mutex<BTreeMap<String, CommittedRange<D>>>);

impl<D: ArchiveDomain> Default for KnownRanges<D> {
    fn default() -> Self {
        Self(Mutex::default())
    }
}

impl<D: ArchiveDomain> KnownRanges<D> {
    /// From the store that this action has just opened. Another store never answers with the ranges of this one.
    pub(super) async fn open(&self, recovery: &TypedRecoveryReader<D>, range_id: &str) -> Result<CommittedRange<D>> {
        use culprit_evidence::delivery::recovery::RecoveryRead as _;
        let known = self.0.lock().map_err(|_| capacity())?.get(range_id).cloned();
        if let Some(range) = known.filter(|range| range.store_id() == recovery.id()) {
            return Ok(range);
        }
        let range = reopen(recovery, range_id).await?;
        self.0.lock().map_err(|_| capacity())?.insert(range_id.into(), range.clone());
        Ok(range)
    }
}

//! Bounded process-local capabilities. Every cache miss reopens the authoritative recovery store.
use culprit_evidence::delivery::recovery::{CommittedRange, RecoveryRead};
use culprit_model::Result;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
use culprit_protocol::RangeDomain;
use std::collections::BTreeMap;

const MAX_ENTRIES: usize = 64;
const MAX_ENCODED_BYTES: usize = 64 * 1024 * 1024;

pub struct CommittedRangeCache<D: RangeDomain> {
    entries: BTreeMap<(String, String), Entry<D>>,
    encoded_bytes: usize,
    clock: u64,
}
struct Entry<D: RangeDomain> {
    range: CommittedRange<D>,
    encoded_bytes: usize,
    used: u64,
}
impl<D: RangeDomain> Default for CommittedRangeCache<D> {
    fn default() -> Self {
        Self { entries: BTreeMap::new(), encoded_bytes: 0, clock: 0 }
    }
}

impl<D: RangeDomain> CommittedRangeCache<D> {
    pub(crate) async fn get(
        &mut self,
        store: &dyn RecoveryRead<D>,
        id: &str,
        expected_digest: &str,
        encoded_bytes: usize,
    ) -> Result<CommittedRange<D>> {
        let key = (store.id().to_owned(), id.to_owned());
        self.clock = self.clock.saturating_add(1);
        if let Some(entry) = self.entries.get_mut(&key) {
            if entry.range.manifest_digest() != expected_digest || entry.encoded_bytes != encoded_bytes {
                return Err(locate_error!(
                    DeliveryProblem::Integrity.error(),
                    "delivery.committed_cache.hit.matches_manifest"
                ));
            }
            entry.used = self.clock;
            return Ok(entry.range.clone());
        }
        let range = culprit_evidence::delivery::recovery::reopen(store, id).await?;
        if range.manifest_digest() != expected_digest {
            return Err(locate_error!(
                DeliveryProblem::Integrity.error(),
                "delivery.committed_cache.fetched.matches_manifest"
            ));
        }
        if encoded_bytes > MAX_ENCODED_BYTES {
            return Err(locate_error!(DeliveryProblem::Capacity.error()));
        }
        while self.entries.len() >= MAX_ENTRIES || self.encoded_bytes + encoded_bytes > MAX_ENCODED_BYTES {
            let oldest = self.entries.iter().min_by_key(|(_, entry)| entry.used).map(|(key, _)| key.clone());
            let key = oldest.ok_or_else(|| {
                locate_error!(DeliveryProblem::Integrity.error(), "delivery.committed_cache.eviction.oldest_exists")
            })?;
            let removed = self.entries.remove(&key).ok_or_else(|| {
                locate_error!(DeliveryProblem::Integrity.error(), "delivery.committed_cache.eviction.entry_exists")
            })?;
            self.encoded_bytes -= removed.encoded_bytes;
        }
        self.encoded_bytes += encoded_bytes;
        self.entries.insert(key, Entry { range: range.clone(), encoded_bytes, used: self.clock });
        Ok(range)
    }
}

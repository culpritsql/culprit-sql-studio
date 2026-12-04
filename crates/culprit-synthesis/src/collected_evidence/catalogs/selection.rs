//! Retain one unambiguous original per catalog dataset.
use chrono::{DateTime, FixedOffset};
use culprit_protocol::{CatalogCandidate, CatalogHeads};

/// The caller checks authority, structural validity and scope before supplying candidates.
pub fn select<'a, Original: ?Sized, Dataset: Eq>(
    candidates: impl IntoIterator<Item = CatalogCandidate<'a, Original, Dataset>>,
    as_of: DateTime<FixedOffset>,
) -> Vec<(CatalogCandidate<'a, Original, Dataset>, bool)> {
    let mut heads = CatalogHeads::default();
    for candidate in candidates {
        if candidate.until <= as_of {
            heads.offer(candidate);
        }
    }
    heads.finish().collect()
}

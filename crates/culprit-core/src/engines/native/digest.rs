//! Engine evidence that can supplement a portable digest.
use crate::{Finding, FindingFacts, SnapshotDraft};
use culprit_model::{
    Metric,
    catalog::IndexStat,
    finding::Finding as RecordedFinding,
    identity::ScanReference,
    reports::digest::{DigestIndexCreate, DigestIndexDrop},
};

/// A comparison can retain the current scan's counters while checking each exact prior finding.
pub type DigestEventComparer<'a> =
    Box<dyn Fn(&RecordedFinding<FindingFacts>, &RecordedFinding<FindingFacts>, &ScanReference) -> Option<f64> + 'a>;

/// Native recommendations before the portable advisor counts and caps the combined lists.
#[derive(Default)]
pub struct NativeDigestIndexes {
    pub creates: Vec<DigestIndexCreate>,
    pub drops: Vec<DigestIndexDrop>,
}

pub(super) struct PortableDigest;
impl NativeDigest for PortableDigest {}

pub trait NativeDigest: Send + Sync {
    /// Only a supported, measured counter can produce a count, including zero.
    fn event_count(&self, _facts: &FindingFacts, _metrics: &[Metric]) -> Option<f64> {
        None
    }

    /// A recorded total alone cannot establish growth across scans.
    fn event_comparer<'a>(&self, _snapshot: &'a SnapshotDraft) -> DigestEventComparer<'a> {
        Box::new(|_, _, _| None)
    }

    /// Join original findings to the index catalog projected for this digest.
    fn indexes(
        &self,
        _snapshot: &SnapshotDraft,
        _indexes: &[IndexStat],
        _findings: &[Finding],
    ) -> Option<NativeDigestIndexes> {
        None
    }
}

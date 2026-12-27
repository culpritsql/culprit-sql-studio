//! Compare a scan with the independently captured collection target.
use culprit_protocol::CollectionTarget;

impl crate::SnapshotDraft {
    pub fn compare_target_namespace(&self, target: &CollectionTarget) -> culprit_model::time::Comparison {
        target.compare_with_scan(&self.server, self.identity.as_ref())
    }

    pub fn matches_captured_database(&self, target: &CollectionTarget) -> bool {
        target.is_scanned_database(&self.server, self.identity.as_ref())
    }
}

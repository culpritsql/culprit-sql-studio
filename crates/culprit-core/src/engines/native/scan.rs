//! What an engine's own facts of a scan say about a request that names no source.

pub trait NativeScan: Send + Sync {
    /// Whether the engine's typed snapshot evidence accounts for this request without a top-level source outcome.
    fn has_evidence(&self, _opt_in: crate::SnapshotOptIn, _snapshot: &crate::SnapshotDraft) -> bool {
        false
    }
}

impl NativeScan for super::Portable {}

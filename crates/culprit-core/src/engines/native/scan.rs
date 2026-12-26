//! What an engine's own facts of a scan say about a request that names no source.

pub trait NativeScan: Send + Sync {
    /// Whether the scan holds a sound read of what databases share, although it records no outcome of one.
    fn has_shared_resources(&self, _snapshot: &crate::SnapshotDraft) -> bool {
        false
    }
}

impl NativeScan for super::Portable {}

//! Check collection target, member, partition and provenance for each original read.

pub trait NativeSourceScope: Send + Sync {
    /// Only the owner of a failed read's queries can tell a capability check from a read that may have returned rows.
    fn only_probed_profile(
        &self,
        _metrics: &crate::telemetry::ReadWorkMetrics,
        _first: &culprit_protocol::ReadConnectionPhase,
        _code: culprit_model::ErrorCode,
    ) -> bool {
        false
    }
}

impl NativeSourceScope for super::Portable {}

impl dyn NativeSourceScope {
    pub(crate) fn for_target(target: &culprit_protocol::CollectionTarget) -> &'static dyn NativeSourceScope {
        super::registry::builtin().select(&target.engine(), |entry| entry.source_scope())
    }
}

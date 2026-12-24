//! Check collection target, member, partition and provenance for each original read.

pub trait NativeSourceScope: Send + Sync {
    fn requires_operational_scope(&self, _target: &culprit_protocol::CollectionTarget) -> bool {
        false
    }

    fn local_resource_accepts_partition(
        &self,
        _snapshot: &crate::telemetry::StateSnapshotDescription,
        _target: &culprit_protocol::CollectionTarget,
        _partition: &culprit_protocol::SourcePartition,
    ) -> bool {
        false
    }

    fn permits_failure_history_target(&self, _target: &culprit_protocol::CollectionTarget, _source: &str) -> bool {
        false
    }

    fn claims_scoped_sample_history_source(&self, _source: &str) -> bool {
        false
    }

    fn permits_unidentified_failure_member(
        &self,
        _target: &culprit_protocol::CollectionTarget,
        _partition: &culprit_protocol::SourcePartition,
        _source: &str,
    ) -> bool {
        false
    }

    fn focused_references_complete(
        &self,
        source: &crate::telemetry::CollectionDescription,
        _references: &crate::telemetry::ObservationReferences,
    ) -> bool {
        source.focused_request_memory_result().is_none() && source.focused_compilation_admission().is_none()
    }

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

    pub(crate) fn any_engine_claims_scoped_sample_history_source(source: &str) -> bool {
        super::registry::builtin()
            .entries()
            .any(|owner| owner.spec.source_scope().claims_scoped_sample_history_source(source))
    }
}

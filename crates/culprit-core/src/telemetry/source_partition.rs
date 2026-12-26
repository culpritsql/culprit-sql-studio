//! A source declares whether facts belong to its target or one connected native compute member. Routing intent,
//! replica role and observation clocks never supply member identity or a native process/counter generation.
use super::{CollectionDescription, SnapshotCaptureHeader, SnapshotDataset, SourceObservation, TelemetryCollection};
use culprit_protocol::CollectionTarget;
use culprit_protocol::connection_control::COLLECTOR_CONNECTION_SOURCE;
use culprit_protocol::source_observation::SampleScope;
use culprit_protocol::{own_datasets::ReadHeader, own_rows::RowSource};

impl CollectionDescription {
    /// A shared pool Operational snapshot needs its native authority even when no rows are read.
    pub(super) fn requires_operational_scope(&self) -> bool {
        self.observation.snapshot().is_some_and(|snapshot| snapshot.dataset == SnapshotDataset::Operational)
            && <dyn crate::NativeSourceScope>::for_target(&self.target).requires_operational_scope(&self.target)
    }

    /// Structural native-instance census ownership; storage authenticity and selected-source admission stay separate.
    pub fn has_qualified_instance_activity(&self) -> bool {
        self.observation.has_qualified_instance_activity(&self.target, &self.partition)
    }

    pub fn is_partition_qualified(&self) -> bool {
        self.partition.is_qualified_for(&self.target)
    }

    /// An unknown local member preserves partial native points. It cannot publish complete current heads,
    /// authorize absence, or provide a stable native definition/history namespace.
    pub fn partition_is_consistent(&self) -> bool {
        if matches!(self.target, CollectionTarget::ConfiguredConnection(_))
            || matches!(self.observation, SourceObservation::CollectorConnection(_))
            || self.source == COLLECTOR_CONNECTION_SOURCE
        {
            return SourceObservation::connection_attempt_header(self).is_some();
        }
        if let Some(range) = self.observation.file_feed_range() {
            return self.source == range.source_id()
                && self.observation.covers_request()
                && matches!(&self.target, CollectionTarget::Shared(owner)
                    if self.partition.epoch_for_member(owner).is_some());
        }
        if !self.partition.is_valid_for(&self.target) {
            return false;
        }
        if self.observation.has_conflicting_scope() {
            return false;
        }
        if let Some(valid) = self.observation.matches_acquisition_partition(&self.target, &self.partition) {
            return valid;
        }
        if self.observation.activity().is_some_and(|frame| frame.scope == culprit_model::MeasurementScope::Server) {
            return self.has_qualified_instance_activity();
        }
        if let SourceObservation::SampleHistory { header, scope: Some(scope) } = &self.observation {
            return scope.source_history(self, header).is_some();
        }
        if <dyn crate::NativeSourceScope>::any_engine_claims_scoped_sample_history_source(&self.source) {
            return false;
        }
        if let SourceObservation::Snapshot { snapshot, header: None, scope: Some(scope) } = &self.observation {
            return scope.scope_partition_is_consistent(self, snapshot);
        }
        if self.requires_operational_scope() {
            return false;
        }
        if let TelemetryCollection::Snapshot(SnapshotDataset::Native(dataset)) = self.observation.collection()
            && let Some(valid) =
                dataset.place_fits(self, ReadHeader { snapshot: self.observation.snapshot(), is_bare: self.is_bare() })
        {
            return valid;
        }
        if let SourceObservation::Snapshot {
            snapshot,
            header: Some(SnapshotCaptureHeader::LocalResource { .. }),
            scope: None,
        } = &self.observation
        {
            return <dyn crate::NativeSourceScope>::for_target(&self.target).local_resource_accepts_partition(
                snapshot,
                &self.target,
                &self.partition,
            );
        }
        if let Some(valid) = SourceObservation::focused_partition(self) {
            return valid;
        }
        if let Some(valid) = SourceObservation::snapshot_read_partition(self) {
            return valid;
        }
        if !self.partition.is_qualified()
            && self.observation.collection() == TelemetryCollection::Snapshot(SnapshotDataset::NativeFailures)
            && <dyn crate::NativeSourceScope>::for_target(&self.target).permits_unidentified_failure_member(
                &self.target,
                &self.partition,
                &self.source,
            )
        {
            return true;
        }
        self.observation.matches_source_namespace(&self.source, &self.target, &self.partition)
    }
}

#[cfg(test)]
mod tests;

//! Native bindings for the fleet controller's portable contracts.

use crate::telemetry::{
    CapturedRange, CollectionTarget, ScheduledCollection, SnapshotDataset, SourcePartition, TelemetryCollection,
    captured_native_interval,
};
use culprit_model::{DatabaseIdentity, Result, TelemetryInterval};
use culprit_protocol::collector_fleet::{DiscoveryPartition, ScheduledDataset};

impl DiscoveryPartition for SourcePartition {
    fn qualifies(&self, database: &DatabaseIdentity) -> bool {
        self.is_valid_for(&CollectionTarget::Database(database.clone())) && self.is_qualified()
    }

    fn captured_interval(
        &self,
        database: &DatabaseIdentity,
        source: &str,
        interval: &TelemetryInterval,
    ) -> Result<CapturedRange> {
        captured_native_interval(database, source, self, interval)
    }
}

impl ScheduledDataset for SnapshotDataset {
    type Collection = TelemetryCollection;

    fn collection(schedule: &ScheduledCollection) -> Self::Collection {
        match schedule {
            ScheduledCollection::QueryHistory { .. } => TelemetryCollection::QueryHistory,
            ScheduledCollection::ResourceHistory { .. } => TelemetryCollection::ResourceHistory,
            ScheduledCollection::DeadlockHistory { .. } => TelemetryCollection::DeadlockHistory,
            ScheduledCollection::Activity { .. } => TelemetryCollection::Activity,
            ScheduledCollection::Snapshot { dataset } => TelemetryCollection::Snapshot(*dataset),
        }
    }
}

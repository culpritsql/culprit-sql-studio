//! Native bindings for the fleet controller's portable contracts.

use crate::telemetry::{ScheduledCollection, SnapshotDataset, TelemetryCollection};
use culprit_protocol::collector_fleet::ScheduledDataset;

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

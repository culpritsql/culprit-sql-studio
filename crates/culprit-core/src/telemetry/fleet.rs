//! Native aliases preserve the fleet configuration used by hosts and providers.
use super::SnapshotDataset;
use culprit_protocol::CollectionSubject;

pub type FleetInventory = culprit_protocol::collector_fleet::FleetInventory<SnapshotDataset, CollectionSubject>;
pub type FleetTarget = culprit_protocol::collector_fleet::FleetTarget<SnapshotDataset, CollectionSubject>;
pub type FleetSchedule = culprit_protocol::collector_fleet::FleetSchedule<SnapshotDataset>;
pub type ScheduledCollection = culprit_protocol::collector_fleet::ScheduledCollection<SnapshotDataset>;

#[cfg(test)]
use {
    culprit_model::identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind},
    culprit_protocol::{CollectionBudget, collector_fleet::ActivityPolicy},
};

#[cfg(test)]
mod tests;

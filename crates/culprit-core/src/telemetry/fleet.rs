//! Native aliases preserve the fleet configuration used by hosts and providers.
use super::SnapshotDataset;

pub type FleetInventory = culprit_protocol::collector_fleet::FleetInventory<SnapshotDataset>;
pub type FleetTarget = culprit_protocol::collector_fleet::FleetTarget<SnapshotDataset>;
pub type FleetSchedule = culprit_protocol::collector_fleet::FleetSchedule<SnapshotDataset>;
pub type ScheduledCollection = culprit_protocol::collector_fleet::ScheduledCollection<SnapshotDataset>;

#[cfg(test)]
use {
    culprit_model::identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind},
    culprit_protocol::{CollectionBudget, CollectionSubject, collector_fleet::ActivityPolicy},
};

#[cfg(test)]
mod tests;

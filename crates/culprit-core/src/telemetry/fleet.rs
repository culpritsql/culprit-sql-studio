//! Native aliases preserve the fleet configuration used by hosts and providers.
use super::{CollectionSubject, SnapshotDataset};

pub use culprit_protocol::collector_fleet::{MAX_FLEET_TARGETS, MAX_HISTORY_LOOKBACK_SECONDS, MAX_TARGET_SCHEDULES};
pub use culprit_protocol::{FleetCollectionEvent, FleetGap, FleetGapPage, FleetGapReason, FleetSummary, FleetWork};

pub type FleetInventory = culprit_protocol::collector_fleet::FleetInventory<SnapshotDataset, CollectionSubject>;
pub type FleetTarget = culprit_protocol::collector_fleet::FleetTarget<SnapshotDataset, CollectionSubject>;
pub type FleetSchedule = culprit_protocol::collector_fleet::FleetSchedule<SnapshotDataset>;
pub type ScheduledCollection = culprit_protocol::collector_fleet::ScheduledCollection<SnapshotDataset>;

#[cfg(test)]
use super::{ActivityPolicy, CollectionBudget, NativeIdentity, SharedResourceIdentity, SharedResourceKind};

#[cfg(test)]
mod tests;

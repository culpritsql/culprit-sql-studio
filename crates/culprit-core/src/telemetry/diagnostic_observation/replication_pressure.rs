//! Bind sustained replication pressure and the changes of a group's members to authenticated originals.
use super::CollectionDescription;
use crate::telemetry::EngineIncident;
use culprit_protocol::counter_history::AdjacentCounterReadings;

pub type ReplicationHistoryFrame =
    culprit_protocol::replication_pressure::ReplicationHistoryFrame<CollectionDescription>;

/// `preceding` has the captures before this one, the nearest first. One that says nothing about the group ends them.
pub(super) fn member_incidents(
    current: &ReplicationHistoryFrame,
    preceding: &[&ReplicationHistoryFrame],
) -> Vec<EngineIncident> {
    let Some(now) = current.member_readings() else { return Vec::new() };
    let mut before: Vec<_> = preceding.iter().map_while(|frame| frame.member_readings()).collect();
    before.reverse();
    now.changes_after(&before)
}

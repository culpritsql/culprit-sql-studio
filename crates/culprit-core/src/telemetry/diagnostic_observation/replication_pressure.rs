//! Bind sustained replication pressure and local member counter intervals to authenticated originals.
use super::CollectionDescription;
use crate::telemetry::ProviderIncident;
use culprit_protocol::counter_history::AdjacentCounterReadings;

pub type ReplicationHistoryFrame =
    culprit_protocol::replication_pressure::ReplicationHistoryFrame<CollectionDescription>;

pub(super) fn member_incidents(
    current: &ReplicationHistoryFrame,
    before: Option<&ReplicationHistoryFrame>,
) -> Vec<ProviderIncident> {
    let before = before.and_then(|frame| frame.local_counters());
    before.zip(current.local_counters()).map_or_else(Vec::new, |(before, now)| now.changes_after(&[before]))
}

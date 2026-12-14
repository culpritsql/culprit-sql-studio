//! Bind sustained replication pressure and local member counter intervals to authenticated originals.
use super::{CollectionDescription, Result};
use crate::telemetry::ProviderIncident;
use culprit_mysql_knowledge::diagnostic_incident::MysqlDiagnosticIncident;
use culprit_mysql_knowledge::member_history::ReplicationMemberInterval;

pub type ReplicationHistoryFrame =
    culprit_protocol::replication_pressure::ReplicationHistoryFrame<CollectionDescription>;

pub(super) fn member_incidents(
    current: &ReplicationHistoryFrame,
    before: Option<&ReplicationHistoryFrame>,
) -> Vec<ProviderIncident> {
    let (Some(before), Some(after)) = (before.and_then(|frame| frame.local_counters()), current.local_counters())
    else {
        return vec![];
    };
    after
        .intervals_since(before)
        .into_iter()
        .map(|interval| {
            ProviderIncident::Mysql(MysqlDiagnosticIncident::ReplicationMemberChange { interval: Box::new(interval) })
        })
        .collect()
}

pub(in crate::telemetry) fn contains_member_interval(
    frame: &ReplicationHistoryFrame,
    interval: &ReplicationMemberInterval,
) -> bool {
    frame.local_counters().is_some_and(|counters| counters.contains_interval(interval))
}

pub(in crate::telemetry) fn authenticates_member_interval(
    after: &ReplicationHistoryFrame,
    before: &ReplicationHistoryFrame,
    interval: &ReplicationMemberInterval,
) -> Result<bool> {
    Ok(after.precedes(before)?
        && before
            .local_counters()
            .zip(after.local_counters())
            .is_some_and(|(earlier, later)| later.matches_interval(earlier, interval)))
}

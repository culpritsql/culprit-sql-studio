//! A later scan supplies no database/member/table continuity for independently authenticated originals.
use crate::SnapshotDraft as Snapshot;
use culprit_mysql_knowledge::replication_reports::group_replication as owner;

pub(crate) fn explain(
    snapshot: &mut Snapshot,
) -> Option<Vec<culprit_mysql_knowledge::replication_reports::group_replication::GroupReplicationReport>> {
    super::recorded_operational::explain(
        crate::facts::mysql::GROUP_REPLICATION.iter(snapshot),
        crate::analysis::group_replication::explain_recorded,
        owner::unavailable,
        owner::invalid_original(),
        owner::presentation_limited,
    )
}

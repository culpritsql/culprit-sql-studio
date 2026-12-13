//! A later scan supplies no database/member/table continuity for independently authenticated originals.
use crate::SnapshotDraft as Snapshot;
use culprit_mysql_knowledge::replication_reports::galera as owner;

pub(crate) fn explain(
    snapshot: &mut Snapshot,
) -> Option<Vec<culprit_mysql_knowledge::replication_reports::galera::GaleraReport>> {
    super::recorded_operational::explain(
        crate::facts::mysql::GALERA.iter(snapshot),
        crate::analysis::galera::explain_recorded,
        owner::unavailable,
        owner::invalid_original(),
        owner::presentation_limited,
    )
}

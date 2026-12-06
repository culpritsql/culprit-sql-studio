//! A later scan supplies no database/member/table continuity for independently authenticated originals.
use super::recorded_operational;
use crate::SnapshotDraft as Snapshot;
pub(crate) fn explain(snapshot: &mut Snapshot) -> Option<Vec<crate::GroupReplicationReport>> {
    super::recorded_operational::explain(
        &crate::facts::mysql::group_replication(snapshot),
        crate::analysis::group_replication::explain_recorded,
        crate::analysis::group_replication::unavailable,
        crate::message!("view.group_replication.invalid"),
        |shown, total| {
            crate::message!(
                "view.group_replication.presentation_limited",
                shown = crate::format::digits(shown.to_string()),
                total = crate::format::digits(total.to_string())
            )
        },
    )
}

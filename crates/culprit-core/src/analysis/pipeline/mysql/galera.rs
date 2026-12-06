//! A later scan supplies no database/member/table continuity for independently authenticated originals.
use super::recorded_operational;
use crate::SnapshotDraft as Snapshot;
pub(crate) fn explain(snapshot: &mut Snapshot) -> Option<Vec<crate::GaleraReport>> {
    super::recorded_operational::explain(
        &crate::facts::mysql::galera(snapshot),
        crate::analysis::galera::explain_recorded,
        crate::analysis::galera::unavailable,
        crate::message!("view.galera.invalid"),
        |shown, total| {
            crate::message!(
                "view.galera.presentation_limited",
                shown = crate::format::digits(shown.to_string()),
                total = crate::format::digits(total.to_string())
            )
        },
    )
}

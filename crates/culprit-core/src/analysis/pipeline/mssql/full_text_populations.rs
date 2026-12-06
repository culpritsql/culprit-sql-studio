//! A current scan supplies no ownership, continuity or runtime completion for these independent originals.
use super::recorded_operational;
use crate::SnapshotDraft as Snapshot;
pub(crate) fn explain(snapshot: &Snapshot) -> Option<Vec<crate::FullTextPopulationReport>> {
    super::recorded_operational::explain(
        &crate::facts::mssql::full_text_populations(snapshot),
        crate::analysis::full_text_populations::explain_recorded,
        crate::analysis::full_text_populations::unavailable,
        crate::message!("view.full_text_populations.invalid"),
        |shown, total| {
            crate::message!(
                "view.full_text_populations.presentation_limited",
                shown = crate::format::digits(shown.to_string()),
                total = crate::format::digits(total.to_string())
            )
        },
    )
}

//! A current scan supplies no ownership, continuity or runtime completion for these independent originals.
use crate::{
    SnapshotDraft as Snapshot,
    telemetry::{RecordedOperationalRead, full_text_populations_from_capture},
};
use culprit_mssql::operations::full_text_populations::{FullTextPopulationReport, unavailable};

pub(crate) fn explain(snapshot: &Snapshot) -> Option<Vec<FullTextPopulationReport>> {
    super::recorded_operational::explain(
        &crate::facts::mssql::full_text_populations(snapshot),
        |original| match original {
            RecordedOperationalRead::Captured { read } => full_text_populations_from_capture(read),
            RecordedOperationalRead::Unavailable { reason } => Ok(unavailable(reason)),
        },
        unavailable,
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

//! A current scan supplies no ownership, continuity or runtime completion for these independent originals.
use crate::{
    SnapshotDraft as Snapshot,
    telemetry::{RecordedOperationalRead, full_text_populations_from_capture},
};
use culprit_mssql::operations::full_text_populations::{FullTextPopulationReport, unavailable};

pub(crate) fn explain(snapshot: &Snapshot) -> Option<Vec<FullTextPopulationReport>> {
    super::recorded_operational::explain(
        crate::facts::mssql::FULL_TEXT_POPULATIONS.iter(snapshot),
        |original| match original {
            RecordedOperationalRead::Captured { read } => full_text_populations_from_capture(read),
            RecordedOperationalRead::Unavailable { reason } => Ok(unavailable(reason)),
        },
        unavailable,
        culprit_model::message!("view.full_text_populations.invalid"),
        |shown, total| {
            culprit_model::message!(
                "view.full_text_populations.presentation_limited",
                shown = culprit_model::i18n::MessageValue::Digits(shown.to_string()),
                total = culprit_model::i18n::MessageValue::Digits(total.to_string())
            )
        },
    )
}

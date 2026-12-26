//! A later scan supplies no database/member/table continuity for independently authenticated originals.
use crate::{SnapshotDraft as Snapshot, telemetry::RecordedOperationalRead};
use culprit_mssql::operations::table_memory::{self, TableMemoryReport, unavailable};

pub(crate) fn explain(snapshot: &Snapshot) -> Option<Vec<TableMemoryReport>> {
    super::recorded_operational::explain(
        culprit_mssql::facts::scan::SavedOriginals::TableMemory.iter(snapshot),
        |recorded| match recorded {
            RecordedOperationalRead::Captured { read } => table_memory::explain_capture(read),
            RecordedOperationalRead::Unavailable { reason } => Ok(unavailable(reason)),
        },
        unavailable,
        culprit_model::message!("view.table_memory.invalid"),
        |shown, total| {
            culprit_model::message!(
                "view.table_memory.presentation_limited",
                shown = culprit_model::i18n::MessageValue::Digits(shown.to_string()),
                total = culprit_model::i18n::MessageValue::Digits(total.to_string())
            )
        },
    )
}

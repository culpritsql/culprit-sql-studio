//! A later scan supplies no database/member/table continuity for independently authenticated originals.
use super::recorded_operational;
use crate::SnapshotDraft as Snapshot;
pub(crate) fn explain(snapshot: &Snapshot) -> Option<Vec<crate::TableMemoryReport>> {
    super::recorded_operational::explain(
        &crate::facts::mssql::table_memory(snapshot),
        crate::analysis::table_memory::explain_recorded,
        crate::analysis::table_memory::unavailable,
        crate::message!("view.table_memory.invalid"),
        |shown, total| {
            crate::message!(
                "view.table_memory.presentation_limited",
                shown = crate::format::digits(shown.to_string()),
                total = crate::format::digits(total.to_string())
            )
        },
    )
}

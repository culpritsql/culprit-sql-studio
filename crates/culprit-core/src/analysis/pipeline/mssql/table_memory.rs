//! A later scan supplies no database/member/table continuity for independently authenticated originals.
use crate::{
    SnapshotDraft as Snapshot,
    telemetry::{RecordedOperationalRead, table_memory_from_capture},
};
use culprit_mssql::operations::table_memory::{TableMemoryReport, unavailable};

pub(crate) fn explain(snapshot: &Snapshot) -> Option<Vec<TableMemoryReport>> {
    super::recorded_operational::explain(
        &crate::facts::mssql::table_memory(snapshot),
        |recorded| match recorded {
            RecordedOperationalRead::Captured { read } => table_memory_from_capture(read),
            RecordedOperationalRead::Unavailable { reason } => Ok(unavailable(reason)),
        },
        unavailable,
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

use super::admit_explanation;
use crate::SnapshotDraft as Snapshot;
pub(crate) fn explain(snapshot: &mut Snapshot) -> Option<Box<crate::TableTemporalReport>> {
    match crate::analysis::table_catalog::temporal_for_tables(snapshot, &snapshot.tables) {
        Ok(report) => report.map(Box::new),
        Err(error) => admit_explanation(
            snapshot,
            crate::source_id::TABLES.into(),
            crate::message!("view.table_temporal.invalid"),
            Err(error),
        ),
    }
}

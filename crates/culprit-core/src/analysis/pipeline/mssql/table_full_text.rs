use super::admit_explanation;
use crate::SnapshotDraft as Snapshot;

pub(crate) fn explain(snapshot: &mut Snapshot) -> Option<Box<crate::TableFullTextReport>> {
    match crate::analysis::table_full_text::explain_snapshot(snapshot) {
        Ok(report) => report.map(Box::new),
        Err(error) => admit_explanation(
            snapshot,
            crate::source_id::TABLES.into(),
            crate::message!("view.table_full_text.invalid"),
            Err(error),
        ),
    }
}

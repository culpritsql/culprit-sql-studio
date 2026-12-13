use super::admit_explanation;
use crate::SnapshotDraft as Snapshot;

pub(crate) fn explain(
    snapshot: &mut Snapshot,
) -> Option<Box<culprit_mssql_portable::reports::catalog::TableFullTextReport>> {
    match crate::analysis::table_catalog::full_text_for_tables(snapshot, &snapshot.tables) {
        Ok(report) => report.map(Box::new),
        Err(error) => admit_explanation(
            snapshot,
            culprit_model::coverage::sources::TABLES.into(),
            culprit_model::message!("view.table_full_text.invalid"),
            Err(error),
        ),
    }
}

use super::admit_explanation;
use crate::SnapshotDraft as Snapshot;

pub(crate) fn explain(
    snapshot: &mut Snapshot,
) -> Option<Box<culprit_mssql_portable::reports::catalog::TableFullTextReport>> {
    let result = crate::analysis::table_catalog::full_text_for_tables(snapshot, &snapshot.tables);
    let source = culprit_model::coverage::sources::TABLES.into();
    admit_explanation(snapshot, source, culprit_model::message!("view.table_full_text.invalid"), result)
        .flatten()
        .map(Box::new)
}

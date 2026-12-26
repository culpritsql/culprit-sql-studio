use super::admit_explanation;
use crate::SnapshotDraft as Snapshot;
pub(crate) fn explain(
    snapshot: &mut Snapshot,
) -> Option<Box<culprit_mssql_portable::reports::catalog::TableTemporalReport>> {
    let result = crate::analysis::table_catalog::temporal_for_tables(snapshot, &snapshot.tables);
    let source = culprit_model::coverage::sources::TABLES.into();
    admit_explanation(snapshot, source, culprit_model::message!("view.table_temporal.invalid"), result)
        .flatten()
        .map(Box::new)
}

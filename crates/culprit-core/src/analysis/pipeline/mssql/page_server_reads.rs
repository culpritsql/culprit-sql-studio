use super::admit_explanation;
use crate::SnapshotDraft as Snapshot;

pub(crate) fn explain(snapshot: &mut Snapshot) -> Option<Box<crate::page_server_read_report::PageServerReadReport>> {
    let result = crate::analysis::page_server_reads::explain_snapshot(snapshot).map(|report| report.map(Box::new));
    admit_explanation(
        snapshot,
        culprit_mssql::read_sources::query_store::QUERY_STORE.id.into(),
        culprit_model::message!("view.page_server_reads.invalid"),
        result,
    )
    .flatten()
}

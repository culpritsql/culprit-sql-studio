use crate::SnapshotDraft as Snapshot;
pub(crate) fn explain(snapshot: &Snapshot) -> Option<Box<crate::query_wait_report::QueryWaitFragmentReport>> {
    match crate::analysis::query_wait_fragments::explain_snapshot(snapshot) {
        Ok(report) => report.map(Box::new),
        Err(_) => Some(Box::new(culprit_mssql::query_store::wait_fragments::unavailable(&culprit_model::message!(
            "view.query_wait_fragments.invalid"
        )))),
    }
}

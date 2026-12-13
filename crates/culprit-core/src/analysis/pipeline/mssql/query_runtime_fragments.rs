use crate::SnapshotDraft as Snapshot;
pub(crate) fn explain(snapshot: &Snapshot) -> Option<Box<crate::query_runtime_report::QueryRuntimeFragmentReport>> {
    match crate::analysis::query_runtime_fragments::explain_snapshot(snapshot) {
        Ok(report) => report.map(Box::new),
        Err(_) => Some(Box::new(culprit_mssql::query_store::runtime_fragments::unavailable(&culprit_model::message!(
            "view.runtime_fragments.invalid"
        )))),
    }
}

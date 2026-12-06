//! Current catalog disclosure and independently authenticated originals remain separate.
use super::{admit_explanation, owns_snapshot, recorded_operational};
use crate::SnapshotDraft as Snapshot;
pub(crate) fn explain(snapshot: &mut Snapshot) -> Vec<crate::IndexedViewsReport> {
    let mut reports = Vec::new();
    match crate::analysis::indexed_views::explain_snapshot(snapshot) {
        Ok(Some(report)) => reports.push(report),
        Ok(None) => {}
        Err(error) if super::owns_snapshot(snapshot) => {
            let _ = admit_explanation(
                snapshot,
                crate::source_id::INDEXES.into(),
                crate::message!("view.indexed_views.invalid"),
                Err::<(), _>(error),
            );
            reports.push(crate::analysis::indexed_views::unavailable(&crate::message!("view.indexed_views.invalid")));
        }
        Err(_) => {}
    }
    if let Some(originals) = super::recorded_operational::explain(
        &crate::facts::mssql::indexed_view_originals(snapshot),
        crate::analysis::indexed_views::explain_recorded,
        crate::analysis::indexed_views::unavailable,
        crate::message!("view.indexed_views.invalid"),
        |shown, total| crate::message!("view.indexed_views.presentation_limited", shown = shown, total = total),
    ) {
        reports.extend(originals);
    }
    reports
}

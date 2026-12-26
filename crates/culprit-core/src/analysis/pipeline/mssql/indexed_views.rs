//! Current catalog disclosure and independently authenticated originals remain separate.
use super::admit_explanation;
use crate::SnapshotDraft as Snapshot;
pub(crate) fn explain(
    snapshot: &mut Snapshot,
) -> Vec<culprit_mssql::catalog::indexes::indexed_views_report::IndexedViewsReport> {
    let mut reports = Vec::new();
    match crate::analysis::indexed_views::explain_snapshot(snapshot) {
        Ok(Some(report)) => reports.push(report),
        Ok(None) => {}
        Err(error) if super::owns_snapshot(snapshot) => {
            let _ = admit_explanation(
                snapshot,
                culprit_model::coverage::sources::INDEXES.into(),
                culprit_model::message!("view.indexed_views.invalid"),
                Err::<(), _>(error),
            );
            reports.push(culprit_mssql::catalog::indexes::indexed_views_report::unavailable(&culprit_model::message!(
                "view.indexed_views.invalid"
            )));
        }
        Err(_) => {}
    }
    if let Some(originals) = super::recorded_operational::explain(
        culprit_mssql::facts::scan::SavedOriginals::IndexedViews.iter(snapshot),
        crate::analysis::indexed_views::explain_recorded,
        culprit_mssql::catalog::indexes::indexed_views_report::unavailable,
        culprit_model::message!("view.indexed_views.invalid"),
        |shown, total| culprit_model::message!("view.indexed_views.presentation_limited", shown = shown, total = total),
    ) {
        reports.extend(originals);
    }
    reports
}

//! Which indexed views the database has. The scan's own list and each saved read stay separate reports.
use super::replayed;
use crate::{
    catalog::indexes::indexed_views_report::{IndexedViewsReport, current, explain_capture, unavailable},
    facts::scan::{self, OwnScan, SavedOriginals},
};
use culprit_check_kit::own_reports::{Refused, ReportContext};
use culprit_model::{coverage::sources::INDEXES, message};

pub fn scanned<Scan: OwnScan>(context: &ReportContext<'_>, scan: &Scan) -> Vec<Result<IndexedViewsReport, Refused>> {
    let invalid = || message!("view.indexed_views.invalid");
    let mut reports = Vec::new();
    if let Some(catalog) = scan::indexed_views(scan) {
        match current(&context.server.engine, context.sources, catalog) {
            Ok(report) => reports.push(Ok(report)),
            // The scan names the failure, and the section stays in its place and says it too.
            Err(_) => {
                reports.push(Err(Refused { source: INDEXES.to_owned(), reason: invalid() }));
                reports.push(Ok(unavailable(&invalid())));
            }
        }
    }
    reports.extend(replayed::<Scan, _>(
        SavedOriginals::IndexedViews.iter(scan),
        explain_capture,
        unavailable,
        invalid(),
        |shown, total| message!("view.indexed_views.presentation_limited", shown = shown, total = total),
    ));
    reports
}

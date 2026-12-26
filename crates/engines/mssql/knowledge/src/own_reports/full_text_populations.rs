//! How full-text indexes are being filled. A later scan doesn't say that an earlier filling has ended.
use super::{count, replayed};
use crate::{
    facts::scan::{OwnScan, SavedOriginals},
    operations::full_text_populations::{FullTextPopulationReport, explain_capture, unavailable},
};
use culprit_check_kit::own_reports::{Refused, ReportContext};
use culprit_model::message;

pub fn scanned<Scan: OwnScan>(_: &ReportContext<'_>, scan: &Scan) -> Vec<Result<FullTextPopulationReport, Refused>> {
    replayed::<Scan, _>(
        SavedOriginals::FullTextPopulations.iter(scan),
        explain_capture,
        unavailable,
        message!("view.full_text_populations.invalid"),
        |shown, total| {
            message!("view.full_text_populations.presentation_limited", shown = count(shown), total = count(total))
        },
    )
}

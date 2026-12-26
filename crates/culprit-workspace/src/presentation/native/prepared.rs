//! One ordered selection of the native sections that the report preparer produced.

use super::*;
use culprit_check_kit::own_reports::OwnReport;
use culprit_core::{EngineReport, HistoricalSourceOverhead, ProviderAcquisitionReport, SectionSet};
use culprit_model::presentation::section::markdown_text_block;

pub(crate) enum PreparedSection<'a> {
    /// A report that only the scan's own engine has.
    Own(&'a EngineReport),
    ProviderAcquisition(&'a ProviderAcquisitionReport),
    HistoricalAcquisition(&'a [HistoricalSourceOverhead]),
}

pub(crate) fn prepared_sections(report: &SectionSet) -> impl Iterator<Item = PreparedSection<'_>> {
    report.engine_reports().map(PreparedSection::Own).chain(
        [
            report.provider_acquisition().map(PreparedSection::ProviderAcquisition),
            report.source_acquisitions().filter(|items| !items.is_empty()).map(PreparedSection::HistoricalAcquisition),
        ]
        .into_iter()
        .flatten(),
    )
}

/// Use only the prepared section views, never the originals or receipt documents.
pub fn scan_text(report: &SectionSet, full: bool) -> Vec<String> {
    let mut sections = Vec::new();
    for section in prepared_sections(report) {
        match section {
            PreparedSection::Own(report) => sections.extend(report.text().all()),
            PreparedSection::ProviderAcquisition(view) if full => sections.push(provider_acquisition(view)),
            PreparedSection::ProviderAcquisition(view) => sections.push(provider_acquisition_brief(view)),
            PreparedSection::HistoricalAcquisition(views) => sections.push(historical_source_overhead(views)),
        }
    }
    sections
}

pub fn scan_markdown(report: &SectionSet) -> String {
    scan_text(report, true).iter().map(|text| markdown_text_block(text)).collect()
}

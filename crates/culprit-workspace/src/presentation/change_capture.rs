//! A borrowed view over both SQL Server change histories for the presentation surfaces.
use crate::reports::mssql::{CdcReport, ChangeFeedReport};
use culprit_model::{
    SourceState, StateSourceCoverage,
    sections::change_capture::{ChangeCaptureEntry, PresentedChangeCaptureEntry},
};
use culprit_protocol::NativeReadContext;
use serde::Serialize;
/// Readable context for one original. Each caller supplies its own display budget.
pub struct ChangeCaptureHistory<'a> {
    pub title: &'a str,
    pub summary: &'a str,
    pub source_state: SourceState,
    pub sources: &'a [StateSourceCoverage],
    pub read_complete: bool,
    pub original_read_bounds: Option<ChangeCaptureBounds<'a>>,
    pub limitations: &'a [String],
    entries: &'a [ChangeCaptureEntry],
}

#[derive(Serialize)]
pub struct ChangeCaptureBounds<'a> {
    pub from: &'a str,
    pub until: &'a str,
}

impl<'a> From<&'a NativeReadContext> for ChangeCaptureBounds<'a> {
    fn from(context: &'a NativeReadContext) -> Self {
        Self { from: &context.observed_from, until: &context.observed_until }
    }
}

impl ChangeCaptureHistory<'_> {
    pub fn entries_available(&self) -> usize {
        self.entries.len()
    }

    pub fn entries(
        &self,
        entry_limit: usize,
        field_limit: usize,
    ) -> impl ExactSizeIterator<Item = PresentedChangeCaptureEntry<'_>> {
        self.entries.iter().take(entry_limit).map(move |entry| entry.presented(field_limit))
    }
}

impl<'a> From<&'a CdcReport> for ChangeCaptureHistory<'a> {
    fn from(report: &'a CdcReport) -> Self {
        Self {
            title: &report.title,
            summary: &report.summary,
            source_state: report.source_state,
            sources: &report.sources,
            read_complete: report.read_complete,
            original_read_bounds: report.context.as_ref().map(ChangeCaptureBounds::from),
            limitations: &report.limitations,
            entries: &report.entries,
        }
    }
}

impl<'a> From<&'a ChangeFeedReport> for ChangeCaptureHistory<'a> {
    fn from(report: &'a ChangeFeedReport) -> Self {
        Self {
            title: &report.title,
            summary: &report.summary,
            source_state: report.source_state,
            sources: &report.sources,
            read_complete: report.read_complete,
            original_read_bounds: report.context.as_ref().map(ChangeCaptureBounds::from),
            limitations: &report.limitations,
            entries: &report.entries,
        }
    }
}

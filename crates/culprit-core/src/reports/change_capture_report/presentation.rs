use crate::{
    CdcReport, ChangeFeedReport, SourceState,
    telemetry::{NativeReadContext, StateSourceCoverage},
};
use serde::Serialize;

use super::{ChangeCaptureEntry, ChangeCaptureEntryKind, ChangeCaptureField};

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

/// A bounded row for display. Native source and observation keys stay on the original.
#[derive(Serialize)]
pub struct PresentedChangeCaptureEntry<'a> {
    /// The caller can publish an opaque reference without exposing the original observation key.
    #[serde(skip)]
    pub observation_key: &'a str,
    pub title: &'a str,
    pub explanation: &'a str,
    pub kind: ChangeCaptureEntryKind,
    pub observed_at: &'a str,
    pub fields_available: usize,
    pub fields: &'a [ChangeCaptureField],
    pub investigation: &'a str,
    pub verify: &'a str,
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
        self.entries.iter().take(entry_limit).map(move |entry| PresentedChangeCaptureEntry {
            observation_key: &entry.observation_key,
            title: &entry.title,
            explanation: &entry.explanation,
            kind: entry.kind,
            observed_at: &entry.observed_at,
            fields_available: entry.fields.len(),
            fields: &entry.fields[..entry.fields.len().min(field_limit)],
            investigation: &entry.investigation,
            verify: &entry.verify,
        })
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

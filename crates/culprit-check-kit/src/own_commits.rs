//! What an engine's own rows show about how commits get into its log.
//!
//! Core puts the rows beside the request that waits, each with its receipt. The engine decides which of its facts belong
//! there, and what they say.

use culprit_model::{Result, i18n::ReportText, locate_error, resources::FileIoCounters};
use culprit_protocol::{
    CollectionStop, DatasetFields, DiagnosticEvidenceRef, NativeReadContext, NativeRecordIdentity,
    activity::{ActivityFrameEvidence, ActivityLock, ActivityPoint, ActivitySession},
    own_rows::FactOwner,
    reports::commit_pipeline::CommitPipelineIncrease,
    saved_report::{OwnRead, ReadRow},
};
use std::borrow::Cow;

/// A row that belongs beside a request that waits for the log.
pub enum CommitRow<'a, Own: Clone> {
    /// Reads and writes of a file with the log in it. Every engine counts them in the same way.
    FileIo(&'a FileIoCounters),
    /// What only this engine records, or the part of it that is about the log.
    Own(Cow<'a, Own>),
}

/// The words for a row that only its engine can explain.
pub struct CommitWords {
    pub summary: ReportText,
    /// What such a row can't show. A report says it once, however many rows need it.
    pub limitation: Option<ReportText>,
}

impl From<ReportText> for CommitWords {
    fn from(summary: ReportText) -> Self {
        Self { summary, limitation: None }
    }
}

pub trait OwnCommits: Clone {
    fn commit_row(&self) -> Option<CommitRow<'_, Self>>;
    /// `None` if this fact is never a row of that report.
    fn commit_words(&self) -> Option<CommitWords>;
}

/// Captures that say how big an engine's log was.
pub struct LogSizes<Dataset: 'static> {
    pub dataset: DatasetFields<Dataset>,
    /// The sources that say it. `None` is the whole capture.
    pub only: Option<&'static [&'static str]>,
}

/// One such capture, from before or after the request waited.
pub struct LogSizeRead<'a, Own: FactOwner> {
    pub read: OwnRead<'a, Own>,
    /// Where and when it was read. The report has compared that with the request.
    pub context: &'a NativeReadContext,
    /// The receipts of all its rows.
    pub receipts: Vec<&'a DiagnosticEvidenceRef>,
}

impl<'a, Own: FactOwner> LogSizeRead<'a, Own> {
    /// A row that nobody has a receipt for makes the capture a broken one.
    pub fn receipt(&self, row: &ReadRow<'_, Own>) -> Result<&'a DiagnosticEvidenceRef> {
        let found = self.receipts.iter().copied().find(|receipt| identifies(&receipt.native_key, row.sample));
        found.ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))
    }
}

/// Sample keys are unique only within the source that issued them.
fn identifies(record: &NativeRecordIdentity, sample: culprit_protocol::ObservedSample<'_>) -> bool {
    matches!(record, NativeRecordIdentity::Operational { source, key }
        if source == sample.source.as_str() && key == sample.key)
}

/// An engine that measures how much its log grew around a wait, and whose transaction wrote it.
pub trait OwnLogGrowth: FactOwner + 'static {
    const LOG_SIZES: &'static [LogSizes<Self::Dataset>];

    /// `frame` is the poll that saw the request wait, with everybody else that it saw. The captures come in the order of
    /// the caller, and some of them can be of another server.
    fn log_growth<Session: ActivitySession, Lock: ActivityLock, Source>(
        frame: &ActivityFrameEvidence<'_, ActivityPoint<Session, Lock>, Source>,
        sizes: &[LogSizeRead<'_, Self>],
    ) -> Result<Vec<CommitPipelineIncrease>>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::MeasurementScope;
    use culprit_protocol::{ObservedSample, ObservedSourceId};

    #[test]
    fn a_log_size_receipt_names_both_the_source_and_the_row() {
        let source = ObservedSourceId::new("log-sizes");
        let sample = ObservedSample::plain(&source, "db-1", MeasurementScope::Database);
        let receipt =
            |source: &str, key: &str| NativeRecordIdentity::Operational { source: source.into(), key: key.into() };
        assert!(identifies(&receipt("log-sizes", "db-1"), sample));
        assert!(!identifies(&receipt("log-sizes", "db-2"), sample));
        assert!(!identifies(&receipt("file-sizes", "db-1"), sample));
        assert!(!identifies(&NativeRecordIdentity::DiagnosticCheckpoint("db-1".into()), sample));
    }
}

//! What an engine's own rows show about how commits get into its log.
//!
//! Core puts the rows beside the request that waits, each with its receipt. The engine decides which of its facts belong
//! there, and what they say.

use culprit_model::{i18n::ReportText, resources::FileIoCounters};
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

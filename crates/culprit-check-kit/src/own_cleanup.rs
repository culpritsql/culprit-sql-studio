//! What an engine's own rows say about what holds its cleanup back.
//!
//! Core checks the rows and how each read ended, and writes the report. The engine decides which of its facts belong
//! there, and what they say together.

use crate::maintenance::RetentionDetails;
use culprit_model::{
    Error, Result, SourceOutcome,
    cleanup_report::{CleanupExplanation, CleanupReference},
    t,
};

/// The most rows that one report explains, and that one read of them may hold.
pub const MAX_CLEANUP_ROWS: usize = 10_000;

/// What one row says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CleanupFinding {
    /// Something that can hold cleanup back.
    Holder,
    /// The server looked and found nothing. Only such a row may come from a source that calls itself empty.
    NothingHeld,
}

/// A row that belongs in the report, with the engine's own fact in it.
pub struct CleanupRow<'a, Own> {
    pub reference: CleanupReference,
    pub own: &'a Own,
}

/// What an engine's rows say, before the report puts them in order and under their sources.
#[derive(Default)]
pub struct CleanupParts {
    /// Rows that each speak for themselves.
    pub points: Vec<CleanupExplanation>,
    /// Rows that say how far cleanup can go only together.
    pub retained: RetentionDetails,
}

pub trait OwnCleanup: Sized {
    /// `None` if this fact isn't about cleanup, or if `source` can't have read it.
    fn cleanup_finding(&self, source: &str) -> Option<CleanupFinding>;
    /// Whether this report also explains an incident that rests on this fact.
    fn explains_an_incident(&self) -> bool;
    /// What the rows say that have a finding.
    fn explain_cleanup(rows: Vec<CleanupRow<'_, Self>>, sources: &[SourceOutcome]) -> Result<CleanupParts>;
}

/// Rows and sources that contradict each other. The report is left out then, and the scan says so.
pub fn invalid_cleanup() -> Error {
    Error::invalid(t!("view.cleanup.invalid"))
}

//! What an engine's own rows say about what holds its cleanup back.
//!
//! The shared report checks the rows and how each read ended. The engine decides which of its facts belong there, what
//! they say together, and where a scan or a saved capture has them.

use crate::maintenance::{RetainedCleanup, RetentionDetails, RetentionSlotProof};
use culprit_model::{
    Error, Result, SourceOutcome,
    cleanup_report::{CleanupExplanation, CleanupReference},
    t,
};
use culprit_protocol::{
    own_rows::{Lends, StoredRow},
    own_scan::{HostScan, RowOf},
};
use std::{borrow::Cow, collections::BTreeSet};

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

/// One row before the report has checked it.
pub struct CleanupSample<'a, Own: Clone> {
    pub source: Cow<'a, str>,
    pub key: Cow<'a, str>,
    pub own: Cow<'a, Own>,
    /// Whether the row itself holds up. One that doesn't refuses the whole report.
    pub is_valid: bool,
}

impl<'a, Own: Clone> CleanupSample<'a, Own> {
    /// A row as the host keeps it. `None` if its fact isn't one of this engine.
    pub fn kept<Row: StoredRow + Lends<Own>>(row: &'a Row) -> Option<Self> {
        let sample = row.sample();
        Some(Self {
            source: sample.source.as_str().into(),
            key: sample.key.into(),
            own: Cow::Borrowed(row.lend()?),
            is_valid: row.is_valid(),
        })
    }
}

/// What a scan read about cleanup.
pub struct ScannedCleanup<'a, Own: Clone> {
    /// How the reads of this report ended, and only those.
    pub sources: Vec<SourceOutcome>,
    pub found: FoundCleanup<'a, Own>,
}

pub enum FoundCleanup<'a, Own: Clone> {
    /// Rows that the report checks one by one.
    Rows {
        /// Reads that the report answers for, even if they brought no row.
        reads: Vec<&'a str>,
        /// Sources with something that their read can't have brought. The report says so.
        refused: BTreeSet<String>,
        rows: Vec<CleanupSample<'a, Own>>,
    },
    /// A read that the engine has checked as a whole, and what it says. One by one, its rows would say less.
    Whole(Result<CleanupParts>),
}

/// Where a host has an engine's facts about cleanup, and which of its saved captures can answer alone.
pub trait ReadsCleanup<Scan: HostScan>: OwnCleanup + Clone {
    /// `None` if the scan never asked. `sources` says how every read of the scan ended.
    fn scanned<'a>(scan: &'a Scan, database: &str, sources: &[SourceOutcome]) -> Option<ScannedCleanup<'a, Self>>
    where
        Self: 'a;

    /// Who holds cleanup back, for the check that names them. Empty if this engine gives that check nothing beside the
    /// oldest transaction, which every scan measures.
    fn holders(scan: &Scan) -> Vec<RetainedCleanup>;

    /// The replication slots that alone hold cleanup back, each proven by a complete read. Empty if the engine has none.
    fn lone_slots(scan: &Scan) -> Vec<RetentionSlotProof>;

    /// Refuse a saved capture that can't answer alone, because of where it ran or of what its rows are.
    fn check_saved<'a>(source: &Scan::Source, rows: impl Iterator<Item = &'a RowOf<Scan>>) -> Result<()>
    where
        RowOf<Scan>: 'a,
        Scan::Source: 'a;

    /// Whether the report is about this source of a capture that can answer.
    fn reports(source: &str) -> bool;

    /// Whether `row` establishes that `holder` holds cleanup back in this engine.
    fn supports_holder(row: &RowOf<Scan>, holder: &culprit_model::OpenTransaction) -> bool;
}

/// Rows and sources that contradict each other. The report is left out then, and the scan says so.
pub fn invalid_cleanup() -> Error {
    Error::invalid(t!("view.cleanup.invalid"))
}

#[cfg(test)]
mod tests {
    #[test]
    fn one_cleanup_read_can_hold_a_full_capture_page() {
        assert_eq!(super::MAX_CLEANUP_ROWS, culprit_model::limits::MAX_RESULT_ROWS);
    }
}

//! Rows that a check looks at as they are. A live scan asks their read itself, and a saved capture brings the same rows.
use super::{AnyRow, ReadRow, RowsOfReads};
use crate::{
    saved_scan::{ObservedFact, OwnParts, SavedCapture, ScanParts, ScanSources},
    scan_sources::same_id,
};
use culprit_model::{Result, Source, error_detail::DeliveryProblem, locate_error};
use std::fmt;

/// A row that a check looks at. Its read says so in `READ_BY`, with [`CheckedRows::of`] this row.
pub trait CheckedRow: ReadRow {
    /// Where the row is from. The words for it and what it needs are only there.
    const SOURCE: &'static Source;
    /// The subject that the check names for this row, so a finding from a saved capture leads to the row.
    fn subject_key(&self) -> String;
}

/// The same without the type of the row, for the value in which an engine says what a scan makes of a read.
#[derive(Clone, Copy)]
pub struct CheckedRows {
    source: &'static Source,
    subject_key: fn(&dyn AnyRow) -> Option<String>,
}

impl CheckedRows {
    pub const fn of<Row: CheckedRow>() -> Self {
        Self { source: Row::SOURCE, subject_key: |row| row.as_any().downcast_ref::<Row>().map(Row::subject_key) }
    }

    pub const fn source(self) -> &'static Source {
        self.source
    }

    /// The table asks this of the names that the read gives its rows, so the check can't wait for a source that never comes.
    pub const fn assert_fits(self, sources: &[&str]) {
        assert!(
            sources.len() == 1 && same_id(sources[0], self.source.name),
            "a read whose rows a check looks at has one source, and the row names the same one"
        );
    }

    /// What the check names for this row, for an engine that saves several reads in one capture. `None` if it's the row of
    /// another read.
    pub fn subject(self, row: &dyn AnyRow) -> Option<String> {
        (self.subject_key)(row)
    }

    /// The place of a row in a scan, whether the scan asked for it or a capture had it. `None` if it's the row of another read.
    pub fn observed<Own: RowsOfReads>(self, fact: Own) -> Option<ObservedFact<Own>> {
        let row = fact.read_row()?;
        self.subject(row)?;
        Some(ObservedFact { source: self.source.name, scope: row.scope(), fact })
    }

    /// What a scan gets from a saved capture of the read.
    pub(crate) fn captured<Own: RowsOfReads + Clone, Source, Recorded: OwnParts>(
        self,
        capture: &SavedCapture<'_, Own, Source, Own>,
    ) -> Result<ScanParts<Own, Recorded>> {
        let mut parts = ScanParts::new(ScanSources::AsRead);
        for &(position, fact) in &capture.rows {
            let foreign = || locate_error!(DeliveryProblem::Integrity.error());
            let subject = fact.read_row().and_then(|row| self.subject(row)).ok_or_else(foreign)?;
            parts.about.push((subject, position));
            parts.observed.push(self.observed(fact.clone()).ok_or_else(foreign)?);
        }
        Ok(parts)
    }
}

/// Two reads never have the same source, so it tells them apart.
impl PartialEq for CheckedRows {
    fn eq(&self, other: &Self) -> bool {
        self.source == other.source
    }
}

impl Eq for CheckedRows {}

impl fmt::Debug for CheckedRows {
    fn fmt(&self, to: &mut fmt::Formatter<'_>) -> fmt::Result {
        to.debug_tuple("CheckedRows").field(&self.source.name).finish()
    }
}

/// The sources of an engine, and after them those of its checked reads, each of them once. So a new read brings its own.
pub const fn with_checked<const N: usize>(sources: &[Source], checked: &[Option<CheckedRows>]) -> [Source; N] {
    assert!(!sources.is_empty(), "every engine has a source");
    let mut all = [sources[0]; N];
    let (mut count, mut at) = (0, 0);
    while at < sources.len() {
        all[count] = sources[at];
        count += 1;
        at += 1;
    }
    at = 0;
    while at < checked.len() {
        if let Some(source) = new_source(sources, checked, at) {
            all[count] = *source;
            count += 1;
        }
        at += 1;
    }
    assert!(count == N, "count_with_checked counts the same sources");
    all
}

pub const fn count_with_checked(sources: &[Source], checked: &[Option<CheckedRows>]) -> usize {
    let (mut count, mut at) = (sources.len(), 0);
    while at < checked.len() {
        count += new_source(sources, checked, at).is_some() as usize;
        at += 1;
    }
    count
}

/// The source of this read, unless the engine or a read before it has the same one.
const fn new_source(sources: &[Source], checked: &[Option<CheckedRows>], read: usize) -> Option<&'static Source> {
    let Some(CheckedRows { source, .. }) = checked[read] else { return None };
    let mut at = 0;
    while at < sources.len() {
        if same_id(sources[at].name, source.name) {
            return None;
        }
        at += 1;
    }
    at = 0;
    while at < read {
        if let Some(before) = checked[at]
            && same_id(before.source.name, source.name)
        {
            return None;
        }
        at += 1;
    }
    Some(source)
}

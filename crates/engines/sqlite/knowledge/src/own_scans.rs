//! What the checks do with each saved capture of SQLite, for a scan that runs without a server.

use culprit_model::{Capability, Result, Source as DeclaredSource, SourceId, SourceState};
use culprit_protocol::{
    DatasetFields::{self, Native, Operational},
    declared_reads::CheckedRows,
    saved_scan::{
        CaptureSubject, OnlyLive, RowUse, RowsBySource, SavedCapture, SavedIndexReads, SavedRow, SavedScans,
        SavedSource, ScanAnswer, ScanParts, ScanRead, ScanSources, ScanUse, rows_by_source,
    },
};
use std::convert::Infallible;

use crate::{
    SqliteCheck,
    evidence::SqliteFact,
    invalid,
    reads::{FILE_SOURCE, Read, SqliteDataset, WAL_SOURCE},
    selected::retained_wal,
};

/// What a scan makes of the rows of a read, if it isn't the same for every engine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileAnalysis {
    LogSize,
    /// A check looks at each row as it is, and a scan asks the read itself.
    TheRowItself(CheckedRows),
}

const WAL: RowUse = RowUse::Judged(&[SqliteCheck::SqliteWal.name()]);

impl<Source: 'static, Row: SavedRow + 'static> SavedScans<Source, Row> for SqliteFact {
    type Recorded = Infallible;
    type Catalog = Self;

    fn use_in_scan(source: SavedSource<SqliteDataset>) -> ScanAnswer<Self, Source, Row> {
        match source {
            SavedSource::QueryHistory
            | SavedSource::ResourceHistory
            | SavedSource::DeadlockHistory
            | SavedSource::Activity => ScanUse::NotCollected,
            SavedSource::Snapshot(dataset) => {
                let Some(read) = Read::from_snapshot(&dataset) else { return ScanUse::NotCollected };
                (read.read_by)().map(|analysis| match analysis {
                    FileAnalysis::LogSize => ScanRead::Rows(file_health),
                    FileAnalysis::TheRowItself(rows) => ScanRead::themselves(rows),
                })
            }
        }
    }

    fn use_for_a_server(_: SavedSource<SqliteDataset>) -> Option<ScanAnswer<Self, Source, Row>> {
        None
    }

    fn supplies(source: SavedSource<SqliteDataset>) -> &'static [DeclaredSource] {
        match source {
            SavedSource::Snapshot(Operational) => &[WAL_SOURCE],
            _ => &[],
        }
    }

    fn only_live(capability: Capability) -> Option<OnlyLive> {
        (capability == Capability::QueryPlans).then_some(OnlyLive::NoSavedPlans)
    }

    fn index_reads() -> Option<SavedIndexReads> {
        None
    }

    fn rows(source: SavedSource<SqliteDataset>, _: CaptureSubject) -> RowsBySource {
        match source {
            SavedSource::Snapshot(Operational) => rows_by_source([FILE_SOURCE], &[(FILE_SOURCE, WAL)]),
            // Its one source has the answer of its dataset.
            SavedSource::Snapshot(Native(dataset)) => rows_by_source([dataset.read().source], &[]),
            _ => RowsBySource::new(),
        }
    }

    /// The host sums up its captures with those of the other engines.
    fn shown_as_recorded(
        _: DatasetFields<SqliteDataset>,
        _: &SavedCapture<'_, Self, Source, Row>,
    ) -> Result<Option<Vec<Self>>> {
        Ok(None)
    }
}

/// How large the write-ahead log is. A file that has none has no row for it.
fn file_health<Source, Row: SavedRow>(
    capture: &SavedCapture<'_, SqliteFact, Source, Row>,
) -> Result<ScanParts<SqliteFact, Infallible>> {
    let mut logs = capture.rows.iter().filter_map(|(position, row)| Some((*position, retained_wal(row.counters()?)?)));
    let Some((position, health)) = logs.next() else { return Ok(ScanParts::new(ScanSources::AsRead)) };
    // One file has one log. Two rows contradict each other.
    if logs.next().is_some() {
        return Err(invalid());
    }
    let wal = SourceState::Collected.recorded_outcome(SourceId::parse(WAL_SOURCE.name)?, capture.complete);
    let mut parts = ScanParts::new(ScanSources::AsReadAnd(vec![wal]));
    parts.facts.push(SqliteFact::FileHealth(Box::new(health)));
    parts.about_the_database.push(position);
    Ok(parts)
}

#[cfg(test)]
mod tests;

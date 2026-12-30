//! What the checks do with each saved capture of SQLite, for a scan that runs without a server.

use culprit_model::{
    Capability, Result, Source as DeclaredSource, SourceId, SourceState, derived_diagnosis::EvidenceUse,
};
use culprit_protocol::{
    DatasetFields::{self, *},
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

const WAL: RowUse = RowUse::Judged(&[SqliteCheck::SqliteWal.name()]);

impl<Source: 'static, Row: SavedRow + 'static> SavedScans<Source, Row> for SqliteFact {
    type Recorded = Infallible;
    type Catalog = Self;

    fn use_in_scan(source: SavedSource<SqliteDataset>) -> ScanAnswer<Self, Source, Row> {
        if let SavedSource::Snapshot(dataset) = &source
            && let Some(read_by) = Read::from_snapshot(dataset).and_then(|read| read.read_by)
        {
            return read_by().map(|none| match none {});
        }
        match source {
            SavedSource::QueryHistory
            | SavedSource::ResourceHistory
            | SavedSource::DeadlockHistory
            | SavedSource::Activity => ScanUse::NotCollected,
            SavedSource::Snapshot(dataset) => match dataset {
                Operational => ScanUse::Read(ScanRead::Rows(file_health)),
                Settings | Tables | Indexes | Columns | Statistics | ForeignKeys | Triggers => ScanUse::Shared,
                Objects => ScanUse::EvidenceOnly(EvidenceUse::OtherCaptures),
                StatementCounters
                | StatementDefinitions
                | Cleanup
                | Replication
                | CurrentRequestWork
                | ReadableSecondaryRecovery
                | NativeFailures
                | Jobs
                | CheckConstraints
                | MaintenanceProgress
                | Partitions
                | RetainedPlans => ScanUse::NotCollected,
                // The table has answered for these.
                Sequences | Native(_) => ScanUse::NotCollected,
            },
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

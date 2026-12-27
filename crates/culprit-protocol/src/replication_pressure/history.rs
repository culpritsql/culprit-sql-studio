//! Select consecutive captures to distinguish a single increase from sustained replication pressure.
use super::{ReplicationSource, qualified_context};
use crate::counter_history::{CounterHistory, HistoryBoundary, HistoryWindow};
use culprit_model::{Result, parse_utc_instant};

pub const REPLICATION_PRESSURE_CAPTURE_COUNT: u32 = 3;

pub fn replication_history<'a, Source: ReplicationSource + 'a>(
    anchor: &Source,
    candidates: impl IntoIterator<Item = (usize, &'a Source)>,
) -> Result<CounterHistory> {
    let (Some(owner), Some(series)) = (qualified_context(anchor), anchor.replication_header()) else {
        return Ok(CounterHistory { preceding: Vec::new(), boundary: Some(HistoryBoundary::UnqualifiedCapture) });
    };
    let end = parse_utc_instant(&owner.observed_until)?;
    let mut windows = Vec::new();
    for (index, source) in candidates {
        let Some(header) = source.replication_header().filter(|header| series.same_series(header)) else { continue };
        let interruption = match qualified_context(source) {
            None => Some(HistoryBoundary::UnqualifiedCapture),
            Some(context) if context.database_writable != owner.database_writable => Some(HistoryBoundary::ChangedRole),
            Some(_) => None,
        };
        let window = HistoryWindow::snapshot(index, header.snapshot, interruption)?;
        if !window.begins_after(end) {
            windows.push(window);
        }
    }
    CounterHistory::before(&owner.observed_from, windows, REPLICATION_PRESSURE_CAPTURE_COUNT - 1)
}

/// The captures before `anchor` in the same series, for a read that asks only whether a copy was in trouble before.
/// Such a read subtracts no measures, so a changed role or a source that couldn't be read doesn't end the series.
pub fn replication_series<'a, Source: ReplicationSource + 'a>(
    anchor: &Source,
    candidates: impl IntoIterator<Item = (usize, &'a Source)>,
) -> Result<CounterHistory> {
    let Some(series) = anchor.replication_header() else { return Ok(CounterHistory::default()) };
    let end = parse_utc_instant(&series.snapshot.observed_until)?;
    let mut windows = Vec::new();
    for (index, source) in candidates {
        let Some(header) = source.replication_header().filter(|header| series.same_series(header)) else { continue };
        let window = HistoryWindow::snapshot(index, header.snapshot, None)?;
        if !window.begins_after(end) {
            windows.push(window);
        }
    }
    CounterHistory::before(&series.snapshot.observed_from, windows, REPLICATION_PRESSURE_CAPTURE_COUNT - 1)
}

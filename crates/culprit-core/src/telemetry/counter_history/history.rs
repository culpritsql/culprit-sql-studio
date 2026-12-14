use super::{CollectionDescription, CollectionStop, CounterHistorySource, Result};
use culprit_protocol::counter_history::{CounterHistory, HistoryBoundary, HistoryWindow};

/// Bind the nearest originals by native clock. A capture with a changed or unknown owner interrupts digest continuity.
pub fn counter_history_predecessors<'a>(
    current: &CollectionDescription,
    candidates: impl IntoIterator<Item = (usize, &'a CollectionDescription)>,
) -> Result<Vec<usize>> {
    let Some(family) = CounterHistorySource::for_capture(current) else { return Ok(vec![]) };
    let header = current
        .observation
        .snapshot()
        .ok_or_else(|| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))?;
    let mut times = Vec::new();
    for (index, source) in candidates {
        if current.target != source.target || current.source != source.source {
            continue;
        }
        let admitted =
            current.partition == source.partition && CounterHistorySource::for_capture(source) == Some(family);
        let interruption = if admitted {
            None
        } else if family == CounterHistorySource::MysqlDigests
            && CounterHistorySource::database_series(source) == Some(family)
        {
            // A closer raw digest capture must block comparisons, even when its physical owner was lost.
            Some(HistoryBoundary::UnqualifiedCapture)
        } else {
            continue;
        };
        let prior = source
            .observation
            .snapshot()
            .ok_or_else(|| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))?;
        times.push(HistoryWindow::snapshot(index, prior, interruption)?);
    }
    Ok(CounterHistory::before(&header.observed_from, times, family.depth())?.preceding)
}

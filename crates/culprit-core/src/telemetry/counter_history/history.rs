use super::{
    CollectionDescription, CollectionStop, CounterHistorySource, Result, counter_history_depth, counter_history_source,
};
use culprit_protocol::counter_history::{CounterHistory, HistoryBoundary, HistoryWindow};

/// The latest non-overlapping observation is the only eligible endpoint for a one-window comparison.
pub fn counter_history_predecessor<'a>(
    current: &CollectionDescription,
    candidates: impl IntoIterator<Item = (usize, &'a CollectionDescription)>,
) -> Result<Option<usize>> {
    Ok(predecessors(current, candidates, 1)?.first().copied())
}

/// Bind the nearest originals by native clock. A capture with a changed or unknown owner interrupts digest continuity.
pub fn counter_history_predecessors<'a>(
    current: &CollectionDescription,
    candidates: impl IntoIterator<Item = (usize, &'a CollectionDescription)>,
) -> Result<Vec<usize>> {
    predecessors(current, candidates, counter_history_depth(current))
}

fn predecessors<'a>(
    current: &CollectionDescription,
    candidates: impl IntoIterator<Item = (usize, &'a CollectionDescription)>,
    limit: u32,
) -> Result<Vec<usize>> {
    let Some(family) = CounterHistorySource::for_capture(current) else { return Ok(vec![]) };
    let header = current
        .observation
        .snapshot()
        .ok_or_else(|| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))?;
    let mut times = Vec::new();
    for (index, source) in candidates {
        if current.target != source.target || current.source != source.source || !family.same_series(current, source) {
            continue;
        }
        let prior = source
            .observation
            .snapshot()
            .ok_or_else(|| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))?;
        let interruption = (current.partition != source.partition || !counter_history_source(source))
            .then_some(HistoryBoundary::UnqualifiedCapture);
        times.push(HistoryWindow::snapshot(index, prior, interruption)?);
    }
    Ok(CounterHistory::before(&header.observed_from, times, limit)?.preceding)
}

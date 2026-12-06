use super::{
    CollectionDescription, CollectionStop, CounterHistorySource, Result, counter_history_depth, counter_history_source,
};
use crate::telemetry::identity;
use culprit_model::parse_utc_instant;
use culprit_protocol as protocol;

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
    let header =
        current.observation.snapshot().ok_or_else(|| crate::locate_error!(CollectionStop::InvalidPage.error()))?;
    let mut boundary = identity::parse_utc_instant(&header.observed_from)?;
    let mut times = Vec::new();
    for (index, source) in candidates {
        if current.target != source.target || current.source != source.source || !family.same_series(current, source) {
            continue;
        }
        let prior =
            source.observation.snapshot().ok_or_else(|| crate::locate_error!(CollectionStop::InvalidPage.error()))?;
        times.push((
            identity::parse_utc_instant(&prior.observed_until)?,
            identity::parse_utc_instant(&prior.observed_from)?,
            index,
            source,
        ));
    }
    times.sort_unstable_by_key(|&(until, from, index, _)| (until, from, index));
    let mut selected = Vec::new();
    while selected.len() < limit as usize {
        let Some((end, from, index, source)) = times.pop() else { break };
        if end >= boundary
            || (boundary - end).to_std().is_ok_and(|age| age > culprit_protocol::MAX_COUNTER_HISTORY_SPAN)
            || times.last().is_some_and(|(older, ..)| *older >= from)
            || !counter_history_source(source)
            || current.partition != source.partition
        {
            break;
        }
        selected.push(index);
        boundary = from;
    }
    Ok(selected)
}

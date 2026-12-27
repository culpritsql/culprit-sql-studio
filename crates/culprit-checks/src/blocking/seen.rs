//! Which of the short waits of an hour are kept with everybody who took part.
use super::{
    SeenAt, SharedWait, taking_part,
    waits::{waited_ms, waits_for_lock},
};
use culprit_model::{Result, UtcInstant, ledger::UtcHour, wait_resources::ObservedWaitResource};
use culprit_protocol::{
    DiagnosticCaptureRef,
    activity::{ActivityLock, NativeSessionDetails, RequestPoint},
    blocking::{BlockingClassifier, MAX_SEEN_WAITS, SeenWait, SeenWaits, ShortWait},
};
use std::cmp::Reverse;

/// So many of the waits of one poll are kept.
const MAX_OF_A_POLL: usize = 4;

/// An hour is explained with the longest waits for so many things.
pub const MAX_THINGS_OF_AN_HOUR: u32 = 64;

/// The longest of the lock waits for which a poll opens no incident, each with everybody who took part. A wait of which
/// nobody knows who caused it is left out, because it says nothing more than the hour itself.
pub fn short_waits<'a, Wait, N, L>(
    seen: &SeenAt<'_, 'a, RequestPoint<N, L>>,
    waits: &[SharedWait<'a, Wait, RequestPoint<N, L>>],
    capture: &DiagnosticCaptureRef,
    at: &UtcInstant,
    classifier: &(impl BlockingClassifier + ?Sized),
) -> Result<Vec<ShortWait>>
where
    N: NativeSessionDetails + Clone,
    L: ActivityLock + Clone,
{
    let longest = |wait: &SharedWait<'a, Wait, _>| {
        let named = wait.waiting.iter().filter_map(|row| waited_ms(row)).max();
        named.max(wait.counted.and_then(|counted| counted.longest_ms))
    };
    let mut locks: Vec<_> = waits.iter().filter(|wait| waits_for_lock(wait.shown_by)).collect();
    locks.sort_by_key(|wait| Reverse(longest(wait)));
    let mut kept = Vec::new();
    for wait in locks.into_iter().take(MAX_OF_A_POLL) {
        let taken = taking_part(seen, &wait.shown_by.key, None, classifier)?;
        if taken.edges.is_empty() {
            continue;
        }
        let named = u32::try_from(wait.waiting.len()).unwrap_or(u32::MAX);
        let resources = wait.shown_by.wait.iter().flat_map(|wait| &wait.identified_resources);
        kept.push(ShortWait {
            waited_for: resources.into_iter().next().cloned(),
            wait: SeenWait {
                at: at.clone(),
                capture: capture.clone(),
                waiting: wait.counted.map_or(named, |counted| counted.at_least.max(named)),
                longest: longest(wait),
                taken,
            },
        });
    }
    Ok(kept)
}

/// Adds what one poll saw. `earlier` is what the hour already has for the same thing.
///
/// The waits that lasted longest say most about who made others wait. The rest only count. A poll that is analyzed again
/// changes nothing as long as its wait is among the kept ones.
///
/// `None` if the time of the poll is in no hour.
pub fn seen_in_hour(
    earlier: Option<SeenWaits>,
    waited_for: Option<&ObservedWaitResource>,
    wait: SeenWait,
) -> Option<SeenWaits> {
    let hour = UtcHour::containing(&wait.at).start()?;
    let same = earlier.filter(|page| page.hour == hour && page.waited_for.as_ref() == waited_for);
    let mut page = same.unwrap_or_else(|| SeenWaits {
        waited_for: waited_for.cloned(),
        hour,
        kept: Vec::new(),
        others: 0,
        longest_other: None,
    });
    if page.kept.iter().any(|kept| kept.capture == wait.capture) {
        return Some(page);
    }
    page.kept.push(wait);
    page.kept.sort_by(|one, other| (Reverse(one.longest), &one.at).cmp(&(Reverse(other.longest), &other.at)));
    for left_out in page.kept.drain(MAX_SEEN_WAITS.min(page.kept.len())..) {
        page.others = page.others.saturating_add(1);
        page.longest_other = page.longest_other.max(left_out.longest);
    }
    Some(page)
}

#[cfg(test)]
mod tests;

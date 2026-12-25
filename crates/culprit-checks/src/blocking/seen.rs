//! Which of the short waits of an hour are kept with everybody who took part.
use culprit_model::{ledger::UtcHour, wait_resources::ObservedWaitResource};
use culprit_protocol::blocking::{MAX_SEEN_WAITS, SeenWait, SeenWaits};
use std::cmp::Reverse;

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

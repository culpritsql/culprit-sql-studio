//! Whether two hours can be runs of one job that somebody planned. A job comes at the same time of its week or month, and a
//! problem that comes back usually doesn't.
use culprit_model::ledger::UtcHour;
use std::{collections::BTreeSet, ops::Range};

/// A clock change and a late start both fit in here.
const HOURS_OFF: i64 = 2;
const WEEKS: std::ops::RangeInclusive<i64> = 1..=4;
/// Nobody knows the server's time zone here, and the last day of its month can start 14 hours before that of UTC.
const LAST_DAY: i64 = 24 + 14;

/// The first hour of the run that this one is in. `like_it` are the other hours with about as much.
pub(super) fn run_since(like_it: &BTreeSet<UtcHour>, now: UtcHour) -> UtcHour {
    std::iter::successors(Some(now), |hour| Some(hour.earlier(1)).filter(|hour| like_it.contains(hour)))
        .last()
        .unwrap_or(now)
}

/// The run of the day before that started at the same time as this one. One on the day before that has to have done so
/// too: with a single one, it can also be a problem that is still there on its second day.
pub(super) fn started_the_day_before(like_it: &BTreeSet<UtcHour>, start: UtcHour) -> Option<Range<UtcHour>> {
    let run = |days: i64| {
        let planned = start.earlier(days * 24);
        let is_start = |hour: &&UtcHour| !like_it.contains(&hour.earlier(1));
        like_it.range(planned.earlier(HOURS_OFF)..=planned.earlier(-HOURS_OFF)).rfind(is_start).copied()
    };
    run(2)?;
    let from = run(1)?;
    let until = (1..).map(|hours| from.earlier(-hours)).find(|hour| !like_it.contains(hour))?;
    Some(from..until)
}

/// Compares the hours and not the days, so a job around midnight stays the same job.
pub(super) fn is_same_schedule(earlier: UtcHour, now: UtcHour) -> bool {
    let weeks = WEEKS.map(|weeks| now.earlier(weeks * 7 * 24));
    weeks.chain(a_month_before(now)).any(|planned| (planned.0 - earlier.0).abs() <= HOURS_OFF)
}

/// The same time on the day with the same number. For the last day of a month also on that of the month before.
fn a_month_before(now: UtcHour) -> impl Iterator<Item = UtcHour> {
    let months = now.month().and_then(|month| Some((month.start.earlier(1).month()?, month)));
    let days = months.map(|(before, month)| {
        let same_number = UtcHour(before.start.0 + now.0 - month.start.0);
        let until_end = month.end.0 - now.0;
        [
            before.contains(&same_number).then_some(same_number),
            (until_end <= LAST_DAY).then(|| before.end.earlier(until_end)),
        ]
    });
    days.into_iter().flatten().flatten()
}

#[cfg(test)]
mod tests;

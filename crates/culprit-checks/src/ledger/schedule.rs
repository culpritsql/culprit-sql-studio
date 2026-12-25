//! Whether two hours can be runs of one job that somebody planned. A job comes at the same time of its week or month, and a
//! problem that comes back usually doesn't.
use culprit_model::ledger::UtcHour;

/// A clock change and a late start both fit in here.
const HOURS_OFF: i64 = 2;
const WEEKS: std::ops::RangeInclusive<i64> = 1..=4;
/// Nobody knows the server's time zone here, and the last day of its month can start 14 hours before that of UTC.
const LAST_DAY: i64 = 24 + 14;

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

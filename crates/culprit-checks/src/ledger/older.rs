//! What an hour is compared with: the hours right before it one by one, and of the weeks before them how much each hour had.
use super::{DAYS_KEPT, DAYS_WITH_HOURS, DaysBefore, HeavyHour, HoursBefore, LedgerPages};
use culprit_model::{
    Result, TelemetryInterval, UtcInstant,
    ledger::{EarlierPages, LedgerKey, OlderHours, UtcHour},
};
use std::collections::BTreeMap;

/// Everything that is saved about these scopes and that [`compare`](super::compare) needs for an interval.
pub fn read_earlier<'a>(
    saved: &dyn LedgerPages,
    scopes: impl IntoIterator<Item = &'a str>,
    interval: &TelemetryInterval,
) -> Result<EarlierPages> {
    let mut earlier = EarlierPages::default();
    let Ok(from) = UtcInstant::parse(&interval.from) else { return Ok(earlier) };
    let hour = UtcHour::containing(&from);
    let window = HeavyHour::LIMIT.window(hour);
    let older_than = window.before.earlier(window.hours.into());
    for scope in scopes {
        earlier.hours.extend(saved.hours(scope, window)?);
        let mut older = Older::default();
        // One day at a time, because the pages of all of them together need a lot of memory.
        for days in 0..i64::from(DAYS_WITH_HOURS) {
            for page in saved.hours(scope, HoursBefore { before: older_than.earlier(days * 24), hours: 24 })? {
                let amounts = page.entries.into_iter().map(|(key, value)| (key, page.hour, value.size()));
                older.add(page.source, page.epoch, amounts);
            }
        }
        for page in saved.days(scope, DaysBefore { before: hour.in_day().0, days: DAYS_KEPT })? {
            let amounts = page.busiest.into_iter().flat_map(|(key, busiest)| {
                let hours = page.day.hours().zip(0..).filter(move |(_, of_day)| busiest.hours.contains(*of_day));
                hours.map(move |(hour, _)| (key.clone(), hour, busiest.amount))
            });
            older.add(page.source, page.epoch, amounts);
        }
        earlier.older.extend(older.0.into_iter().map(|((source, epoch), amounts)| {
            let scope = scope.to_owned();
            OlderHours { scope, source, epoch, amounts }
        }));
    }
    Ok(earlier)
}

/// By source and epoch.
#[derive(Default)]
struct Older(BTreeMap<(String, String), BTreeMap<LedgerKey, Vec<(UtcHour, f64)>>>);

impl Older {
    fn add(&mut self, source: String, epoch: String, amounts: impl Iterator<Item = (LedgerKey, UtcHour, f64)>) {
        let known = self.0.entry((source, epoch)).or_default();
        for (key, hour, amount) in amounts.filter(|(key, _, amount)| key.has_busiest_hours() && *amount > 0.0) {
            known.entry(key).or_default().push((hour, amount));
        }
    }
}

#[cfg(test)]
mod tests;

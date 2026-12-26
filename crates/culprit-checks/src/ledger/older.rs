//! What an hour is compared with: the hours right before it one by one, and of the weeks before them how much each hour had.
use super::{DAYS_KEPT, DAYS_WITH_HOURS, DaysBefore, HeavyHour, HoursBefore, LedgerPages, pages::followed_entries};
use crate::query_family::recorded::TEXT_RULES;
use culprit_model::{
    Result, TelemetryInterval, UtcInstant,
    ledger::{EarlierPages, HourPage, LedgerKey, LedgerMeasure, LedgerValue, OlderHours, TextRules, UtcHour},
    workload::family::{FollowedAs, StatementId, WorkExtent},
};
use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet},
};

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
        let mut older = Older { scope, hours: BTreeMap::new() };
        // One day at a time, because the pages of all of them together need a lot of memory.
        for days in 0..i64::from(DAYS_WITH_HOURS) {
            let mut pages = saved.hours(scope, HoursBefore { before: older_than.earlier(days * 24), hours: 24 })?;
            pages.sort_by_key(|page| Reverse(page.hour));
            for page in pages {
                let amounts = followed_entries(&page).into_iter().map(|(key, value)| (key, page.hour, value.size()));
                let of_source =
                    older.add(&page.source, &page.epoch, amounts, known(page.text_rules, page.statements()));
                for measure in read_whole(&page) {
                    of_source.read.entry(measure).or_default().insert(page.hour);
                }
                for key in page.large_so_far.iter().filter_map(|key| page.followed_key(key)) {
                    of_source.large_so_far.entry(key).or_default().insert(page.hour);
                }
            }
        }
        let mut days = saved.days(scope, DaysBefore { before: hour.in_day().0, days: DAYS_KEPT })?;
        days.sort_by_key(|page| Reverse(page.day));
        for page in days {
            let amounts = page.busiest.iter().flat_map(|(key, busiest)| {
                let hours = page.day.hours().zip(0..).filter(|(_, of_day)| busiest.hours.contains(*of_day));
                hours.map(|(hour, _)| (key.clone(), hour, busiest.amount))
            });
            older.add(&page.source, &page.epoch, amounts, known(page.text_rules, page.statements()));
        }
        earlier.older.extend(older.hours.into_values());
    }
    Ok(earlier)
}

/// Under other rules, a text had another digest.
pub(super) fn known(
    rules: Option<TextRules>,
    statements: BTreeMap<StatementId, FollowedAs>,
) -> impl Iterator<Item = (StatementId, FollowedAs)> {
    statements.into_iter().filter(move |_| rules == Some(TEXT_RULES))
}

/// What this hour has every number of. Under other rules, a statement had another name.
fn read_whole(page: &HourPage) -> impl Iterator<Item = LedgerMeasure> {
    let is_certain = page.is_whole() && page.text_rules == Some(TEXT_RULES);
    let is_lost = |value: &LedgerValue| matches!(value, LedgerValue::Sum { extent: WorkExtent::AtLeast, .. });
    let lost: BTreeSet<_> =
        page.entries.iter().filter(|(_, value)| is_lost(value)).map(|(key, _)| key.measure).collect();
    page.measured.iter().copied().filter(move |measure| is_certain && !lost.contains(measure))
}

struct Older<'a> {
    scope: &'a str,
    /// By source and epoch.
    hours: BTreeMap<(String, String), OlderHours>,
}

impl Older<'_> {
    /// The newest hours come first.
    fn add(
        &mut self,
        source: &str,
        epoch: &str,
        amounts: impl Iterator<Item = (LedgerKey, UtcHour, f64)>,
        statements: impl Iterator<Item = (StatementId, FollowedAs)>,
    ) -> &mut OlderHours {
        let known = self.hours.entry((source.into(), epoch.into())).or_insert_with(|| OlderHours {
            scope: self.scope.into(),
            source: source.into(),
            epoch: epoch.into(),
            amounts: BTreeMap::new(),
            read: BTreeMap::new(),
            large_so_far: BTreeMap::new(),
            statements: BTreeMap::new(),
        });
        for (key, hour, amount) in amounts.filter(|(key, _, amount)| key.has_busiest_hours() && *amount > 0.0) {
            known.amounts.entry(key).or_default().push((hour, amount));
        }
        for (id, followed) in statements {
            known.statements.entry(id).or_insert(followed);
        }
        known
    }
}

#[cfg(test)]
mod tests;

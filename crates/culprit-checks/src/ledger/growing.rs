//! Whether work grows from week to week. A Monday has more of it than a Sunday, so a day is only compared with the same day
//! of the weeks before.
use super::{
    Ledger, OlderAmounts,
    heavy_hour::{database_key, own_key},
};
use culprit_check_kit::evidence::HIGH_MS_A_DAY;
use culprit_model::{
    cause::CauseSubject,
    ledger::{LedgerKey, Reading, UtcHour},
    workload::{
        PER_DAY_MIN_HOURS,
        family::StatementId,
        share::{CallsCompared, GrowingWork, GrownDay, WorkMeasure},
    },
};
use std::{collections::BTreeMap, ops::RangeInclusive};

/// One busy day says nothing, and neither does a job that somebody ran again.
pub const GROWN_FOR_DAYS: u16 = 3;
pub const GROWN_TIMES: f64 = 1.5;
/// Below that, nobody would notice for a long time.
const MORE_MS_A_DAY: f64 = HIGH_MS_A_DAY;
const WEEK: i64 = 7 * 24;
/// The hours of these weeks are gone, but not their days. One of them has to be known: the week before alone can have been
/// a holiday.
const OTHER_WEEKS: RangeInclusive<i64> = 2..=3;

/// Of these statements, and of all together if none of them explains it. Each one comes with the ID under which it goes
/// on. `None` if too few hours or weeks are known.
pub(super) fn growing<'a>(
    ledger: &Ledger,
    statements: impl Iterator<Item = (&'a StatementId, &'a StatementId)>,
) -> Option<Vec<GrowingWork>> {
    let whole = days(ledger, &database_key(WorkMeasure::Elapsed))?;
    let of_statement = |(listed, goes_on_as): (&StatementId, &StatementId)| {
        let own = days(ledger, &own_key(goes_on_as, WorkMeasure::Elapsed))?;
        // After a holiday everything has more to do, and then no statement is the reason.
        let has_grown = own.iter().zip(&whole).all(|(own, whole)| own.has_grown(whole.rest_grew(own)));
        has_grown.then(|| found(ledger, Some(listed.clone()), &LedgerKey::calls_of(goes_on_as.clone()), &own))?
    };
    let mut grown: Vec<_> = statements.filter_map(of_statement).collect();
    if grown.is_empty() && whole.iter().all(|day| day.has_grown(1.0)) {
        grown.extend(found(ledger, None, &database_key(WorkMeasure::Calls), &whole));
    }
    Some(grown)
}

/// Twenty-four hours.
struct Day {
    last: UtcHour,
    /// Its hours that were read as a whole, here and a week before.
    read: Vec<UtcHour>,
    elapsed_ms: f64,
    week_before_ms: f64,
    /// Of the same day in all weeks before that are known.
    highest_ms: f64,
}

impl Day {
    /// Something that is new hasn't grown.
    fn has_grown(&self, rest_grew: f64) -> bool {
        self.week_before_ms > 0.0
            && self.elapsed_ms >= self.highest_ms * GROWN_TIMES * rest_grew.max(1.0)
            && self.elapsed_ms - self.highest_ms >= MORE_MS_A_DAY
    }

    /// How many times as much everything else had as a week before.
    fn rest_grew(&self, own: &Self) -> f64 {
        let rest = (self.elapsed_ms - own.elapsed_ms, self.week_before_ms - own.week_before_ms);
        if rest.1 > 0.0 { rest.0 / rest.1 } else { 1.0 }
    }
}

/// The last ones, the newest first.
fn days(ledger: &Ledger, key: &LedgerKey) -> Option<Vec<Day>> {
    let readings: BTreeMap<UtcHour, Reading> = ledger.hours_with_older(key).collect();
    let newest = *readings.last_key_value()?.0;
    let is_whole = |hour: UtcHour| readings.get(&hour).is_some_and(|reading| reading.is_whole());
    let of_day = |day: i64| {
        let last = newest.earlier(day * 24);
        let read: Vec<_> = (0..24)
            .map(|hour| last.earlier(hour))
            .filter(|hour| is_whole(*hour) && is_whole(hour.earlier(WEEK)))
            .collect();
        if (read.len() as f64) < PER_DAY_MIN_HOURS {
            return None;
        }
        // Of what isn't certain, what makes the growth smaller.
        let elapsed_ms = read.iter().filter_map(|hour| readings[hour].proven()).sum();
        let week_before_ms: f64 = read.iter().filter_map(|hour| readings[&hour.earlier(WEEK)].possible()).sum();
        let other_weeks = OTHER_WEEKS.filter_map(|weeks| ledger.older.day_of(&key.subject, last.earlier(weeks * WEEK)));
        let highest_ms = other_weeks.reduce(f64::max)?.max(week_before_ms);
        Some(Day { last, read, elapsed_ms, week_before_ms, highest_ms })
    };
    (0..i64::from(GROWN_FOR_DAYS)).map(of_day).collect()
}

impl OlderAmounts {
    /// Of the two days that these 24 hours were in, the one with more.
    fn day_of(&self, subject: &CauseSubject, last: UtcHour) -> Option<f64> {
        let had = |hour: UtcHour| {
            let day = self.days.get(&hour.in_day().0)?;
            Some(day.elapsed_ms.get(subject).copied().unwrap_or(day.left_out_ms))
        };
        [last, last.earlier(23)].into_iter().filter_map(had).reduce(f64::max)
    }
}

fn found(ledger: &Ledger, statement: Option<StatementId>, calls: &LedgerKey, days: &[Day]) -> Option<GrowingWork> {
    let readings: BTreeMap<UtcHour, Reading> = ledger.hours_with_older(calls).collect();
    let calls = |before: i64| {
        let hours = days.iter().flat_map(|day| &day.read).map(|hour| hour.earlier(before));
        hours.map(|hour| Some(readings.get(&hour)?.exact()?.size())).sum::<Option<f64>>()
    };
    let calls = calls(0).zip(calls(WEEK)).map(|(now, week_before)| CallsCompared { now, week_before });
    let days = days.iter().map(|day| {
        Some(GrownDay {
            until: day.last.earlier(-1).start()?,
            read: day.read.len() as u16,
            elapsed_ms: day.elapsed_ms,
            week_before_ms: day.week_before_ms,
        })
    });
    Some(GrowingWork { statement, days: days.collect::<Option<_>>()?, calls })
}

#[cfg(test)]
mod tests;

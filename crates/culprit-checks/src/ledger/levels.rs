//! How full a limited thing was at a moment. The readings of one source become a page of their hour, and what was read
//! before tells a later check where the limit is going.
use super::ReadInterval;
use culprit_check_kit::outlook::{EarlierLevel, EarlierLevels};
use culprit_model::{
    Result,
    cause::CauseSubject,
    ledger::{Covered, EarlierPages, HourPage, LedgerKey, LedgerMeasure, LedgerValue, UtcHour},
    outlook::LimitReading,
};
use std::collections::{BTreeMap, BTreeSet};

/// Raise it when a value means something else than before, so that nobody compares the two.
const LEVELS: &str = "levels-1";
const LAST_HOUR_OF_DAY: i64 = 23;

/// `None` if the scan read no limit. A reading says nothing about the rest of its hour, so it covers one second.
pub fn page_of_levels(read: ReadInterval, limits: &[LimitReading]) -> Result<Option<HourPage>> {
    if limits.is_empty() {
        return Ok(None);
    }
    let hour = UtcHour::containing(&read.read_at);
    let second = read.read_at.datetime().timestamp().rem_euclid(3_600) as u16;
    let entry = |reading: &LimitReading| {
        let key = LedgerKey { subject: reading.limit.clone(), by: None, measure: LedgerMeasure::Used };
        let used = reading.used;
        let limit = Some(reading.room);
        (key, LedgerValue::Level { first: used, last: used, lowest: used, highest: used, limit })
    };
    Ok(Some(HourPage {
        scope: read.scope,
        source: read.source,
        hour,
        epoch: LEVELS.into(),
        text_rules: None,
        read_at: read.read_at,
        input: read.input,
        covered: Covered::part(second, second + 1)?,
        skipped: false,
        measured: [LedgerMeasure::Used].into(),
        entries: limits.iter().filter(|reading| reading.is_valid()).map(entry).collect(),
        left_out: BTreeMap::new(),
        partly_listed: BTreeSet::new(),
        large_so_far: BTreeSet::new(),
        matching_calls: BTreeMap::new(),
        plans: BTreeMap::new(),
        followed: BTreeMap::new(),
        events: BTreeMap::new(),
    }))
}

/// What the same source read before this moment. Another source can measure something else under the same name.
pub fn levels_before(read: &ReadInterval, saved: &EarlierPages) -> EarlierLevels {
    let mut levels = BTreeMap::<CauseSubject, Vec<EarlierLevel>>::new();
    let mut add = |at: UtcHour, entries: &BTreeMap<LedgerKey, LedgerValue>| {
        for (key, value) in entries {
            if let (None, LedgerMeasure::Used, &LedgerValue::Level { last, highest, .. }) =
                (&key.by, key.measure, value)
            {
                levels.entry(key.subject.clone()).or_default().push(EarlierLevel { at, last, highest });
            }
        }
    };
    let is_own =
        |scope: &str, source: &str, epoch: &str| scope == read.scope && source == read.source && epoch == LEVELS;
    for page in saved.days.iter().filter(|page| is_own(&page.scope, &page.source, &page.epoch)) {
        add(UtcHour(page.day.0 * 24 + LAST_HOUR_OF_DAY), &page.entries);
    }
    for page in saved.hours.iter().filter(|page| is_own(&page.scope, &page.source, &page.epoch)) {
        add(page.hour, &page.entries);
    }
    EarlierLevels::new(UtcHour::containing(&read.read_at), levels)
}

#[cfg(test)]
mod tests;

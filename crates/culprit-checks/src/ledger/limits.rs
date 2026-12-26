//! How long a limit was reached. One capture of a resource history is often shorter than half an hour, so what the
//! captures before it measured counts too.
use super::{HoursBefore, Ledger, ReadInterval, pages::combine, take};
use culprit_check_kit::evidence::{limit_is_reached, limit_is_tight};
use culprit_model::{
    Result, UtcInstant,
    ledger::{Covered, HourPage, LedgerKey, LedgerMeasure, LedgerValue, LimitsInUse, UtcHour},
    resources::TimeAtLimit,
    workload::family::WorkExtent,
};
use std::collections::BTreeMap;

/// Raise it when a second means something else than before, so that nobody adds up the two.
const LIMIT_SECONDS: &str = "limit-seconds-1";
/// The hour in which a capture ends, and the one before it.
const HOURS: u16 = 2;
/// Samples of 15 seconds are sometimes 16 seconds apart.
const LATE_SECONDS: i64 = 2;
/// A sample that doesn't say how long it is starts where the one before it ended, if that isn't longer ago.
const LONGEST_SAMPLE_SECONDS: i64 = 60;

/// What the samples of one capture say.
#[derive(Debug, Default, PartialEq)]
pub struct SeenLimits {
    /// The seconds that no earlier capture had, to be saved for later ones.
    pub pages: Vec<HourPage>,
    /// Of the last two hours, with what was saved.
    pub lately: Vec<TimeAtLimit>,
}

/// The hours that have to be known about a history that ends here. The hours that it covers itself are in it, because
/// an earlier capture can have read a part of them.
pub fn hours_for_limits(from: &str, until: &str) -> Option<HoursBefore> {
    let from = UtcInstant::parse(from).ok()?;
    let before = end_of(&UtcInstant::parse(until).ok()?);
    let hours = (before.0 - UtcHour::containing(&from).0).max(i64::from(HOURS));
    Some(HoursBefore { before, hours: u16::try_from(hours).ok()? })
}

/// The first hour that has nothing before this moment.
fn end_of(until: &UtcInstant) -> UtcHour {
    UtcHour((until.datetime().timestamp() - 1).div_euclid(3_600) + 1)
}

/// `samples` come with the moment at which each one ended. `saved` is what was read before, also about other things.
pub fn see_limits(
    read: &ReadInterval,
    until: &UtcInstant,
    samples: Vec<(UtcInstant, LimitsInUse)>,
    saved: &[HourPage],
) -> Result<SeenLimits> {
    let mut saved: Vec<_> =
        saved.iter().filter(|page| page.scope == read.scope && page.source == read.source).cloned().collect();
    let pages = new_pages(read, samples, &saved)?;
    for page in &pages {
        match saved.iter_mut().find(|known| known.hour == page.hour) {
            Some(known) => {
                take(known, page.clone());
            }
            None => saved.push(page.clone()),
        }
    }
    let window = HoursBefore { before: end_of(until), hours: HOURS };
    saved.retain(|page| window.iter().any(|hour| hour == page.hour));
    let ledger = Ledger::of(saved, window);
    let limits = ledger.keys(LedgerMeasure::SecondsRead).into_iter().filter(|key| key.by.is_none());
    let lately = limits.filter_map(|limit| time_at(&ledger, limit)).collect();
    Ok(SeenLimits { pages, lately })
}

/// The seconds of these samples that aren't in a saved page.
fn new_pages(
    read: &ReadInterval,
    samples: Vec<(UtcInstant, LimitsInUse)>,
    saved: &[HourPage],
) -> Result<Vec<HourPage>> {
    let mut samples: Vec<_> = samples.into_iter().map(|(at, limits)| (at.datetime().timestamp(), limits)).collect();
    samples.sort_by_key(|(at, _)| *at);
    let Some(size) = samples.last().map(|(_, newest)| newest.size.clone()) else { return Ok(Vec::new()) };
    // Only what came after the last change was measured with the limits of today.
    let first = samples.iter().rposition(|(_, limits)| limits.size != size).map_or(0, |changed| changed + 1);
    samples.drain(..first);
    let epoch = format!("{LIMIT_SECONDS}/{size}");
    let known: BTreeMap<_, _> =
        saved.iter().filter(|page| page.epoch == epoch).map(|page| (page.hour, &page.covered)).collect();
    let mut before = samples.first().and_then(|&(first, _)| {
        let ends = known
            .iter()
            .flat_map(|(hour, covered)| covered.parts().iter().map(move |&(_, end)| hour.0 * 3_600 + i64::from(end)));
        ends.filter(|&end| end <= first).max()
    });
    let mut pages = BTreeMap::<UtcHour, HourPage>::new();
    for (until, limits) in samples {
        let from = start_of(before, until, limits.seconds);
        before = Some(until);
        let Some(from) = from else { continue };
        for (hour, from, until) in parts_by_hour(from, until) {
            let Some((from, until)) = not_in(known.get(&hour).copied(), from, until) else { continue };
            let page = pages.entry(hour).or_insert_with(|| HourPage {
                scope: read.scope.clone(),
                source: read.source.clone(),
                hour,
                epoch: epoch.clone(),
                text_rules: None,
                read_at: read.read_at.clone(),
                input: read.input.clone(),
                covered: Covered::default(),
                skipped: false,
                measured: MEASURES.into(),
                entries: BTreeMap::new(),
                left_out: BTreeMap::new(),
                partly_listed: Default::default(),
                large_so_far: Default::default(),
                matching_calls: BTreeMap::new(),
                plans: BTreeMap::new(),
                followed: BTreeMap::new(),
                events: BTreeMap::new(),
            });
            page.covered.add(&Covered::part(from, until)?);
            add(page, f64::from(until - from), &limits);
        }
    }
    Ok(pages.into_values().collect())
}

const MEASURES: [LedgerMeasure; 4] =
    [LedgerMeasure::Used, LedgerMeasure::SecondsRead, LedgerMeasure::SecondsNearLimit, LedgerMeasure::SecondsAtLimit];

fn add(page: &mut HourPage, seconds: f64, limits: &LimitsInUse) {
    for (limit, percent) in &limits.used {
        let percent = *percent;
        let used =
            LedgerValue::Level { first: percent, last: percent, lowest: percent, highest: percent, limit: Some(100.0) };
        let time = LedgerValue::Sum { amount: seconds, extent: WorkExtent::Exact };
        // Without an entry of its own, no second was near the limit.
        let counted = [
            Some((LedgerMeasure::Used, used)),
            Some((LedgerMeasure::SecondsRead, time)),
            limit_is_tight(percent).then_some((LedgerMeasure::SecondsNearLimit, time)),
            limit_is_reached(percent).then_some((LedgerMeasure::SecondsAtLimit, time)),
        ];
        for (measure, value) in counted.into_iter().flatten() {
            let key = LedgerKey { subject: limit.clone(), by: None, measure };
            page.entries.entry(key).and_modify(|known| *known = combine(*known, value, true)).or_insert(value);
        }
    }
}

/// `None` if nobody knows how long the sample is, or if it's the one before it again.
fn start_of(before: Option<i64>, until: i64, seconds: Option<u32>) -> Option<i64> {
    let longest = seconds.map_or(LONGEST_SAMPLE_SECONDS, |seconds| i64::from(seconds) + LATE_SECONDS);
    match before {
        Some(before) if before == until => None,
        Some(before) if (0..=longest).contains(&(until - before)) => Some(before),
        _ => seconds.map(|seconds| until - i64::from(seconds)),
    }
}

/// The seconds of each hour, counted from its start.
pub(super) fn parts_by_hour(from: i64, until: i64) -> impl Iterator<Item = (UtcHour, u16, u16)> {
    (from.div_euclid(3_600)..=(until - 1).div_euclid(3_600)).map(move |hour| {
        let second = |at: i64| (at - hour * 3_600).clamp(0, 3_600) as u16;
        (UtcHour(hour), second(from), second(until))
    })
}

/// The first part that isn't covered yet.
pub(super) fn not_in(covered: Option<&Covered>, mut from: u16, mut until: u16) -> Option<(u16, u16)> {
    for &(start, end) in covered.into_iter().flat_map(Covered::parts) {
        if start <= from && from < end {
            from = end;
        } else if from < start && start < until {
            until = start;
        }
    }
    (from < until).then_some((from, until))
}

fn time_at(ledger: &Ledger, limit: &LedgerKey) -> Option<TimeAtLimit> {
    let read: Vec<_> = ledger.hours(limit).filter_map(|(hour, seconds)| Some((hour, seconds.proven()?))).collect();
    let second_of = |hour: UtcHour, second: u16| (hour.0 * 3_600 + i64::from(second)) as f64;
    let parts = read.iter().flat_map(|&(hour, _)| {
        let covered = ledger.covered(limit.measure, hour).flat_map(|(_, covered)| covered.parts());
        covered.map(move |&(from, until)| (second_of(hour, from), second_of(hour, until)))
    });
    let (first, last) = parts.reduce(|(first, last), (from, until)| (first.min(from), last.max(until)))?;
    let of = |measure| {
        let key = LedgerKey { measure, ..limit.clone() };
        ledger.hours(&key).filter_map(|(_, reading)| reading.proven()).collect::<Vec<_>>()
    };
    Some(TimeAtLimit {
        limit: limit.subject.clone(),
        span_seconds: last - first,
        measured_seconds: read.iter().map(|(_, seconds)| seconds).sum(),
        near_seconds: of(LedgerMeasure::SecondsNearLimit).into_iter().sum(),
        reached_seconds: of(LedgerMeasure::SecondsAtLimit).into_iter().sum(),
        highest_percent: of(LedgerMeasure::Used).into_iter().fold(0.0, f64::max),
    })
}

#[cfg(test)]
mod tests;

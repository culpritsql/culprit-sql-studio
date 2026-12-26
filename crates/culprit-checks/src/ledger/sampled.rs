//! How long the sessions of each statement were active, estimated from one capture of samples after the other.
//!
//! The limits are those of recorded work. The numbers stay apart from it, because an estimate isn't a measured time.
use super::{
    HeavyHour, HeavyHourState, Ledger, ReadInterval,
    limits::{not_in, parts_by_hour},
    take,
};
use culprit_check_kit::evidence::limit_is_measured;
use culprit_model::{
    Result, UtcInstant,
    cause::CauseSubject,
    ledger::{Covered, HourPage, LedgerKey, LedgerMeasure, LedgerValue, Reading, Rest, UtcHour},
    workload::{
        family::{StatementId, WorkExtent},
        sampled::{SampledHour, SampledTime},
        share::HourCompared,
    },
};
use culprit_protocol::saved_scan::ActiveSamples;
use std::collections::{BTreeMap, BTreeSet};

/// Raise it when the number means something else than before, so that nobody adds up the two.
const ACTIVE_ESTIMATE: &str = "active-estimate-1";
const HOUR_SECONDS: i64 = 3_600;

/// What the samples of one capture say.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SeenSamples {
    /// The time that no earlier capture had, to be saved for later ones.
    pub pages: Vec<HourPage>,
    /// Of the hour that is over since this capture. The statement with the longest time comes first.
    pub unusual: Vec<SampledHour>,
}

/// `saved` is what was read before, also about other things.
pub fn see_samples(read: &ReadInterval, seen: &ActiveSamples, saved: &[HourPage]) -> Result<SeenSamples> {
    let is_same =
        |page: &&HourPage| page.scope == read.scope && page.source == read.source && page.epoch == ACTIVE_ESTIMATE;
    let mut known: Vec<_> = saved.iter().filter(is_same).cloned().collect();
    let (from, until) = (second(&seen.from), second(&seen.until));
    if from >= until {
        return Ok(SeenSamples::default());
    }
    let ended = hour_that_ended(&known, from, until);
    let mut pages = Vec::new();
    for (hour, start, end) in parts_by_hour(from, until) {
        let covered = known.iter().find(|page| page.hour == hour).map(|page| &page.covered);
        let Some((start, end)) = not_in(covered, start, end) else { continue };
        // A capture doesn't say when in these minutes each sample was taken.
        let part = f64::from(end - start) / (until - from) as f64;
        pages.push(page(read, hour, Covered::part(start, end)?, seen, part));
    }
    for page in &pages {
        match known.iter_mut().find(|known| known.hour == page.hour) {
            Some(known) => {
                take(known, page.clone());
            }
            None => known.push(page.clone()),
        }
    }
    let unusual = ended.map(|hour| unusual(known, hour)).unwrap_or_default();
    Ok(SeenSamples { pages, unusual })
}

fn second(at: &UtcInstant) -> i64 {
    at.datetime().timestamp()
}

/// The hour before the capture's last one, if no earlier capture was in that last one. So each hour is judged once, and
/// the same capture gives the same answer when it's judged again.
fn hour_that_ended(known: &[HourPage], from: i64, until: i64) -> Option<UtcHour> {
    let last = UtcHour((until - 1).div_euclid(HOUR_SECONDS));
    let start = (from - last.0 * HOUR_SECONDS).max(0);
    let mut parts = known.iter().filter(|page| page.hour == last).flat_map(|page| page.covered.parts());
    (!parts.any(|&(earlier, _)| i64::from(earlier) < start)).then(|| last.earlier(1))
}

fn page(read: &ReadInterval, hour: UtcHour, covered: Covered, seen: &ActiveSamples, part: f64) -> HourPage {
    let mut entries = BTreeMap::new();
    let mut add = |subject: CauseSubject, time: SampledTime| {
        let amounts = [
            (LedgerMeasure::ActiveEstimate, time.estimated_ms),
            (LedgerMeasure::ActiveSamples, f64::from(time.samples)),
        ];
        for (measure, amount) in amounts {
            let value = LedgerValue::Sum { amount: amount * part, extent: WorkExtent::Exact };
            entries.insert(LedgerKey { subject: subject.clone(), by: None, measure }, value);
        }
    };
    add(CauseSubject::Database, seen.whole);
    for statement in &seen.statements {
        add(CauseSubject::Statement { id: statement.id.clone() }, statement.time);
    }
    HourPage {
        scope: read.scope.clone(),
        source: read.source.clone(),
        hour,
        epoch: ACTIVE_ESTIMATE.to_owned(),
        text_rules: None,
        read_at: read.read_at.clone(),
        input: read.input.clone(),
        covered,
        skipped: false,
        measured: [LedgerMeasure::ActiveEstimate, LedgerMeasure::ActiveSamples].into(),
        entries,
        left_out: BTreeMap::new(),
        partly_listed: BTreeSet::new(),
        large_so_far: BTreeSet::new(),
        matching_calls: BTreeMap::new(),
        plans: BTreeMap::new(),
        followed: BTreeMap::new(),
        events: BTreeMap::new(),
    }
}

fn unusual(known: Vec<HourPage>, hour: UtcHour) -> Vec<SampledHour> {
    let ledger = Ledger::of(known, HeavyHour::LIMIT.window(hour));
    let statements = ledger.statements(LedgerMeasure::ActiveEstimate);
    let mut unusual: Vec<_> = statements.into_iter().filter_map(|id| judged(&ledger, id, hour)).collect();
    unusual.sort_by(|one, other| other.own.estimated_ms.total_cmp(&one.own.estimated_ms));
    unusual
}

fn judged(ledger: &Ledger, statement: StatementId, hour: UtcHour) -> Option<SampledHour> {
    let of = |subject: &CauseSubject, measure| LedgerKey { subject: subject.clone(), by: None, measure };
    let own = CauseSubject::Statement { id: statement.clone() };
    let estimate = of(&own, LedgerMeasure::ActiveEstimate);
    let whole = of(&CauseSubject::Database, LedgerMeasure::ActiveEstimate);
    let hours =
        counted(ledger, &estimate).zip(counted(ledger, &whole)).map(|((hour, own), (_, whole))| (hour, own, whole));
    let HeavyHourState::Heavy { work, earlier } = HeavyHour::LIMIT.judge_hours(hours.collect()) else { return None };
    let samples = |subject| {
        let key = of(subject, LedgerMeasure::ActiveSamples);
        let (_, reading) = ledger.hours(&key).next_back()?;
        Some(reading.proven()?.round() as u32)
    };
    let whole = SampledTime { estimated_ms: work.whole, samples: samples(&CauseSubject::Database)? };
    let own = SampledTime {
        // Two sums of the same numbers can differ in their last digit.
        estimated_ms: work.own.min(whole.estimated_ms),
        samples: samples(&own)?.min(whole.samples),
    };
    (earlier.compared == HourCompared::Unusual).then_some(())?;
    Some(SampledHour { statement, from: hour.start()?, watched_seconds: watched(ledger, hour), own, whole, earlier })
}

/// One capture never starts at the very moment at which the last one ended, so some seconds of an hour are always
/// missing. It counts if enough of it was watched, by the same rule as for the limits of a server.
fn counted<'a>(ledger: &'a Ledger, key: &'a LedgerKey) -> impl Iterator<Item = (UtcHour, Reading)> + 'a {
    ledger.hours(key).map(|(hour, reading)| match reading {
        Reading::Read { least: least @ LedgerValue::Sum { extent: WorkExtent::Exact, .. }, most, .. } => {
            let is_enough = limit_is_measured(f64::from(watched(ledger, hour)), HOUR_SECONDS as f64);
            (hour, Reading::Read { least, most, rest: if is_enough { Rest::Nothing } else { Rest::ToCome } })
        }
        other => (hour, other),
    })
}

fn watched(ledger: &Ledger, hour: UtcHour) -> u16 {
    let parts = ledger.covered(LedgerMeasure::ActiveEstimate, hour).flat_map(|(_, covered)| covered.parts());
    parts.map(|(from, until)| until - from).sum()
}

#[cfg(test)]
mod tests;

//! The page of recorded statements for an hour, or for a part of it.
use crate::query_family::{call_pattern, recorded::TEXT_RULES};
use culprit_model::{
    Digest, Result, TelemetryInterval, UtcInstant,
    cause::CauseSubject,
    derived_diagnosis::CollectedQueryPopulation,
    ledger::{Covered, HourPage, LedgerKey, LedgerMeasure, LedgerValue, LeftOut, UtcHour},
    workload::{
        family::RecordedWork,
        share::{RankedStatements, StatementsWithoutText, WorkMeasure},
    },
};
use culprit_protocol::{IntervalRecording, QueryIdGeneration};
use std::collections::{BTreeMap, BTreeSet};

/// Raise it when an amount means something else than before, so that nobody compares the two.
const RECORDED_WORK: &str = "recorded-work-1";

/// Two hours are compared only when their queries have the same IDs. An hour of which nobody knows that has an epoch of
/// its own, so it's compared with nothing.
fn epoch(query_ids: &QueryIdGeneration, input: &Digest) -> String {
    match query_ids {
        QueryIdGeneration::InTarget => RECORDED_WORK.into(),
        QueryIdGeneration::Known { id } => format!("{RECORDED_WORK}/{id}"),
        QueryIdGeneration::Unknown { .. } => format!("{RECORDED_WORK}/unknown/{input}"),
    }
}

/// The work of a readable secondary isn't work of the primary database, so each history of a database has pages of its
/// own. `None` when nobody knows which history it was.
pub fn scope(database: &str, population: &CollectedQueryPopulation) -> Result<Option<String>> {
    Ok(match population {
        CollectedQueryPopulation::Unpartitioned => Some(database.into()),
        CollectedQueryPopulation::Population { identity } => Some(format!("{database}/{}", identity.key()?)),
        CollectedQueryPopulation::Unknown => None,
    })
}

/// Whether [`scope`] can have made this scope of the database.
pub fn is_history_of(database: &str, scope: &str) -> bool {
    scope.strip_prefix(database).is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// Where an interval was read. Together with its hour it names the page.
#[derive(Clone, Debug, PartialEq)]
pub struct ReadInterval {
    pub scope: String,
    pub source: String,
    pub query_ids: QueryIdGeneration,
    pub recording: IntervalRecording,
    pub read_at: UtcInstant,
    pub input: Digest,
}

/// A source that is read every few minutes can't be read exactly at the end of an hour. The work of such an interval counts
/// for the hour in which it began. In a longer one, too much of it can be work of the next hour.
const MOST_OVER_THE_END: i64 = 600;

/// `None` for an interval that is about more than one hour, because nobody knows in which hour the work was done.
pub fn page_of(
    read: ReadInterval,
    ranked: &RankedStatements,
    without_text: Option<&StatementsWithoutText>,
) -> Result<Option<HourPage>> {
    let [period] = ranked.whole.as_slice() else { return Ok(None) };
    let Some(PartOfHour { hour, covered, .. }) = part_of_hour(&period.interval) else { return Ok(None) };
    // What isn't known of the whole isn't known of each statement either.
    let known = |measure: &LedgerMeasure| value_of(&period.work, *measure).is_some();
    let measured: BTreeSet<_> = recorded_measures().filter(known).collect();
    let mut page = HourPage {
        scope: read.scope,
        source: read.source,
        hour,
        epoch: epoch(&read.query_ids, &read.input),
        text_rules: Some(TEXT_RULES),
        read_at: read.read_at,
        input: read.input,
        covered,
        skipped: read.recording != IntervalRecording::Throughout,
        measured: measured.clone(),
        entries: BTreeMap::new(),
        left_out: BTreeMap::new(),
        partly_listed: BTreeSet::new(),
        large_so_far: BTreeSet::new(),
        matching_calls: BTreeMap::new(),
        plans: BTreeMap::new(),
        followed: BTreeMap::new(),
        events: BTreeMap::new(),
    };
    if let Some(rest) = without_text.map_or(&ranked.omitted, |known| &known.others) {
        // A statement without an entry can be one of those that others called, too.
        let mut all = rest.work.clone();
        all.add(&rest.nested);
        let mut unidentified = rest.unidentified.clone();
        unidentified.add(&rest.unidentified_nested);
        for &measure in &measured {
            // Where nobody counted the called ones, one of them can have done as much as the whole.
            let value = value_of(&all, measure).or_else(|| value_of(&period.work, measure));
            let Some(value) = value.filter(|value| value.size() > 0.0 || value.is_at_least()) else { continue };
            let left = LeftOut {
                subjects: rest.statements,
                value,
                highest: value_of(&rest.highest, measure).unwrap_or(value).size().min(value.size()),
                unidentified: value_of(&unidentified, measure)
                    .filter(|part| part.size() <= value.size())
                    .unwrap_or(value),
            };
            page.left_out.insert(measure, left);
        }
    }
    let mut add = |subject: CauseSubject, work: &RecordedWork| {
        for &measure in &measured {
            let Some(value) = value_of(work, measure) else { continue };
            // Without an entry it reads as zero, unless something was left out.
            if value.size() > 0.0 || page.left_out.contains_key(&measure) {
                page.entries.insert(LedgerKey { subject: subject.clone(), by: None, measure }, value);
            }
        }
    };
    add(CauseSubject::Database, &period.work);
    for statement in &ranked.statements {
        add(CauseSubject::Statement { id: statement.id.clone() }, &statement.work());
    }
    for (id, work) in without_text.iter().flat_map(|known| &known.statements) {
        add(CauseSubject::Statement { id: id.clone() }, work);
    }
    for statement in &ranked.statements {
        let matching = call_pattern::matching(statement)?;
        if !matching.is_empty() {
            page.matching_calls.insert(statement.id.clone(), matching);
        }
    }
    Ok(Some(page))
}

/// If the interval of a page goes over the end of its hour, the page of the next one. It only says that its first minutes
/// were read, because all the numbers are in the other page.
pub fn next_page_of(page: &HourPage, interval: &TelemetryInterval) -> Option<HourPage> {
    let covered = part_of_hour(interval)?.next?;
    Some(HourPage {
        hour: UtcHour(page.hour.0 + 1),
        covered,
        skipped: false,
        entries: BTreeMap::new(),
        left_out: BTreeMap::new(),
        partly_listed: BTreeSet::new(),
        large_so_far: BTreeSet::new(),
        matching_calls: BTreeMap::new(),
        followed: BTreeMap::new(),
        plans: BTreeMap::new(),
        ..page.clone()
    })
}

/// The hour that the work of an interval counts for. `None` if it's about more than one.
pub fn hour_of(interval: &TelemetryInterval) -> Option<UtcHour> {
    part_of_hour(interval).map(|part| part.hour)
}

pub(super) struct PartOfHour {
    pub hour: UtcHour,
    pub covered: Covered,
    /// What the interval covers of the next hour.
    next: Option<Covered>,
}

pub(super) fn part_of_hour(interval: &TelemetryInterval) -> Option<PartOfHour> {
    const HOUR: i64 = 3_600;
    let from = UtcInstant::parse(&interval.from).ok()?;
    let until = UtcInstant::parse(&interval.until).ok()?;
    let hour = UtcHour::containing(&from);
    let [from, until] = [from, until].map(|at| at.datetime().timestamp() - hour.0 * HOUR);
    let part = |from, until| Covered::part(u16::try_from(from).ok()?, u16::try_from(until).ok()?).ok();
    if until > HOUR && until - from > MOST_OVER_THE_END {
        return None;
    }
    Some(PartOfHour { hour, covered: part(from, until.min(HOUR))?, next: part(0, until - HOUR) })
}

/// What the history of a statement says about an hour.
fn recorded_measures() -> impl Iterator<Item = LedgerMeasure> {
    WorkMeasure::all().map(LedgerMeasure::Work).chain([LedgerMeasure::Failures, LedgerMeasure::LongestRun])
}

/// `None` if the source doesn't know it.
fn value_of(work: &RecordedWork, measure: LedgerMeasure) -> Option<LedgerValue> {
    let sum = |amount| LedgerValue::Sum { amount, extent: work.extent };
    match measure {
        LedgerMeasure::Work(measure) => work.amount(measure).map(sum),
        LedgerMeasure::Failures => work.failed_calls.map(sum),
        LedgerMeasure::LongestRun => work.longest_normal_ms.map(|value| LedgerValue::Highest { value }),
        LedgerMeasure::ActiveEstimate
        | LedgerMeasure::ActiveSamples
        | LedgerMeasure::UnreadMinutes
        | LedgerMeasure::IndexReads
        | LedgerMeasure::IndexWrites
        | LedgerMeasure::WaitingAtOnce
        | LedgerMeasure::Used
        | LedgerMeasure::SecondsRead
        | LedgerMeasure::SecondsNearLimit
        | LedgerMeasure::SecondsAtLimit => None,
    }
}

#[cfg(test)]
pub(super) mod tests;

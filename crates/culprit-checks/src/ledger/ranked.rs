//! The page of a closed hour of recorded statements.
use crate::query_family::{call_pattern, recorded::TEXT_RULES};
use culprit_model::{
    Digest, Result, TelemetryInterval, UtcInstant,
    cause::CauseSubject,
    derived_diagnosis::CollectedQueryPopulation,
    ledger::{Covered, HourPage, LedgerKey, LedgerMeasure, LedgerValue, LeftOut, UtcHour},
    workload::{
        family::RecordedWork,
        share::{RankedStatements, WorkMeasure},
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
pub struct ReadInterval {
    pub scope: String,
    pub source: String,
    pub query_ids: QueryIdGeneration,
    pub recording: IntervalRecording,
    pub read_at: UtcInstant,
    pub input: Digest,
}

/// `None` for an interval that is longer than an hour or goes over the end of one, because nobody knows in which hour
/// the work was done.
pub fn page_of(read: ReadInterval, ranked: &RankedStatements) -> Result<Option<HourPage>> {
    let [period] = ranked.whole.as_slice() else { return Ok(None) };
    let Some((hour, covered)) = part_of_hour(&period.interval) else { return Ok(None) };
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
        matching_calls: BTreeMap::new(),
        followed: BTreeMap::new(),
    };
    if let Some(rest) = &ranked.omitted {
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
    for statement in &ranked.statements {
        let matching = call_pattern::matching(statement)?;
        if !matching.is_empty() {
            page.matching_calls.insert(statement.id.clone(), matching);
        }
    }
    Ok(Some(page))
}

/// The hour that an interval is from. `None` if it isn't all from the same one.
pub fn hour_of(interval: &TelemetryInterval) -> Option<UtcHour> {
    part_of_hour(interval).map(|(hour, _)| hour)
}

fn part_of_hour(interval: &TelemetryInterval) -> Option<(UtcHour, Covered)> {
    let from = UtcInstant::parse(&interval.from).ok()?;
    let until = UtcInstant::parse(&interval.until).ok()?;
    let hour = UtcHour::containing(&from);
    let second = |at: &UtcInstant| u16::try_from(at.datetime().timestamp() - hour.0 * 3_600).ok();
    Some((hour, Covered::part(second(&from)?, second(&until)?).ok()?))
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
        LedgerMeasure::WaitingAtOnce
        | LedgerMeasure::Used
        | LedgerMeasure::SecondsRead
        | LedgerMeasure::SecondsNearLimit
        | LedgerMeasure::SecondsAtLimit => None,
    }
}

#[cfg(test)]
pub(super) mod tests;

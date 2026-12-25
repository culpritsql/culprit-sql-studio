//! The page of a closed hour of recorded statements.
use crate::query_family::{call_pattern, recorded::TEXT_RULES};
use culprit_model::{
    Digest, Result, TelemetryInterval, UtcInstant, WaitClass,
    cause::CauseSubject,
    derived_diagnosis::CollectedQueryPopulation,
    ledger::{Covered, HourPage, LedgerKey, LedgerMeasure, LedgerValue, LeftOut, UtcHour},
    workload::{
        family::RecordedWork,
        share::{RankedStatements, WorkMeasure},
    },
};
use std::collections::{BTreeMap, BTreeSet};

/// Raise it when an amount means something else than before, so that nobody compares the two.
const RECORDED_WORK: &str = "recorded-work-1";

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
    pub read_at: UtcInstant,
    pub input: Digest,
}

/// `None` for an interval that is longer than an hour or goes over the end of one, because nobody knows in which hour
/// the work was done.
pub fn page_of(read: ReadInterval, ranked: &RankedStatements) -> Result<Option<HourPage>> {
    let [period] = ranked.whole.as_slice() else { return Ok(None) };
    let Some((hour, covered)) = part_of_hour(&period.interval) else { return Ok(None) };
    // What isn't known of the whole isn't known of each statement either.
    let measured: BTreeSet<_> = measures().filter(|&measure| period.work.amount(measure).is_some()).collect();
    let mut page = HourPage {
        scope: read.scope,
        source: read.source,
        hour,
        epoch: RECORDED_WORK.into(),
        text_rules: Some(TEXT_RULES),
        read_at: read.read_at,
        input: read.input,
        covered,
        skipped: false,
        measured: measured.iter().map(|&measure| LedgerMeasure::Work(measure)).collect(),
        entries: BTreeMap::new(),
        left_out: BTreeMap::new(),
        matching_calls: BTreeMap::new(),
        followed: BTreeMap::new(),
    };
    if let Some(rest) = &ranked.omitted {
        for &measure in &measured {
            let Some(value) = amount_of(&rest.work, measure).filter(|value| value.size() > 0.0) else { continue };
            let unidentified = rest.unidentified.amount(measure).unwrap_or(value.size()).min(value.size());
            let left = LeftOut { subjects: rest.statements, value, unidentified };
            page.left_out.insert(LedgerMeasure::Work(measure), left);
        }
    }
    let mut add = |subject: CauseSubject, work: &RecordedWork| {
        for &measure in &measured {
            let Some(value) = amount_of(work, measure) else { continue };
            let measure = LedgerMeasure::Work(measure);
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

fn measures() -> impl Iterator<Item = WorkMeasure> {
    use WorkMeasure::{Calls, Cpu, Elapsed, LogicalReads, PhysicalReads, Rows, Wait};
    let waits = WaitClass::ALL.iter().map(|&class| Wait { class });
    [Elapsed, Cpu, Calls, Rows, LogicalReads, PhysicalReads].into_iter().chain(waits)
}

fn amount_of(work: &RecordedWork, measure: WorkMeasure) -> Option<LedgerValue> {
    Some(LedgerValue::Sum { amount: work.amount(measure)?, extent: work.extent })
}

#[cfg(test)]
pub(super) mod tests;

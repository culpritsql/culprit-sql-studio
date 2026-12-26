//! From when on the failures of one statement are worth an incident, and since when they are over. What is normal for a
//! statement is decided as for a heavy hour: one that fails equally often all day is a finding, and nobody has to get up
//! for it.
use super::{
    HeavyHour, HeavyHourState, Ledger,
    heavy_hour::{QuietHours, Weight},
    past::Past,
};
use culprit_check_kit::incident_limit::FailureLimit;
use culprit_model::{
    cause::CauseSubject,
    ledger::{LedgerKey, LedgerMeasure, UtcHour},
    workload::family::StatementId,
};
use std::ops::Range;

/// These are numbers of runs. The part is one of the statement's own runs, not of those of the database.
const LIMIT: HeavyHour = HeavyHour {
    share: FailureLimit::STATEMENT.per_thousand as f64 / 1_000.0,
    least_ms: FailureLimit::STATEMENT.runs as f64,
    ..HeavyHour::LIMIT
};

/// The hour is the last one of the ledger's window. The work of a heavy hour is then the runs that failed, and all runs.
pub fn judge_failures(ledger: &Ledger, statement: &StatementId) -> HeavyHourState {
    let (failed, runs) = failed_and_runs(statement);
    let last = |key: &LedgerKey| ledger.hours(key).next_back().map(|(_, reading)| reading);
    let weight = last(&failed).zip(last(&runs)).map_or(Weight::Unknown, |(failed, runs)| LIMIT.weigh(failed, runs));
    match weight {
        Weight::Heavy(work) => Past::of(LIMIT, ledger, &failed, &runs)
            .earlier()
            .map_or(HeavyHourState::Unknown, |earlier| HeavyHourState::Heavy { work, earlier }),
        Weight::Light => HeavyHourState::Light,
        Weight::Unknown => HeavyHourState::Unknown,
    }
}

/// The first of the hours that ended an incident with these failures. `hours` starts after the hour that opened it.
pub fn failures_over_since(ledger: &Ledger, statement: &StatementId, hours: Range<UtcHour>) -> Option<UtcHour> {
    let (failed, runs) = failed_and_runs(statement);
    let mut quiet = QuietHours::default();
    let mut read = ledger.hours(&failed).zip(ledger.hours(&runs)).filter(|((hour, _), _)| hours.contains(hour));
    let over = read.find_map(|((hour, failed), (_, runs))| quiet.enough(LIMIT, hour, &LIMIT.weigh(failed, runs)));
    over.map(|quiet| quiet.start)
}

fn failed_and_runs(statement: &StatementId) -> (LedgerKey, LedgerKey) {
    let subject = CauseSubject::Statement { id: statement.clone() };
    let failed = LedgerKey { subject, by: None, measure: LedgerMeasure::Failures };
    (failed, LedgerKey::calls_of(statement.clone()))
}

#[cfg(test)]
mod tests;

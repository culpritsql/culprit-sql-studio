//! The longest runs that the polls saw, by the hour in which they began. No statistics say how long a procedure or a batch
//! takes.
use culprit_model::{
    Counter, Digest, Result, UtcInstant,
    cause::CauseSubject,
    ledger::{Covered, HourPage, LedgerKey, LedgerMeasure, LedgerValue, UtcHour},
    workload::family::StatementId,
};
use culprit_protocol::{activity::RunKey, blocking::LongRequest};
use std::collections::BTreeMap;

const SOURCE: &str = "polls";
/// Raise it when an amount means something else than before.
const SEEN_RUNS: &str = "seen-runs-1";

/// These pages have a scope of their own, which [`is_history_of`](super::is_history_of) doesn't accept. Beside the pages of
/// a history, they would say that a part of its sums is missing.
pub fn scope_of_polls(database: &str) -> String {
    format!("{database}#{SOURCE}")
}

pub(super) fn is_of_polls(page: &HourPage) -> bool {
    page.source == SOURCE
}

/// The hour in which a run began that had gone on for so long at this moment.
pub fn began_in(seen_at: &UtcInstant, ran: Counter) -> UtcHour {
    UtcHour(began_at(seen_at, ran).div_euclid(3_600))
}

fn began_at(seen_at: &UtcInstant, ran: Counter) -> i64 {
    let ran = i64::try_from(ran.get() / 1_000).unwrap_or(i64::MAX);
    seen_at.datetime().timestamp().saturating_sub(ran)
}

/// The page of this hour with a run that began in it. `None` if the page has all of it already.
pub fn with_run(page: Option<HourPage>, scope: &str, run: &LongRequest) -> Result<Option<HourPage>> {
    let hour = began_in(&run.seen_at, run.longest_ms);
    let second = |at: i64| u16::try_from((at - hour.0 * 3_600).clamp(0, 3_600)).unwrap_or_default();
    let began = began_at(&run.seen_at, run.longest_ms);
    let covered = Covered::part(second(began), second(began.max(run.seen_at.datetime().timestamp()) + 1))?;
    let input = Digest::json(run)
        .map_err(|_| culprit_model::Error::internal(culprit_model::t!("collection.invalid_source")))?;
    let mut page = page.filter(|page| page.epoch == SEEN_RUNS).unwrap_or_else(|| HourPage {
        scope: scope.into(),
        source: SOURCE.into(),
        hour,
        epoch: SEEN_RUNS.into(),
        text_rules: None,
        read_at: run.seen_at.clone(),
        input: input.clone(),
        covered: covered.clone(),
        // Nobody saw what happened between two polls.
        skipped: true,
        measured: [LedgerMeasure::LongestRun].into(),
        entries: BTreeMap::new(),
        left_out: BTreeMap::new(),
        partly_listed: Default::default(),
        large_so_far: Default::default(),
        matching_calls: BTreeMap::new(),
        followed: BTreeMap::new(),
        plans: BTreeMap::new(),
        events: BTreeMap::new(),
    });
    let ran = run.longest_ms.get() as f64;
    let mut has_changed = false;
    for key in &run.keys {
        let entry = LedgerKey { subject: subject(key), by: None, measure: LedgerMeasure::LongestRun };
        if page.entries.get(&entry).is_none_or(|known| known.size() < ran) {
            page.entries.insert(entry, LedgerValue::Highest { value: ran });
            has_changed = true;
        }
    }
    if !has_changed {
        return Ok(None);
    }
    page.covered.add(&covered);
    if run.seen_at >= page.read_at {
        (page.read_at, page.input) = (run.seen_at.clone(), input);
    }
    Ok(Some(page))
}

fn subject(key: &RunKey) -> CauseSubject {
    match key {
        RunKey::Statement { hash } => {
            CauseSubject::Statement { id: StatementId::HashOnly { hash: hash.clone(), schema: None } }
        }
        RunKey::Code { id } => CauseSubject::Code { id: id.clone() },
        RunKey::Request { id } => CauseSubject::Request { id: id.clone() },
    }
}

#[cfg(test)]
mod tests;

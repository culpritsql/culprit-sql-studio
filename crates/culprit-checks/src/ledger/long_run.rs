//! How long a statement usually runs, so that a run that isn't over yet can be compared with it.
use super::{HeavyHour, Ledger};
use culprit_model::{
    cause::CauseSubject,
    ledger::{LedgerMeasure, UtcHour},
    workload::family::StatementId,
};
use culprit_protocol::collector_fleet::UNKNOWN_RUN_MS;
use std::collections::BTreeMap;

/// A run that is shorter is never long, however quick the statement usually is.
pub const KNOWN_RUN_LEAST_MS: u32 = 60_000;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct UsualRun {
    /// Of the runs that ended normally.
    pub longest_ms: f64,
    /// From here on, a run takes far longer than any before it.
    pub limit_ms: u32,
}

/// What the hours of the window say about every statement with this hash, because that's all that a poll knows of a
/// request. `None` if none of them has a run that ended.
pub fn usual_run(ledger: &Ledger, hash: &str) -> Option<UsualRun> {
    let growth = HeavyHour::LIMIT.growth;
    let runs: Vec<_> = longest_of_each_hour(ledger, hash).into_values().collect();
    let mut normal = Vec::new();
    for (at, &run) in runs.iter().enumerate() {
        // Nobody knows yet what is normal, or it's a run like others. One that is far above all of them can be a
        // problem, until another hour has one that took about as long.
        let is_known = normal.len() >= usize::from(growth.earlier_hours);
        if !is_known || !is_long(run, highest(&normal)) || runs[..at].iter().any(|&other| growth.is_like(run, other)) {
            normal.push(run);
        }
    }
    let longest_ms = highest(&normal);
    // After a few runs, one that takes a minute can still be a normal one.
    let is_known = normal.len() >= usize::from(growth.earlier_hours);
    let least = if is_known { KNOWN_RUN_LEAST_MS } else { UNKNOWN_RUN_MS };
    (longest_ms > 0.0).then(|| UsualRun { longest_ms, limit_ms: limit(longest_ms, least) })
}

fn is_long(run: f64, longest: f64) -> bool {
    run >= f64::from(limit(longest, KNOWN_RUN_LEAST_MS))
}

fn limit(longest_ms: f64, least: u32) -> u32 {
    // A run of more than 49 days doesn't fit, and then the limit is that.
    ((longest_ms * HeavyHour::LIMIT.growth.times) as u32).max(least)
}

fn highest(runs: &[f64]) -> f64 {
    runs.iter().copied().fold(0.0, f64::max)
}

/// Only the hours in which it ran.
fn longest_of_each_hour(ledger: &Ledger, hash: &str) -> BTreeMap<UtcHour, f64> {
    let mut longest = BTreeMap::new();
    for pages in ledger.pages.values() {
        let Some(newest) = pages.values().next_back() else { continue };
        for page in pages.values().filter(|page| page.epoch == newest.epoch) {
            let own = page.entries.iter().filter(|(key, _)| {
                key.measure == LedgerMeasure::LongestRun && key.by.is_none() && has_hash(&key.subject, hash)
            });
            for (_, value) in own.filter(|(_, value)| value.size() > 0.0) {
                let highest = longest.entry(page.hour).or_insert(0.0_f64);
                *highest = highest.max(value.size());
            }
        }
    }
    longest
}

fn has_hash(subject: &CauseSubject, wanted: &str) -> bool {
    let CauseSubject::Statement { id } = subject else { return false };
    match id {
        StatementId::HashAndText { hash, .. } | StatementId::HashOnly { hash, .. } => hash == wanted,
        StatementId::Text { .. } => false,
    }
}

#[cfg(test)]
mod tests;

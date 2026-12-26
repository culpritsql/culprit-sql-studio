//! How long the same work usually runs, so that a run that isn't over yet can be compared with it.
use super::{HeavyHour, Ledger, seen_run};
use culprit_model::{
    Counter,
    cause::CauseSubject,
    ledger::{LedgerMeasure, UtcHour},
    workload::family::{StatementId, WorkExtent},
};
use culprit_protocol::{activity::RunKey, blocking::UsualRun, collector_fleet::UNKNOWN_RUN_MS};
use std::collections::BTreeMap;

/// A run that is shorter is never long, however quick the work usually is.
pub const KNOWN_RUN_LEAST_MS: u32 = 60_000;

/// The longest run of an hour.
#[derive(Clone, Copy)]
struct Longest {
    ms: f64,
    extent: WorkExtent,
}

/// What the hours of these ledgers say about work with this key. Each of them is of one history of the database, or of its
/// polls. `None` if none of them has a run that ended.
pub fn usual_run(ledgers: &[Ledger], key: &RunKey) -> Option<UsualRun> {
    let growth = HeavyHour::LIMIT.growth;
    let runs: Vec<_> = longest_of_each_hour(ledgers, key).into_values().collect();
    let mut normal = Vec::new();
    for (at, &run) in runs.iter().enumerate() {
        // Nobody knows yet what is normal, or it's a run like others. One that is far above all of them can be a
        // problem, until another hour has one that took about as long.
        let is_known = normal.len() >= usize::from(growth.earlier_hours);
        let is_like_another = || runs[..at].iter().any(|other| growth.is_like(run.ms, other.ms));
        if !is_known || !is_long(run, &normal) || is_like_another() {
            normal.push(run);
        }
    }
    let longest = highest(&normal)?;
    // After a few runs, one that takes a minute can still be a normal one.
    let is_known = normal.len() >= usize::from(growth.earlier_hours);
    let least = if is_known { KNOWN_RUN_LEAST_MS } else { UNKNOWN_RUN_MS };
    let longest_ms = Counter::new(longest.ms.ceil() as u64);
    Some(UsualRun { longest_ms, extent: longest.extent, limit_ms: limit(longest.ms, least) })
}

fn is_long(run: Longest, normal: &[Longest]) -> bool {
    highest(normal).is_some_and(|longest| run.ms >= f64::from(limit(longest.ms, KNOWN_RUN_LEAST_MS)))
}

fn limit(longest_ms: f64, least: u32) -> u32 {
    // A run of more than 49 days doesn't fit, and then the limit is that.
    ((longest_ms * HeavyHour::LIMIT.growth.times) as u32).max(least)
}

fn highest(runs: &[Longest]) -> Option<Longest> {
    runs.iter().copied().max_by(|one, other| one.ms.total_cmp(&other.ms))
}

/// Only the hours in which it ran.
fn longest_of_each_hour(ledgers: &[Ledger], key: &RunKey) -> BTreeMap<UtcHour, Longest> {
    let mut longest = BTreeMap::<UtcHour, Longest>::new();
    for pages in ledgers.iter().flat_map(|ledger| ledger.pages.values()) {
        let Some(newest) = pages.values().next_back() else { continue };
        for page in pages.values().filter(|page| page.epoch == newest.epoch) {
            let extent = if seen_run::is_of_polls(page) { WorkExtent::AtLeast } else { WorkExtent::Exact };
            let own = page.entries.iter().filter(|(entry, _)| {
                entry.measure == LedgerMeasure::LongestRun && entry.by.is_none() && is_run_of(&entry.subject, key)
            });
            for run in own.map(|(_, value)| Longest { ms: value.size(), extent }).filter(|run| run.ms > 0.0) {
                let highest = longest.entry(page.hour).or_insert(run);
                if run.ms > highest.ms {
                    *highest = run;
                }
            }
        }
    }
    longest
}

/// A poll knows only the hash of a statement, so every statement with that hash can be it.
fn is_run_of(subject: &CauseSubject, wanted: &RunKey) -> bool {
    use StatementId::{HashAndText, HashOnly};
    match (subject, wanted) {
        (
            CauseSubject::Statement { id: HashAndText { hash, .. } | HashOnly { hash, .. } },
            RunKey::Statement { hash: wanted },
        ) => hash == wanted,
        (CauseSubject::Code { id }, RunKey::Code { id: wanted }) => id == wanted,
        _ => false,
    }
}

#[cfg(test)]
mod tests;

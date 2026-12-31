//! How long the statements of a day waited for each other.
use super::Ledger;
use culprit_model::{
    cause::CauseSubject,
    ledger::{LedgerKey, LedgerMeasure, Reading, UtcHour},
    waits::WaitClass,
    workload::{
        family::StatementId,
        share::{ContendedTime, ContendedWait, LongestWaiter, WorkMeasure},
    },
};
use std::collections::{BTreeMap, BTreeSet};

const HOURS: usize = 24;
/// Somebody else has to finish first. Storage, the log and the network are slow on their own.
const CLASSES: [WaitClass; 2] = [WaitClass::Lock, WaitClass::Latch];

fn of_all(measure: WorkMeasure) -> LedgerKey {
    LedgerKey { subject: CauseSubject::Database, by: None, measure: LedgerMeasure::Work(measure) }
}

/// Of the last 24 hours of the ledger. An hour counts only if its run time and all of these waits were read as a whole.
///
/// The one that waited longest stays without a name if it isn't known to be a statement of the application.
pub(super) fn contended(ledger: &Ledger, is_known: impl Fn(&StatementId) -> bool) -> ContendedTime {
    let day = |key: &LedgerKey| ledger.hours(key).rev().take(HOURS).collect::<BTreeMap<UtcHour, Reading>>();
    let elapsed = day(&of_all(WorkMeasure::Elapsed));
    let waits = CLASSES.map(|class| (class, day(&of_all(WorkMeasure::Wait { class }))));
    let read: BTreeSet<_> = elapsed
        .iter()
        .filter(|(hour, reading)| {
            reading.is_whole() && waits.iter().all(|(_, waited)| waited.get(hour).is_some_and(|one| one.is_whole()))
        })
        .map(|(&hour, _)| hour)
        .collect();
    // Of what isn't certain, the smaller number. Without proof, nobody has to look.
    let waited = |readings: &BTreeMap<UtcHour, Reading>| -> f64 {
        read.iter().filter_map(|hour| readings.get(hour)?.proven()).sum()
    };
    let longest = |class: WaitClass| {
        let measure = LedgerMeasure::Work(WorkMeasure::Wait { class });
        let statements = ledger.statements(measure).into_iter().map(|id| {
            let key = LedgerKey { subject: CauseSubject::Statement { id: id.clone() }, by: None, measure };
            LongestWaiter { statement: id, waited_ms: waited(&day(&key)) }
        });
        let waited = statements.filter(|one| one.waited_ms > 0.0);
        let longest = waited.max_by(|one, other| one.waited_ms.total_cmp(&other.waited_ms));
        longest.filter(|one| is_known(&one.statement))
    };
    ContendedTime {
        hours: HOURS as u16,
        read: read.len() as u16,
        elapsed_ms: read.iter().filter_map(|hour| elapsed.get(hour)?.possible()).sum(),
        waits: waits
            .iter()
            .map(|(class, readings)| {
                let waited_ms = waited(readings);
                // Two numbers that were rounded apart from each other.
                let longest =
                    longest(*class).map(|one| LongestWaiter { waited_ms: one.waited_ms.min(waited_ms), ..one });
                ContendedWait { class: *class, waited_ms, longest }
            })
            .collect(),
    }
}

#[cfg(test)]
mod tests;

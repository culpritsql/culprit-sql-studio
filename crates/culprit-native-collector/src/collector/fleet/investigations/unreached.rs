//! Incidents that none of the saved connections leads to, so nobody can ask their questions.
//!
//! That is usual for a short while: after a start no connection has had its poll, and a poll that fails takes its
//! connection out until the next one works. So an incident says it only after every connection had its turn a few
//! times. Only the process remembers since when, because the polls begin anew with it.

use super::finds_route;
use culprit_core::telemetry::*;
use culprit_protocol::{MAX_DIAGNOSTIC_EPISODES, TelemetryCollection};
use std::{
    collections::BTreeMap,
    sync::{Mutex, PoisonError},
    time::Duration,
};

/// A connection whose poll failed this often in a row isn't only busy for a moment.
const TURNS: u32 = 3;

/// Since when nobody gets to each incident.
#[derive(Default)]
pub(super) struct Unreached(Mutex<BTreeMap<String, Duration>>);

impl Unreached {
    /// Whether nobody got there for `long`. The first look begins to count.
    pub fn lasts(&self, incident: &str, now: Duration, long: Duration) -> bool {
        let mut incidents = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let waited = |since: &Duration| now.saturating_sub(*since);
        if incidents.len() >= MAX_DIAGNOSTIC_EPISODES && !incidents.contains_key(incident) {
            // One that is over never comes up again. If all the others still wait, this one begins after them.
            incidents.retain(|_, since| waited(since) < long * 2);
            if incidents.len() >= MAX_DIAGNOSTIC_EPISODES {
                return false;
            }
        }
        waited(incidents.entry(incident.to_owned()).or_insert(now)) >= long
    }

    pub fn ends(&self, incident: &str) {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).remove(incident);
    }
}

/// How long it takes until every connection that could lead to such an incident had its turn a few times.
pub(super) fn patience(targets: &[FleetTarget], scope: &DiagnosticScope) -> Duration {
    // Only the read that found a recorded execution leads back to it.
    let is_recorded = RecordedExecutionFocus::selector_for_scope(scope).is_some();
    let operational = TelemetryCollection::Snapshot(SnapshotDataset::Operational);
    let slowest_turn = |target: &FleetTarget| {
        let slowest = |leads_there: &dyn Fn(&ScheduledCollection) -> bool| {
            let schedules = target.schedules.iter().filter(|schedule| leads_there(&schedule.collection));
            schedules.map(|schedule| schedule.every_seconds).max()
        };
        let polls = if is_recorded {
            slowest(&|read| read.collection() == operational)
        } else {
            slowest(&|read| finds_route(&target.subject, read))
        };
        // Without such a poll, any read that opens incidents finds the way.
        polls.or_else(|| slowest(&|read| DiagnosticSourceKind::supports_collection(read.collection())))
    };
    let seconds = targets.iter().filter_map(slowest_turn).max().unwrap_or_default();
    Duration::from_secs(seconds.into()) * TURNS
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINUTE: Duration = Duration::from_secs(60);

    #[test]
    fn a_short_absence_is_nothing_and_a_way_back_begins_the_count_anew() {
        let unreached = Unreached::default();
        let lasts = |minute| unreached.lasts("incident", MINUTE * minute, MINUTE * 3);
        assert_eq!([5, 6, 7, 8, 9].map(lasts), [false, false, false, true, true]);
        unreached.ends("incident");
        assert_eq!([10, 12, 13].map(lasts), [false, false, true]);
    }

    #[test]
    fn incidents_that_never_come_up_again_leave_room_for_the_next_one() {
        let unreached = Unreached::default();
        for incident in 0..MAX_DIAGNOSTIC_EPISODES {
            assert!(!unreached.lasts(&incident.to_string(), MINUTE, MINUTE));
        }
        assert!(!unreached.lasts("next", MINUTE * 2, MINUTE));
        assert!(!unreached.lasts("next", MINUTE * 3, MINUTE), "it hadn't begun to count");
        assert!(unreached.lasts("next", MINUTE * 4, MINUTE));
    }
}

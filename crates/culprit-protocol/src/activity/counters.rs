//! Exact activity counters stay with the native session or request that supplied them.
use super::ActivityProgress;
use culprit_model::Counter;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, Default, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct ActivityCounters {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub resources: Option<Box<RequestResourceCounters>>,
    pub cpu_ms: Option<Counter>,
    pub logical_reads: Option<Counter>,
    pub physical_reads: Option<Counter>,
    pub writes: Option<Counter>,
    /// Native request-lifetime page-server reads. No statement attribution, elapsed time or cache-miss inference.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub page_server_reads: Option<Counter>,
    /// The rows that the running statement has sent to its client so far.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub rows_sent: Option<Counter>,
}
impl ActivityCounters {
    pub fn is_valid(&self) -> bool {
        self.resources.as_ref().is_none_or(|work| work.is_valid())
            && self.page_server_reads.is_none_or(|value| value.as_i64().is_some())
    }
    pub fn progress(&self, before: &Self) -> ActivityProgress {
        let native = self
            .resources
            .as_deref()
            .zip(before.resources.as_deref())
            .into_iter()
            .flat_map(|(now, previous)| now.cumulative_pairs(previous));
        let common = [
            (self.cpu_ms, before.cpu_ms),
            (self.logical_reads, before.logical_reads),
            (self.physical_reads, before.physical_reads),
            (self.writes, before.writes),
            (self.page_server_reads, before.page_server_reads),
            (self.rows_sent, before.rows_sent),
        ]
        .into_iter()
        .filter_map(|(now, earlier)| now.zip(earlier));
        let mut progress = ActivityProgress::Unknown;
        for (now, earlier) in common.chain(native) {
            match now.cmp(&earlier) {
                Ordering::Greater => progress = ActivityProgress::ChangedCounters,
                Ordering::Equal if progress == ActivityProgress::Unknown => {
                    progress = ActivityProgress::NoObservedCounterChange;
                }
                Ordering::Equal => (),
                Ordering::Less => return ActivityProgress::Unknown,
            }
        }
        progress
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct RequestResourceCounters {
    pub elapsed_us: Counter,
    pub read_rows: Counter,
    pub read_bytes: Counter,
    pub written_rows: Counter,
    pub written_bytes: Counter,
    pub memory_bytes: Option<Counter>,
    pub cpu_us: Option<Counter>,
}

impl RequestResourceCounters {
    fn cumulative_pairs(&self, previous: &Self) -> impl Iterator<Item = (Counter, Counter)> {
        // Memory is a gauge and elapsed time grows even for a stalled query.
        [
            (self.read_rows, previous.read_rows),
            (self.read_bytes, previous.read_bytes),
            (self.written_rows, previous.written_rows),
            (self.written_bytes, previous.written_bytes),
        ]
        .into_iter()
        .chain(self.cpu_us.zip(previous.cpu_us))
    }
    pub fn is_valid(&self) -> bool {
        self.elapsed_us.get() > 0
    }
}

#[cfg(test)]
mod tests;

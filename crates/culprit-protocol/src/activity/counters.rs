//! Exact activity counters stay with the native session or request that supplied them.
use super::{ActivityProgress, valid_activity_counter};
use culprit_model::Counter;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, Default, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct ActivityCounters {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub resources: Option<Box<RequestResourceCounters>>,
    pub cpu_ms: Option<String>,
    pub logical_reads: Option<String>,
    pub physical_reads: Option<String>,
    pub writes: Option<String>,
    /// Native request-lifetime page-server reads. No statement attribution, elapsed time or cache-miss inference.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub page_server_reads: Option<String>,
}
impl ActivityCounters {
    pub fn is_valid(&self) -> bool {
        self.resources.as_ref().is_none_or(|work| work.is_valid())
            && [&self.cpu_ms, &self.logical_reads, &self.physical_reads, &self.writes]
                .into_iter()
                .all(|value| value.as_deref().is_none_or(valid_activity_counter))
            && self.page_server_reads.as_deref().is_none_or(|value| Counter::parse_i64(value).is_some())
    }
    pub fn progress(&self, before: &Self) -> ActivityProgress {
        let native = self
            .resources
            .as_deref()
            .zip(before.resources.as_deref())
            .into_iter()
            .flat_map(|(now, previous)| now.cumulative_pairs(previous));
        let common = [
            (&self.cpu_ms, &before.cpu_ms),
            (&self.logical_reads, &before.logical_reads),
            (&self.physical_reads, &before.physical_reads),
            (&self.writes, &before.writes),
            (&self.page_server_reads, &before.page_server_reads),
        ]
        .into_iter()
        .filter_map(|(now, earlier)| now.as_deref().zip(earlier.as_deref()));
        let mut progress = ActivityProgress::Unknown;
        for (now, earlier) in common.chain(native) {
            match now.parse::<u64>().ok().zip(earlier.parse::<u64>().ok()) {
                Some((now, earlier)) if now > earlier => progress = ActivityProgress::ChangedCounters,
                Some((now, earlier)) if now == earlier => {
                    if progress == ActivityProgress::Unknown {
                        progress = ActivityProgress::NoObservedCounterChange;
                    }
                }
                Some(_) => return ActivityProgress::Unknown,
                None => continue,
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
    pub elapsed_us: String,
    pub read_rows: String,
    pub read_bytes: String,
    pub written_rows: String,
    pub written_bytes: String,
    pub memory_bytes: Option<String>,
    pub cpu_us: Option<String>,
}

impl RequestResourceCounters {
    fn cumulative_pairs<'a>(&'a self, previous: &'a Self) -> impl Iterator<Item = (&'a str, &'a str)> {
        // Memory is a gauge and elapsed time grows even for a stalled query.
        [
            (self.read_rows.as_str(), previous.read_rows.as_str()),
            (&self.read_bytes, &previous.read_bytes),
            (&self.written_rows, &previous.written_rows),
            (&self.written_bytes, &previous.written_bytes),
        ]
        .into_iter()
        .chain(self.cpu_us.as_deref().zip(previous.cpu_us.as_deref()))
    }
    pub fn is_valid(&self) -> bool {
        let exact_counter = |value: &str| Counter::parse(value).is_ok();
        (exact_counter(&self.elapsed_us) && self.elapsed_us != "0")
            && [&self.read_rows, &self.read_bytes, &self.written_rows, &self.written_bytes]
                .into_iter()
                .all(|value| exact_counter(value))
            && [&self.memory_bytes, &self.cpu_us].into_iter().flatten().all(|value| exact_counter(value))
    }
}

#[cfg(test)]
mod tests;

//! Exact native counters from one running request.
use super::{Deserialize, Serialize, TS};
use crate::telemetry::{exact_counter, positive_id};

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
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
    pub(super) fn cumulative_pairs<'a>(&'a self, previous: &'a Self) -> impl Iterator<Item = (&'a str, &'a str)> {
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
        positive_id(&self.elapsed_us)
            && [&self.read_rows, &self.read_bytes, &self.written_rows, &self.written_bytes]
                .into_iter()
                .all(|value| exact_counter(value))
            && [&self.memory_bytes, &self.cpu_us].into_iter().flatten().all(|value| exact_counter(value))
    }
}

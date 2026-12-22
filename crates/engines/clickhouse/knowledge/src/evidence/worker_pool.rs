//! Deltas from the server's global scheduling pool, independently of any query's thread group.
use super::*;

pub use crate::reads::source_id::CLICKHOUSE_WORKER_POOL_WINDOW as CLICKHOUSE_WORKER_POOL_SOURCE;
pub const CLICKHOUSE_WORKER_POOL_MINUTES: usize = 5;
const MATERIAL_WAIT_US_PER_MINUTE: u64 = 60_000_000;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct ClickHouseWorkerPoolMinute {
    pub minute: i64,
    /// Sum of queue-wait deltas whose two native sampling instants fell inside this minute.
    pub wait_us: u64,
    pub scheduled_jobs: u64,
    pub intervals: u64,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct ClickHouseWorkerPoolWindow {
    pub node: String,
    pub until_minute: i64,
    pub minutes: Vec<ClickHouseWorkerPoolMinute>,
}

impl ClickHouseWorkerPoolWindow {
    pub(super) fn is_valid(&self) -> bool {
        closed_minute(self.until_minute)
            && !self.minutes.is_empty()
            && self.minutes.len() <= CLICKHOUSE_WORKER_POOL_MINUTES
            && self.minutes.windows(2).all(|pair| pair[0].minute < pair[1].minute)
            && self.minutes.iter().all(|point| {
                closed_minute(point.minute)
                    && (self.until_minute - CLICKHOUSE_WORKER_POOL_MINUTES as i64 * 60..self.until_minute)
                        .contains(&point.minute)
                    && point.intervals > 0
            })
    }
    pub fn complete(&self) -> bool {
        self.is_valid() && self.minutes.len() == CLICKHOUSE_WORKER_POOL_MINUTES
    }
    pub(super) fn sustained(&self) -> bool {
        self.complete() && self.minutes.iter().all(|minute| minute.wait_us >= MATERIAL_WAIT_US_PER_MINUTE)
    }
    pub(crate) fn fits_capture(&self, observed_from: &str) -> bool {
        culprit_model::parse_utc_instant(observed_from)
            .is_ok_and(|at| at.timestamp().div_euclid(60) * 60 == self.until_minute)
    }
    pub fn summary(&self) -> String {
        self.summary_message().render()
    }

    pub(super) fn summary_message(&self) -> culprit_model::i18n::Message {
        use culprit_model::i18n::MessageValue;
        let minimum = self.minutes.iter().map(|minute| minute.wait_us).min().unwrap_or_default();
        culprit_model::message!(
            "provider.clickhouse.pressure.worker_queue.summary",
            node = MessageValue::private_engine_text(&self.node),
            minutes = MessageValue::Count(self.minutes.len() as f64),
            wait = MessageValue::Duration(minimum as f64 / 1000.)
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn shared_queue_time_needs_five_distinct_material_minutes() {
        let until_minute = 1_800_000_000;
        let mut point = ClickHouseWorkerPoolWindow {
            node: "node-1".into(),
            until_minute,
            minutes: (1..=5)
                .rev()
                .map(|i| ClickHouseWorkerPoolMinute {
                    minute: until_minute - i * 60,
                    wait_us: MATERIAL_WAIT_US_PER_MINUTE,
                    scheduled_jobs: 200,
                    intervals: 58,
                })
                .collect(),
        };
        let incident =
            |window: &ClickHouseWorkerPoolWindow| ClickHouseObservation::WorkerPoolWindow(window.clone()).incident();
        assert_eq!(incident(&point), Some(ClickHouseIncident::GlobalWorkerQueueDelay));
        point.minutes[2].wait_us -= 1;
        assert_eq!(incident(&point), None);
        point.minutes[2].wait_us += 1;
        point.minutes[2].minute = point.minutes[1].minute;
        assert!(!point.is_valid());
        point.minutes.remove(2);
        assert!(point.is_valid());
        assert_eq!(incident(&point), None);
    }
}

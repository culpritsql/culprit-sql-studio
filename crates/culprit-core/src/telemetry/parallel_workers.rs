//! Exact counts from the same statement population. Values remain lossless when serialized for Studio.
use super::{Deserialize, MeasurementValue, RuntimeMetricKey, RuntimeMetricUnit, Serialize, StatementCounter, TS};

pub const PG_WORKERS_REQUESTED: &str = "postgres.parallel-workers-requested";
pub const PG_WORKERS_LAUNCHED: &str = "postgres.parallel-workers-launched";

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct ParallelWorkerCounts {
    pub requested: String,
    pub launched: String,
}
impl ParallelWorkerCounts {
    pub fn from_postgres_counters(counters: &[StatementCounter]) -> Option<Self> {
        let count = |name| {
            let counter =
                counters.iter().find(|counter| matches!(&counter.key, RuntimeMetricKey::Native(key) if key == name))?;
            (counter.unit == RuntimeMetricUnit::Count).then(|| counter.total.integer()).flatten()
        };
        let requested = count(PG_WORKERS_REQUESTED)?;
        let launched = count(PG_WORKERS_LAUNCHED)?;
        (launched <= requested).then(|| Self { requested: requested.to_string(), launched: launched.to_string() })
    }
    pub fn counts(&self) -> Option<(u64, u64)> {
        let exact = |value: &str| value.parse::<u64>().ok().filter(|n| n.to_string() == value);
        let requested = exact(&self.requested)?;
        let launched = exact(&self.launched)?;
        (launched <= requested).then_some((requested, launched))
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Deserialize, MeasurementValue, PG_WORKERS_LAUNCHED, PG_WORKERS_REQUESTED, ParallelWorkerCounts,
        RuntimeMetricKey, RuntimeMetricUnit, Serialize, StatementCounter, TS,
    };
    fn counter(key: &str, value: u64) -> StatementCounter {
        StatementCounter {
            key: RuntimeMetricKey::Native(key.into()),
            unit: RuntimeMetricUnit::Count,
            total: MeasurementValue::Integer(value.to_string()),
        }
    }
    #[test]
    fn parallel_worker_counts_require_both_compatible_counters_and_preserve_exact_values() {
        let requested = counter(PG_WORKERS_REQUESTED, u64::MAX);
        let launched = counter(PG_WORKERS_LAUNCHED, u64::MAX - 1);
        assert!(ParallelWorkerCounts::from_postgres_counters(std::slice::from_ref(&requested)).is_none());
        let valid = ParallelWorkerCounts::from_postgres_counters(&[requested.clone(), launched.clone()]).unwrap();
        assert_eq!(valid.counts(), Some((u64::MAX, u64::MAX - 1)));
        assert!(
            ParallelWorkerCounts::from_postgres_counters(&[counter(PG_WORKERS_REQUESTED, 1), launched.clone()])
                .is_none()
        );
        assert!(
            ParallelWorkerCounts::from_postgres_counters(&[
                requested,
                StatementCounter { unit: RuntimeMetricUnit::Milliseconds, ..launched }
            ])
            .is_none()
        );
    }
}

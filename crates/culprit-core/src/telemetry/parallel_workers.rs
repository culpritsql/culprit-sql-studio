//! Exact counts from the same statement population. Values remain lossless when serialized for Studio.
#[cfg(test)]
use super::MeasurementValue;
use super::{Deserialize, Serialize, StatementCounter, TS};
#[cfg(test)]
use super::{RuntimeMetricKey, RuntimeMetricUnit};

pub use culprit_postgres_knowledge::statements::{PG_WORKERS_LAUNCHED, PG_WORKERS_REQUESTED};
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
        culprit_postgres_knowledge::statements::parallel_workers(counters).map(Into::into)
    }
    pub fn counts(&self) -> Option<(u64, u64)> {
        let exact = |value: &str| value.parse::<u64>().ok().filter(|n| n.to_string() == value);
        let requested = exact(&self.requested)?;
        let launched = exact(&self.launched)?;
        (launched <= requested).then_some((requested, launched))
    }
}

impl From<culprit_model::workload::ParallelWorkerCounts> for ParallelWorkerCounts {
    fn from(workers: culprit_model::workload::ParallelWorkerCounts) -> Self {
        Self { requested: workers.requested.into(), launched: workers.launched.into() }
    }
}
impl From<culprit_model::workload::ParallelWorkerCounts> for crate::QueryCosts {
    fn from(workers: culprit_model::workload::ParallelWorkerCounts) -> Self {
        Self { parallel_workers: Some(workers.into()), ..Default::default() }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        MeasurementValue, PG_WORKERS_LAUNCHED, PG_WORKERS_REQUESTED, ParallelWorkerCounts, RuntimeMetricKey,
        RuntimeMetricUnit, StatementCounter,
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

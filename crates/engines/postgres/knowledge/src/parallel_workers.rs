//! Wire representation of PostgreSQL parallel worker counts from one statement population.
use culprit_model::runtime_measurement::StatementCounter;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub use crate::statements::{PG_WORKERS_LAUNCHED, PG_WORKERS_REQUESTED};

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct ParallelWorkerCounts {
    pub requested: String,
    pub launched: String,
}

impl ParallelWorkerCounts {
    pub fn from_postgres_counters(counters: &[StatementCounter]) -> Option<Self> {
        crate::statements::parallel_workers(counters).map(Into::into)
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

#[cfg(test)]
mod tests {
    use super::{PG_WORKERS_LAUNCHED, PG_WORKERS_REQUESTED, ParallelWorkerCounts};
    use culprit_model::{
        native_counters::MeasurementValue,
        runtime_measurement::{RuntimeMetricKey, RuntimeMetricUnit, StatementCounter},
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

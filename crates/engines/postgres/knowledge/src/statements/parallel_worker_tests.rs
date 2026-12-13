use super::{PG_WORKERS_LAUNCHED, PG_WORKERS_REQUESTED, parallel_workers};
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
    assert!(parallel_workers(std::slice::from_ref(&requested)).is_none());
    let valid = parallel_workers(&[requested.clone(), launched.clone()]).unwrap();
    assert_eq!(valid.counts(), Some((u64::MAX, u64::MAX - 1)));
    assert!(parallel_workers(&[counter(PG_WORKERS_REQUESTED, 1), launched.clone()]).is_none());
    assert!(
        parallel_workers(&[requested, StatementCounter { unit: RuntimeMetricUnit::Milliseconds, ..launched }])
            .is_none()
    );
}

//! PostgreSQL `pg_stat_statements` retained counter guards, intervals, and page/I/O projections.
mod projection;
mod recorded;
mod window;
pub use projection::Population;
pub use window::CounterPoint;

use culprit_model::{
    runtime_measurement::{MeasurementValue, RuntimeMetricKey, RuntimeMetricUnit, StatementCounter},
    t,
};
use culprit_protocol::StatementCounterSample;

pub use culprit_model::native_counters::MAX_EXACT_COUNT;

/// PostgreSQL-specific block read counts and data-file I/O wait extracted from a statement sample.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PostgresSampleMetrics {
    pub physical_reads: Option<f64>,
    pub logical_reads: Option<f64>,
    pub io_wait_ms: Option<f64>,
    pub io_wait_type: Option<String>,
}

/// Exact execution call count when representable within `MAX_EXACT_COUNT`.
pub fn exact_calls(sample: &StatementCounterSample) -> Option<u64> {
    let counter = sample.totals.iter().find(|counter| counter.key == RuntimeMetricKey::Executions)?;
    let MeasurementValue::Integer(value) = &counter.total else { return None };
    value.exact_count()
}

/// Extract PostgreSQL shared-block hit/read counters and data-file I/O wait time from the counters of a statement.
pub fn postgres_sample_metrics(totals: &[StatementCounter]) -> PostgresSampleMetrics {
    let mut out = PostgresSampleMetrics::default();
    let hits = page_counter(totals, "postgres.shared-block-hits");
    let reads = page_counter(totals, "postgres.shared-block-reads");
    if let Some(reads) = reads {
        out.physical_reads = Some(reads as f64);
        if let Some(hits) = hits
            && let Some(logical) = hits.checked_add(reads).filter(|sum| *sum <= MAX_EXACT_COUNT)
        {
            out.logical_reads = Some(logical as f64);
        }
    }
    if let Some(wait_ms) = io_wait_ms(totals).filter(|ms| *ms > 0.0) {
        out.io_wait_ms = Some(wait_ms);
        out.io_wait_type = Some(t!("provider.postgres.wait.data_files"));
    }
    out
}

fn page_counter(totals: &[StatementCounter], name: &str) -> Option<u64> {
    let key = RuntimeMetricKey::Native(name.into());
    let counter = totals.iter().find(|counter| counter.key == key)?;
    if !matches!(counter.unit, RuntimeMetricUnit::Pages { .. }) {
        return None;
    }
    let MeasurementValue::Integer(value) = &counter.total else { return None };
    value.exact_count()
}

fn io_wait_ms(totals: &[StatementCounter]) -> Option<f64> {
    let ms = |name: &str| -> Option<f64> {
        let key = RuntimeMetricKey::Native(name.into());
        let counter = totals.iter().find(|counter| counter.key == key)?;
        counter.total.exact_real().and_then(|value| counter.unit.milliseconds(value))
    };
    let shared = match (ms("postgres.shared-io-read-time"), ms("postgres.shared-io-write-time")) {
        (None, None) => None,
        (read, write) => Some(read.unwrap_or(0.0) + write.unwrap_or(0.0)),
    };
    shared
        .or_else(|| match (ms("postgres.io-read-time"), ms("postgres.io-write-time")) {
            (None, None) => None,
            (read, write) => Some(read.unwrap_or(0.0) + write.unwrap_or(0.0)),
        })
        .filter(|total| total.is_finite())
}

#[cfg(test)]
mod tests;

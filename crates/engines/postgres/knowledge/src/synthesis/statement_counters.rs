//! PostgreSQL `pg_stat_statements` retained counter guards, deltas, and page/I/O projections.
mod projection;
mod selection;
pub use selection::{Companion, CompanionSelection};
mod window;
pub use projection::{Population, QueryEvidence, project_population};
pub use window::{CounterPoint, CounterRow, Definition, Definitions, DeltaWindow, StatementWindows};

use std::collections::BTreeMap;

use culprit_model::{
    runtime_measurement::{MeasurementValue, RuntimeMetricKey, RuntimeMetricUnit, StatementCounter},
    t,
};
use culprit_protocol::StatementCounterSample;

pub use culprit_model::native_counters::MAX_EXACT_COUNT;
use culprit_model::native_counters::exact_count;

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
    exact_count(value)
}

/// True unless the sample proves zero integer executions.
pub fn non_zero_executions(sample: &StatementCounterSample) -> bool {
    sample
        .totals
        .iter()
        .find(|counter| counter.key == RuntimeMetricKey::Executions)
        .and_then(|counter| match &counter.total {
            MeasurementValue::Integer(v) => v.parse::<u128>().ok(),
            MeasurementValue::Real(_) => None,
        })
        .is_none_or(|calls| calls > 0)
}

/// Compute the monotone counter delta between two observations of the same entry and reset epoch.
pub fn difference_sample(
    before: &StatementCounterSample,
    after: &StatementCounterSample,
) -> Option<StatementCounterSample> {
    if before.identity != after.identity || before.reset != after.reset {
        return None;
    }
    let before_map: BTreeMap<&RuntimeMetricKey, &StatementCounter> =
        before.totals.iter().map(|counter| (&counter.key, counter)).collect();
    let mut totals = Vec::with_capacity(after.totals.len());
    for current in &after.totals {
        let Some(prev) = before_map.get(&current.key) else {
            // Instrumentation may have appeared since the earlier capture. Its lifetime value is not a delta.
            continue;
        };
        if prev.unit != current.unit {
            return None;
        }
        let total = match (&prev.total, &current.total) {
            (MeasurementValue::Integer(a), MeasurementValue::Integer(b)) => {
                let a = a.parse::<u128>().ok()?;
                let b = b.parse::<u128>().ok()?;
                MeasurementValue::Integer(b.checked_sub(a)?.to_string())
            }
            (MeasurementValue::Real(a), MeasurementValue::Real(b)) => {
                let diff = *b - *a;
                if !diff.is_finite() || diff < 0.0 {
                    return None;
                }
                MeasurementValue::Real(diff)
            }
            _ => return None,
        };
        totals.push(StatementCounter { key: current.key.clone(), unit: current.unit, total });
    }
    let distributions = if exact_calls(before) == Some(0) { after.distributions.clone() } else { vec![] };
    let sample = StatementCounterSample {
        member: after.member.clone(),
        scope: after.scope,
        identity: after.identity.clone(),
        observed_at: after.observed_at.clone(),
        reset: after.reset.clone(),
        totals,
        distributions,
    };
    sample.is_valid().then_some(sample)
}

/// Extract PostgreSQL shared-block hit/read counters and data-file I/O wait time from `sample`.
pub fn postgres_sample_metrics(sample: &StatementCounterSample) -> PostgresSampleMetrics {
    let mut out = PostgresSampleMetrics::default();
    let hits = page_counter(sample, "postgres.shared-block-hits");
    let reads = page_counter(sample, "postgres.shared-block-reads");
    if let Some(reads) = reads {
        out.physical_reads = Some(reads as f64);
        if let Some(hits) = hits
            && let Some(logical) = hits.checked_add(reads).filter(|sum| *sum <= MAX_EXACT_COUNT)
        {
            out.logical_reads = Some(logical as f64);
        }
    }
    if let Some(wait_ms) = io_wait_ms(sample).filter(|ms| *ms > 0.0) {
        out.io_wait_ms = Some(wait_ms);
        out.io_wait_type = Some(t!("provider.postgres.wait.data_files"));
    }
    out
}

fn page_counter(sample: &StatementCounterSample, name: &str) -> Option<u64> {
    let key = RuntimeMetricKey::Native(name.into());
    let counter = sample.totals.iter().find(|counter| counter.key == key)?;
    if !matches!(counter.unit, RuntimeMetricUnit::Pages { .. }) {
        return None;
    }
    let MeasurementValue::Integer(value) = &counter.total else { return None };
    exact_count(value)
}

fn io_wait_ms(sample: &StatementCounterSample) -> Option<f64> {
    let ms = |name: &str| -> Option<f64> {
        let key = RuntimeMetricKey::Native(name.into());
        let counter = sample.totals.iter().find(|counter| counter.key == key)?;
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

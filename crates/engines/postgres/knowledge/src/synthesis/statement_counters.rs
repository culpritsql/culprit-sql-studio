//! PostgreSQL `pg_stat_statements` retained counter guards, deltas, and page/I/O projections.
use std::collections::BTreeMap;

use culprit_model::{
    MeasurementScope, ObservationBounds, ResetMarker,
    runtime_measurement::{MeasurementValue, RuntimeMetricKey, RuntimeMetricUnit, StatementCounter},
    t,
    time::canonical_time,
};
use culprit_protocol::StatementCounterSample;

/// Upper bound of exact integer representation in IEEE-754 `f64` (`2^53`).
pub const MAX_EXACT_COUNT: u64 = 9_007_199_254_740_992;

/// PostgreSQL-specific block read counts and data-file I/O wait extracted from a statement sample.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PostgresSampleMetrics {
    pub physical_reads: Option<f64>,
    pub logical_reads: Option<f64>,
    pub io_wait_ms: Option<f64>,
    pub io_wait_type: Option<String>,
}

/// Whether a PostgreSQL `pg_stat_statements` counter sample carries the full local-owner guard
/// qualifiers (`stats_since`, `postmaster_started_at`, `dbid`, `userid`, `toplevel`) and exact reset marker.
pub fn entry_is_guarded(sample: &StatementCounterSample) -> bool {
    let Some(raw_since) = sample.identity.qualifiers.get("stats_since") else { return false };
    let Ok(since) = canonical_time(raw_since) else { return false };
    let Some(raw_started) = sample.identity.qualifiers.get("postmaster_started_at") else { return false };
    let Ok(started) = canonical_time(raw_started) else { return false };
    sample.member.is_none()
        && sample.scope == MeasurementScope::Database
        && raw_since == &since
        && raw_started == &started
        && sample.reset == ResetMarker::At(since.clone())
        && ObservationBounds::new(&since, &sample.observed_at).is_some()
        && sample.identity.qualifiers.get("dbid").is_some_and(|db| db.parse::<u32>().is_ok_and(|id| id > 0))
        && sample.identity.qualifiers.get("userid").is_some_and(|u| u.parse::<u32>().is_ok_and(|id| id > 0))
        && matches!(sample.identity.qualifiers.get("toplevel").map(String::as_str), Some("true" | "false"))
}

/// Whether a `pg_stat_statements` sample represents top-level SQL execution (`toplevel = true`).
pub fn is_top_level(sample: &StatementCounterSample) -> bool {
    sample.identity.qualifiers.get("toplevel").map(String::as_str) == Some("true")
}

/// Exact execution call count when representable within `MAX_EXACT_COUNT`.
pub fn exact_calls(sample: &StatementCounterSample) -> Option<u64> {
    let counter = sample.totals.iter().find(|counter| counter.key == RuntimeMetricKey::Executions)?;
    let MeasurementValue::Integer(value) = &counter.total else { return None };
    value.parse::<u64>().ok().filter(|calls| *calls <= MAX_EXACT_COUNT)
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
    value.parse::<u64>().ok().filter(|pages| *pages <= MAX_EXACT_COUNT)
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
mod tests {
    use std::collections::BTreeMap;

    use super::{difference_sample, entry_is_guarded, exact_calls, is_top_level, postgres_sample_metrics};
    use culprit_model::{
        MeasurementScope, NativeQueryIdentity, ResetMarker,
        runtime_measurement::{MeasurementValue, RuntimeMetricKey, RuntimeMetricUnit, StatementCounter},
    };
    use culprit_protocol::StatementCounterSample;

    fn sample(calls: &str, observed_at: &str) -> StatementCounterSample {
        let mut qualifiers = BTreeMap::new();
        qualifiers.insert("stats_since".into(), "2026-10-01T00:00:00.000000000Z".into());
        qualifiers.insert("postmaster_started_at".into(), "2026-10-01T00:00:00.000000000Z".into());
        qualifiers.insert("dbid".into(), "16384".into());
        qualifiers.insert("userid".into(), "10".into());
        qualifiers.insert("toplevel".into(), "true".into());
        StatementCounterSample {
            member: None,
            scope: MeasurementScope::Database,
            identity: NativeQueryIdentity { query_id: "42".into(), qualifiers },
            observed_at: observed_at.into(),
            reset: ResetMarker::At("2026-10-01T00:00:00.000000000Z".into()),
            totals: vec![
                StatementCounter {
                    key: RuntimeMetricKey::Executions,
                    unit: RuntimeMetricUnit::Count,
                    total: MeasurementValue::Integer(calls.into()),
                },
                StatementCounter {
                    key: RuntimeMetricKey::Native("postgres.shared-block-hits".into()),
                    unit: RuntimeMetricUnit::Pages { bytes_per_page: 8192 },
                    total: MeasurementValue::Integer("70".into()),
                },
                StatementCounter {
                    key: RuntimeMetricKey::Native("postgres.shared-block-reads".into()),
                    unit: RuntimeMetricUnit::Pages { bytes_per_page: 8192 },
                    total: MeasurementValue::Integer("30".into()),
                },
                StatementCounter {
                    key: RuntimeMetricKey::Native("postgres.shared-io-read-time".into()),
                    unit: RuntimeMetricUnit::Milliseconds,
                    total: MeasurementValue::Real(12.5),
                },
            ],
            distributions: vec![],
        }
    }

    #[test]
    fn guards_differences_and_projects_postgres_statement_counters() {
        let before = sample("10", "2026-10-01T01:00:00.000000000Z");
        let after = sample("25", "2026-10-01T02:00:00.000000000Z");
        assert!(entry_is_guarded(&before));
        assert!(is_top_level(&before));
        assert_eq!(exact_calls(&before), Some(10));

        let delta = difference_sample(&before, &after).unwrap();
        assert_eq!(exact_calls(&delta), Some(15));
        assert!(difference_sample(&after, &before).is_none());

        let metrics = postgres_sample_metrics(&before);
        assert_eq!(metrics.physical_reads, Some(30.0));
        assert_eq!(metrics.logical_reads, Some(100.0));
        assert_eq!(metrics.io_wait_ms, Some(12.5));
        assert!(metrics.io_wait_type.is_some());
    }
}

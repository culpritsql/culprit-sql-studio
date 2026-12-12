use super::{
    CapturedTotals, CollectedAnalysisLimit, CollectedRuntimeTimeTotal, MAX_EXACT_COUNT, MeasurementValue,
    RuntimeMeasurement, RuntimeMetric, RuntimeMetricKey, RuntimeMetricUnit, RuntimeSummary, StatementOrigin,
    StatementReferences, TelemetryInterval,
};
use crate::{
    NativeIdentity,
    runtime_measurement::{NativeDefinitionReference, NativeMeasurementKey},
};
use std::convert::Infallible;

fn interval() -> TelemetryInterval {
    TelemetryInterval {
        native_id: "sample".into(),
        from: "2026-01-01T00:00:00Z".into(),
        until: "2026-01-01T01:00:00Z".into(),
    }
}

fn fragment(native: &str, executions: u64, mean_ms: f64) -> RuntimeMeasurement<Infallible> {
    let mut duration = RuntimeMetric::average(RuntimeMetricKey::Duration, RuntimeMetricUnit::Milliseconds, mean_ms);
    duration.maximum = Some(MeasurementValue::Real(mean_ms + 2.0));
    let row = RuntimeMeasurement {
        key: NativeMeasurementKey {
            native: NativeIdentity::new(native),
            references: StatementReferences {
                query: Some(NativeDefinitionReference {
                    native: NativeIdentity::new("query"),
                    definition_id: Some("a".repeat(64)),
                }),
                plan: None,
            },
            cohort: None,
        },
        executions: executions.to_string(),
        metrics: vec![duration],
        page_server_reads: None,
        first_execution_at: None,
        last_execution_at: None,
    };
    assert!(row.is_valid());
    row
}

#[test]
fn weight_only_measured_fragments_and_preserve_unprojected_spread() {
    let mut first = fragment("first", 2, 10.0);
    let mut second = fragment("second", 3, 20.0);
    first.metrics[0].minimum = Some(MeasurementValue::Real(9.0));
    first.metrics[0].standard_deviation = Some(1.0);
    first.first_execution_at = Some("2026-01-01T00:00:00.000000002Z".into());
    second.first_execution_at = Some("2026-01-01T00:00:00.000000001Z".into());
    second.last_execution_at = Some("2026-01-01T00:00:00.000000003Z".into());
    let mut limits = Vec::new();
    let rows = [(Some("a"), &first), (Some("b"), &second)];
    let aggregate = RuntimeSummary::aggregate(&interval(), "group", rows.into_iter(), &mut limits).unwrap().unwrap();
    assert_eq!(aggregate.stats.known_runtime(), Some((5.0, 80.0, 16.0)));
    assert_eq!(aggregate.stats.min_ms, None);
    assert_eq!(aggregate.stats.max_ms, Some(22.0));
    assert_eq!(aggregate.first, second.first_execution_at);
    assert_eq!(aggregate.last, None);
    assert_eq!(aggregate.stddev, None);
    assert_eq!(limits.len(), 1);
    assert_eq!(limits[0].reason, CollectedAnalysisLimit::MetricNotProjected);
    assert_eq!(limits[0].record_id.as_deref(), Some("group"));
}

#[test]
fn a_precise_wire_count_outlives_the_workload_denominator() {
    let row = fragment("large", MAX_EXACT_COUNT + 1, 2.0);
    let totals = CapturedTotals::from_measurements(&interval(), [&row], |_| Ok(None)).unwrap().unwrap();
    let report = totals.report();
    assert_eq!(report.executions, "9007199254740993");
    assert!(matches!(report.duration, CollectedRuntimeTimeTotal::Incomplete));
    assert!(totals.denominator().is_none());
    let parts = [(MAX_EXACT_COUNT as f64, 10.0, None, None), (1.0, 1.0, None, None)];
    assert!(RuntimeSummary::combine(parts).is_none());
    assert_eq!(RuntimeMetricUnit::Picoseconds.milliseconds(f64::from_bits(1)), None);
    assert_eq!(RuntimeMetricUnit::Picoseconds.milliseconds(0.0), Some(0.0));
}

#[test]
fn missing_bodies_keep_cost_but_unresolved_references_withhold_the_denominator() {
    let row = fragment("sample", 2, 10.0);
    for origin in [None, Some(StatementOrigin::Unknown), Some(StatementOrigin::Application)] {
        let totals = CapturedTotals::from_measurements(&interval(), [&row], |_| Ok(origin)).unwrap().unwrap();
        assert_eq!(totals.denominator().unwrap().time_ms, 20.0);
    }
    for origin in [StatementOrigin::EngineInternal, StatementOrigin::Culprit, StatementOrigin::CulpritMonitoring] {
        let totals = CapturedTotals::from_measurements(&interval(), [&row], |_| Ok(Some(origin))).unwrap().unwrap();
        assert!(totals.is_empty());
    }
    let mut unresolved = fragment("unresolved", 0, 10.0);
    unresolved.key.references.query = None;
    assert!(CapturedTotals::from_measurements(&interval(), [&row, &unresolved], |_| Ok(None)).unwrap().is_none());
}

#[test]
fn a_fragment_outside_its_native_window_never_becomes_a_workload() {
    let mut row = fragment("outside", 1, 5.0);
    row.last_execution_at = Some("2026-01-01T01:00:00.000000001Z".into());
    assert!(CapturedTotals::from_measurements(&interval(), [&row], |_| Ok(None)).unwrap().is_none());
    let mut limits = Vec::new();
    let rows = [(Some("fragment"), &row)];
    assert!(RuntimeSummary::aggregate(&interval(), "group", rows.into_iter(), &mut limits).unwrap().is_none());
    assert_eq!(limits.len(), 1);
    assert_eq!(limits[0].record_id.as_deref(), Some("fragment"));
    assert_eq!(limits[0].reason, CollectedAnalysisLimit::RuntimeBounds);
}

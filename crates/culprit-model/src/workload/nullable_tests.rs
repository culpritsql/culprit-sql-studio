use super::*;

fn workload(window_hours: Option<f64>) -> Workload {
    serde_json::from_value(serde_json::json!({
        "source": "statement totals",
        "windowed": false,
        "window_hours": window_hours,
        "total_time_ms": 0.0,
        "total_executions": 0.0,
        "query_count": 0.0,
        "queries": [],
    }))
    .unwrap()
}

#[test]
fn unknown_and_zero_windows_keep_distinct_values_and_neither_supports_a_rate() {
    for hours in [None, Some(0.0), Some(0.5), Some(1.0), Some(24.0)] {
        let w = workload(hours);
        assert_eq!(w.window_hours, hours);
        assert_eq!(w.window_unknown(), hours.is_none());
        assert_eq!(w.rate_per_day(0.0), hours.filter(|hours| *hours >= RATE_MIN_HOURS).map(|_| 0.0));
        assert_eq!(w.per_day_measured(0.0), hours.filter(|hours| *hours >= PER_DAY_MIN_HOURS).map(|_| 0.0));
        assert_eq!(serde_json::to_value(w).unwrap()["window_hours"], serde_json::json!(hours));
    }
}

#[test]
fn a_null_bucket_never_qualifies_and_zero_measured_totals_do() {
    let trend = QueryTrend { executions: vec![Some(0.0)], time_ms: vec![Some(0.0)] };
    let mut timeline = Timeline {
        starts: vec!["2026-01-01T10:00:00Z".into()],
        end: "2026-01-01T11:00:00Z".into(),
        time_ms: vec![None],
        executions: vec![Some(0.0)],
        ..Default::default()
    };
    assert_eq!(timeline.statement_bucket(&trend, 0), None);
    assert_eq!(timeline.executions[0], Some(0.0));
    timeline.time_ms[0] = Some(0.0);
    assert_eq!(timeline.statement_bucket(&trend, 0), Some((0.0, 0.0)));
    timeline.unknown = Some(vec![true]);
    assert_eq!(timeline.statement_bucket(&trend, 0), None);
}

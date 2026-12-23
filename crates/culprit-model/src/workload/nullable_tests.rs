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
    let trend = QueryTrend { executions: vec![Some(0.0)], time_ms: vec![Some(0.0)], ..Default::default() };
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

#[test]
fn explicit_coverage_only_qualifies_the_buckets_it_describes() {
    let trend = QueryTrend { executions: vec![Some(1.0); 2], time_ms: vec![Some(2.0); 2], ..Default::default() };
    let mut timeline = Timeline {
        starts: vec!["2026-01-01T10:00:00Z".into(), "2026-01-01T11:00:00Z".into()],
        end: "2026-01-01T12:00:00Z".into(),
        time_ms: trend.time_ms.clone(),
        executions: trend.executions.clone(),
        unknown: Some(vec![false]),
        ..Default::default()
    };
    assert_eq!(timeline.statement_bucket(&trend, 0), Some((2.0, 1.0)));
    assert_eq!(timeline.totals(1), Some((2.0, 1.0)));
    assert_eq!(timeline.complete_totals(1), None);
    assert_eq!(timeline.statement_bucket(&trend, 1), None);
    timeline.unknown = None;
    assert_eq!(timeline.statement_bucket(&trend, 1), Some((2.0, 1.0)));
}

#[test]
fn invalid_components_cannot_qualify_a_database_or_statement_bucket() {
    let timeline = Timeline {
        starts: vec!["2026-01-01T10:00:00Z".into()],
        end: "2026-01-01T11:00:00Z".into(),
        time_ms: vec![Some(1.0)],
        executions: vec![Some(1.0)],
        ..Default::default()
    };
    let trend =
        QueryTrend { time_ms: timeline.time_ms.clone(), executions: timeline.executions.clone(), ..Default::default() };
    for invalid in [None, Some(-1.0), Some(f64::NAN), Some(f64::INFINITY)] {
        for (time, runs) in [(invalid, Some(1.0)), (Some(1.0), invalid)] {
            let database = Timeline { time_ms: vec![time], executions: vec![runs], ..timeline.clone() };
            assert_eq!(database.complete_totals(0), None);
            assert_eq!(database.statement_bucket(&trend, 0), None);
            let statement = QueryTrend { time_ms: vec![time], executions: vec![runs], ..Default::default() };
            assert_eq!(timeline.statement_bucket(&statement, 0), None);
        }
    }
}

#[test]
fn a_report_names_the_trend_buckets_that_do_not_account_for_a_statement() {
    let mut workload = workload(Some(4.0));
    let hour = |hour: u32| format!("2026-01-01T{hour}:00:00Z");
    workload.timeline = Some(Timeline {
        starts: (10..14).map(hour).collect(),
        end: hour(14),
        time_ms: vec![Some(5.0); 4],
        executions: vec![Some(5.0); 4],
        unknown: Some(vec![false, true, false, false]),
        ..Default::default()
    });
    let query = |time_ms: [Option<f64>; 4]| {
        serde_json::from_value(serde_json::json!({
            "id": "orders", "text": "SELECT 1", "executions": 4.0, "total_time_ms": 4.0, "mean_time_ms": 1.0,
            "plans": [], "waits": [], "trend": { "time_ms": time_ms, "executions": [1.0, 1.0, 1.0, 1.0] },
        }))
        .unwrap()
    };
    // The second bucket holds a lower bound, the third none of the statement and the fourth more than the database.
    workload.queries = vec![query([Some(1.0), Some(1.0), None, Some(9.0)]), query([Some(1.0); 4])];
    workload.mark_unknown_trend_buckets();
    let marked = |workload: &Workload, i: usize| workload.queries[i].trend.as_ref().unwrap().unknown.clone();
    assert_eq!(marked(&workload, 0), Some(vec![false, true, true, true]));
    workload.timeline.as_mut().unwrap().unknown = None;
    workload.mark_unknown_trend_buckets();
    assert_eq!(marked(&workload, 1), None);
}

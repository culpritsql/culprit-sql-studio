use culprit_check_kit::test_support::profile;
use culprit_model::{
    DatabaseIdentity, MeasurementContext, MeasurementScope, ResetMarker,
    time::{MeasurementPeriod, MeasurementSource},
};

use super::*;

const SCANS: [&str; 3] = ["2026-10-11T10:00:00Z", "2026-10-11T11:00:00Z", "2026-10-11T12:00:00Z"];

/// One scan of running totals. The database always runs other statements too.
fn scan(at: usize, queries: &[(&str, [f64; 2])], first_seen: Option<&str>) -> Counters {
    let database = DatabaseIdentity::server(profile::ID, "orders", "db.invalid", 1000, Some("fixture".into()));
    let other = 1_000.0 * (at + 1) as f64;
    Counters {
        reference: None,
        taken_at: SCANS[at].into(),
        database: "orders".into(),
        total_time_ms: other + queries.iter().map(|(_, [time, _])| time).sum::<f64>(),
        total_executions: other + queries.iter().map(|(_, [_, runs])| runs).sum::<f64>(),
        queries: queries.iter().map(|&(id, counted)| (id.to_owned(), counted)).collect(),
        meta: queries
            .iter()
            .map(|&(id, _)| (id.to_owned(), QueryMeta { first_seen: first_seen.map(Into::into), ..Default::default() }))
            .collect(),
        evictions: None,
        measurement: Some(MeasurementContext {
            database,
            source: MeasurementSource::Named("fixture-workload".into()),
            population: None,
            scope: MeasurementScope::Database,
            period: MeasurementPeriod::Cumulative { observed_at: SCANS[at].into(), hours: None },
            reset: ResetMarker::Unknown,
        }),
    }
}

#[test]
fn the_callers_threshold_is_used_when_it_can_tell_a_change() {
    let chosen = |threshold, min_executions| {
        let options = options(&ChangeRequest { threshold, min_executions, ..Default::default() });
        (options.threshold, options.min_executions)
    };
    let default = CompareOptions::default();
    assert_eq!(chosen(None, None), (default.threshold, default.min_executions));
    assert_eq!(chosen(Some(3.0), Some(1.0)), (3.0, 1.0));
    assert_eq!(chosen(Some(1.0), Some(0.5)), (default.threshold, default.min_executions));
}

/// A statement that joins the list was either too light to be listed before or runs for the first time.
#[test]
fn a_statement_is_new_when_its_source_first_saw_it_in_the_recent_period() {
    let late = |listed_from: usize, first_seen| {
        let history = [0, 1, 2].map(|at| {
            let queries = [("known", [10.0, 10.0]), ("late", [5.0 * at as f64, 5.0 * at as f64])];
            scan(at, if at < listed_from { &queries[..1] } else { &queries }, first_seen)
        });
        let (baseline, recent) = default_scan_periods(&history).unwrap();
        let data = from_scans(&history, &baseline, &recent);
        data.queries.into_iter().find(|query| query.query_id == "late").unwrap()
    };
    let untracked = |listed_from, first_seen| {
        let late = late(listed_from, first_seen);
        assert!(late.baseline.is_none() && late.recent.is_some());
        late.untracked.is_some()
    };
    assert!(untracked(1, None));
    assert!(untracked(1, Some("2026-10-11T09:00:00Z")));
    // Sources report the first run to the second, so just before the scan still belongs to what follows it.
    assert!(!untracked(2, Some("2026-10-11T10:59:59.500Z")));
    // A whole second before, it had already run, and nothing says how much of its total is recent.
    assert!(late(2, Some("2026-10-11T10:59:59Z")).recent.is_none());
    assert!(!untracked(2, Some("2026-10-11T11:30:00Z")));
}

/// Running totals fall only when entries were lost. Half a millisecond less is the same sum added in another order.
#[test]
fn a_step_whose_totals_fell_is_unknown() {
    let kind = |time_ms: f64, runs: f64| {
        let (before, mut after) = (scan(0, &[], None), scan(1, &[], None));
        after.total_time_ms = before.total_time_ms + time_ms;
        after.total_executions = before.total_executions + runs;
        trends::step_kind(&before, &after)
    };
    assert_eq!(kind(0.0, 0.0), StepKind::Growth);
    assert_eq!(kind(-0.5, 0.0), StepKind::Growth);
    assert_eq!(kind(-0.6, 0.0), StepKind::Unknown);
    assert_eq!(kind(1.0, -1.0), StepKind::Unknown);
}

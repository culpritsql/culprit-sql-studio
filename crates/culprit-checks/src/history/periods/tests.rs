use culprit_check_kit::test_support::profile;
use culprit_model::{
    DatabaseIdentity, MeasurementContext, MeasurementScope, ResetMarker,
    changes::{ChangeStatus, compare_queries},
    i18n::ReportText,
    time::{MeasurementPeriod, MeasurementSource},
};

use super::*;

type Changes = culprit_model::changes::Changes<()>;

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

/// Without a current scan, the request says which group of statements is compared.
#[test]
fn a_comparison_without_a_current_scan_keeps_to_the_requested_group() {
    use culprit_model::identity::NativeIdentity;
    let grouped = |group: Option<&str>| {
        [0, 1, 2].map(|at| {
            let mut scan = scan(at, &[("known", [10.0 * at as f64, 10.0 * at as f64])], None);
            scan.measurement.as_mut().unwrap().population = group.map(NativeIdentity::new);
            scan
        })
    };
    let compared = |group: Option<&str>| {
        let history: Vec<_> = grouped(None).into_iter().chain(grouped(Some("7"))).collect();
        let request = ChangeRequest { workload_population: group.map(NativeIdentity::new), ..Default::default() };
        let data = compare_scans(history, None, &request, epoch(SCANS[2]).unwrap()).unwrap();
        (data.unavailable, data.population)
    };
    assert_eq!(compared(None), (None, None));
    assert_eq!(compared(Some("7")), (None, Some(NativeIdentity::new("7"))));
    assert!(compared(Some("8")).0.is_some(), "no scan of this group");
}

/// With too few scans to have a default, the periods fill the time between them, or the last day.
#[test]
fn periods_follow_the_scans_there_are() {
    let now = "2026-10-12T12:00:00Z";
    let ends = |scans: &[usize]| {
        let history = scans.iter().map(|&at| scan(at, &[], None)).collect();
        let data = compare_scans(history, None, &ChangeRequest::default(), epoch(now).unwrap()).unwrap();
        assert!(data.unavailable.is_some());
        data.recent.end
    };
    assert_eq!(ends(&[0, 1]), SCANS[1]);
    assert_eq!(ends(&[1, 1]), now);
    assert_eq!(ends(&[]), now);
}

/// Each period starts and ends at a scan. Between fewer than two of them there is nothing to compare.
#[test]
fn a_period_is_moved_to_its_nearest_scans() {
    let history = [0, 1, 2].map(|at| scan(at, &[("known", [10.0 * at as f64, 10.0 * at as f64])], None));
    let compared = |baseline: [&str; 2], recent: [&str; 2]| {
        let period = |[start, end]: [&str; 2]| Period {
            start: format!("2026-10-11T{start}:00Z"),
            end: format!("2026-10-11T{end}:00Z"),
        };
        let data = from_scans(&history, &period(baseline), &period(recent));
        data.unavailable.is_none().then_some([data.baseline.start, data.recent.start, data.recent.end])
    };
    let whole = Some(SCANS.map(str::to_owned));
    assert_eq!(compared(["10:00", "11:00"], ["11:00", "12:00"]), whole);
    assert_eq!(compared(["08:00", "09:00"], ["09:00", "12:00"]), whole, "both start at the first scan");
    assert_eq!(compared(["11:50", "11:55"], ["11:55", "12:00"]), whole, "both start at the last scan");
    assert_eq!(compared(["10:00", "10:30"], ["10:30", "11:00"]), None);
}

/// The last scan can be long before the end of the period that was asked for.
#[test]
fn scans_say_how_much_of_the_recent_period_they_saw() {
    let history = [0, 1, 2].map(|at| scan(at, &[("known", [10.0 * at as f64, 10.0 * at as f64])], None));
    let seen = |start: &str, end: &str| {
        let baseline = Period { start: SCANS[0].into(), end: start.into() };
        let data = from_scans(&history, &baseline, &Period { start: start.into(), end: end.into() });
        let (coverage, until) = (data.recent_coverage, data.recorded_until.clone());
        let changes: Changes = compare_queries("shop", profile::engine(), None, data, &CompareOptions::default());
        (coverage, until, changes.recent_recorded)
    };
    assert_eq!(seen(SCANS[1], SCANS[2]), (Some(1.0), None, true));
    assert_eq!(seen(SCANS[1], "2026-10-11T15:00:00Z"), (Some(0.25), Some(SCANS[2].into()), false));
    assert_eq!(seen("2026-10-11T13:00:00Z", "2026-10-11T14:00:00Z"), (Some(0.0), Some(SCANS[2].into()), false));
}

/// A period can end between two scans. Then the later one holds the rest, so nothing is missing.
#[test]
fn a_period_that_ends_before_a_later_scan_is_recorded_to_its_end() {
    let hours = [10, 11, 12, 13].map(|hour| {
        let runs = f64::from(hour);
        counters(&format!("2026-10-11T{hour}:00:00Z"), [runs * 100.0, runs], &[("a", runs * 100.0, runs, None)])
    });
    let recorded_until = |scans: &[Counters]| {
        let period = |start: &str, end: &str| Period { start: start.into(), end: end.into() };
        let recent = period("2026-10-11T11:00:00Z", "2026-10-11T12:20:00Z");
        let data = from_scans(scans, &period("2026-10-11T10:00:00Z", &recent.start), &recent);
        assert_eq!((data.recent.end.as_str(), data.recent_coverage), ("2026-10-11T12:00:00Z", Some(0.75)));
        data.recorded_until
    };
    assert_eq!(recorded_until(&hours), None);
    assert_eq!(recorded_until(&hours[..3]).as_deref(), Some("2026-10-11T12:00:00Z"));
}

/// A statement that left the list stopped only if its last run came before the recent period.
#[test]
fn a_statement_that_left_the_list_stopped_when_its_source_says_so() {
    let untracked = |last_seen: &str| {
        let history = [0, 1, 2].map(|at| {
            let queries = [("known", [10.0, 10.0]), ("early", [5.0 * at as f64, 5.0 * at as f64])];
            let mut scan = scan(at, if at == 2 { &queries[..1] } else { &queries }, None);
            if let Some(meta) = scan.meta.get_mut("early") {
                meta.last_seen = Some(last_seen.into());
            }
            scan
        });
        let (baseline, recent) = default_scan_periods(&history).unwrap();
        let data = from_scans(&history, &baseline, &recent);
        data.queries.into_iter().find(|query| query.query_id == "early").unwrap().untracked.is_some()
    };
    assert!(!untracked("2026-10-11T10:59:59Z"));
    assert!(untracked(SCANS[1]), "it was still running when the recent period began");
}

/// A scan of `shop` with these totals and statements, whose counters count since 1 October.
fn counters(at: &str, total: [f64; 2], queries: &[(&str, f64, f64, Option<&str>)]) -> Counters {
    Counters {
        reference: None,
        // What an identified scan of shop's pg_stat_statements at `at` records, counting since Oct 1.
        measurement: Some(MeasurementContext {
            population: None,
            database: DatabaseIdentity::server(profile::ID, "shop", "127.0.0.1", 5432, None),
            source: MeasurementSource::Workload(culprit_model::WorkloadKind::StatementStats),
            scope: MeasurementScope::Database,
            period: MeasurementPeriod::Cumulative { observed_at: at.into(), hours: None },
            reset: ResetMarker::At("2026-10-01T00:00:00Z".into()),
        }),
        taken_at: at.into(),
        database: "shop".into(),
        total_time_ms: total[0],
        total_executions: total[1],
        queries: queries.iter().map(|(id, t, r, _)| (id.to_string(), [*t, *r])).collect(),
        meta: queries
            .iter()
            .map(|(id, _, _, shape)| {
                let meta = QueryMeta {
                    text: format!("SELECT {id}"),
                    shape: shape.map(str::to_string),
                    hot: shape.map(|operator| trends::PlanHotspot { operator: operator.into(), object: None }),
                    ..Default::default()
                };
                (id.to_string(), meta)
            })
            .collect(),
        evictions: None,
    }
}

#[test]
fn totals_that_shrink_without_a_reset_are_a_lower_bound_not_a_restart() {
    // Weeks of totals, then entries evicted between the second and third scans: the totals shrink, the reset time
    // doesn't move. The recent period is what the statements still there grew by, not everything since the reset.
    let history = vec![
        counters("2026-10-11T00:00:00Z", [900_000.0, 50_000.0], &[("a", 100.0, 10.0, None)]),
        counters("2026-10-11T06:00:00Z", [900_300.0, 50_030.0], &[("a", 400.0, 40.0, None)]),
        counters("2026-10-11T12:00:00Z", [5_000.0, 500.0], &[("a", 700.0, 70.0, None)]),
    ];
    let (baseline, recent) = default_scan_periods(&history).unwrap();
    let data = from_scans(&history, &baseline, &recent);
    assert_eq!(data.recent_total.mean_ms, Some(10.0));
    assert!(data.recent_total.executions.is_some_and(|runs| runs < 100.0), "{:?}", data.recent_total);
    assert!(data.notes.iter().any(|n| n.contains("lower bound")), "{:?}", data.notes);
}

#[test]
fn scans_give_the_same_judgement_as_query_store() {
    let history = vec![
        counters(
            "2026-10-11T00:00:00Z",
            [1000.0, 200.0],
            &[("a", 100.0, 100.0, Some("Index Scan on orders")), ("b", 50.0, 50.0, None)],
        ),
        counters(
            "2026-10-11T06:00:00Z",
            [1300.0, 400.0],
            &[("a", 300.0, 200.0, Some("Index Scan on orders")), ("b", 100.0, 100.0, None)],
        ),
        counters(
            "2026-10-11T12:00:00Z",
            [3500.0, 560.0],
            &[("a", 2300.0, 300.0, Some("Seq Scan on orders")), ("c", 40.0, 20.0, None)],
        ),
    ];
    let (baseline, recent) = default_scan_periods(&history).unwrap();
    let data = from_scans(&history, &baseline, &recent);
    assert!((data.baseline_coverage - 1.0).abs() < 1e-9);
    let changes: Changes = compare_queries("shop", profile::engine(), None, data, &CompareOptions::default());
    let a = changes.queries.iter().find(|q| q.query_id == "a").unwrap();
    assert_eq!(a.status, ChangeStatus::Regressed, "2 ms → 20 ms per run");
    let switch = a.plan_switch.as_ref().expect("the captured plan changed");
    assert_eq!(switch.what.as_deref(), Some("Index Scan on orders → Seq Scan on orders"));
    assert_eq!((switch.from.as_str(), switch.to.as_str()), ("1", "2"));
    assert!(a.headline.contains("when the plan Culprit captured for it changed"), "{}", a.headline);
    let shared = |text: &ReportText| text.message().shared(profile::PROFILE.grammar).unwrap().render();
    assert_eq!(shared(switch.what.as_ref().unwrap()), "Index Scan on orders → Seq Scan on orders");
    assert_eq!(shared(&a.headline), a.headline.as_str());
    // b vanished from the heaviest queries: can't tell it stopped. c appeared without a first-seen time, so how much
    // of it ran recently is unknown: it isn't listed rather than guessed.
    let status = |id: &str| changes.queries.iter().find(|q| q.query_id == id).map(|q| q.status);
    assert_eq!(status("b"), Some(ChangeStatus::NotComparable));
    assert_eq!(status("c"), None);
}

#[test]
fn a_statement_the_source_says_started_after_the_baseline_is_new() {
    let mut later =
        counters("2026-10-11T12:00:00Z", [3_000.0, 600.0], &[("a", 300.0, 300.0, None), ("n", 2_640.0, 200.0, None)]);
    later.meta.get_mut("n").unwrap().first_seen = Some("2026-10-11T09:30:00Z".into());
    let history = vec![
        counters("2026-10-11T00:00:00Z", [100.0, 100.0], &[("a", 100.0, 100.0, None)]),
        counters("2026-10-11T06:00:00Z", [200.0, 200.0], &[("a", 200.0, 200.0, None)]),
        later,
    ];
    let (baseline, recent) = default_scan_periods(&history).unwrap();
    let data = from_scans(&history, &baseline, &recent);
    let n = data.queries.iter().find(|q| q.query_id == "n").expect("n ran recently");
    assert_eq!(n.untracked, None, "first seen after the baseline: new, not untracked");
    let changes: Changes = compare_queries("shop", profile::engine(), None, data, &CompareOptions::default());
    let status = changes.queries.iter().find(|q| q.query_id == "n").map(|q| q.status);
    assert_eq!(status, Some(ChangeStatus::New));
}

#[test]
fn empty_earlier_scans_are_not_called_untracked() {
    // Statistics were reset before the first scans: they saw nothing, then a query appeared.
    let mut later = counters("2026-10-11T12:00:00Z", [500.0, 50.0], &[("a", 500.0, 50.0, None)]);
    later.measurement.as_mut().unwrap().reset = ResetMarker::At("2026-10-11T07:00:00Z".into());
    let history = vec![
        counters("2026-10-11T00:00:00Z", [0.0, 0.0], &[]),
        counters("2026-10-11T06:00:00Z", [0.0, 0.0], &[]),
        later,
    ];
    let (baseline, recent) = default_scan_periods(&history).unwrap();
    let data = from_scans(&history, &baseline, &recent);
    let a = data.queries.iter().find(|q| q.query_id == "a").expect("a ran recently");
    let why = a.untracked.as_deref().unwrap_or_default();
    assert!(why.contains("recorded no queries at all"), "{why}");
    assert!(!why.contains("heaviest"), "{why}");
}

// What the periods and their notes say, word for word, as they said it before their words moved into the catalog.
#[test]
fn periods_and_their_notes_say_what_they_said() {
    let now = epoch("2026-10-11T12:00:00Z").unwrap();
    let error = |request: ChangeRequest| {
        let e = resolve(&request, (now - 86_400.0, now)).unwrap_err();
        format!("{} | {}", e.message, e.hint.unwrap_or_default())
    };
    assert_eq!(
        error(ChangeRequest { since: Some("yesterday".into()), ..Default::default() }),
        "`since` isn't a timestamp: yesterday | Use ISO 8601 with a time zone, e.g. 2026-10-11T14:05:00Z"
    );
    assert_eq!(
        error(ChangeRequest { since: Some("2026-10-11T13:00:00Z".into()), ..Default::default() }),
        "The recent period is empty: its start must come before its end | "
    );
    assert_eq!(
        error(ChangeRequest {
            baseline_start: Some("2026-10-11T02:00:00Z".into()),
            baseline_end: Some("2026-10-11T01:00:00Z".into()),
            ..Default::default()
        }),
        "The baseline period is empty: its start must come before its end | "
    );
    let p = Period { start: "2026-10-11T00:00:00Z".into(), end: "2026-10-11T06:00:00Z".into() };
    let few = from_scans(&[counters("2026-10-11T00:00:00Z", [1.0, 1.0], &[])], &p, &p);
    assert_eq!(
        few.notes,
        ["Comparing two periods needs at least three scans of this database; Culprit has 1. Scan again later (each \
          scan marks a point in time)."]
    );
    assert_eq!(few.unavailable.as_deref(), Some(few.notes[0].as_str()));
    let history = vec![
        counters("2026-10-11T00:00:00Z", [900_000.0, 50_000.0], &[("a", 100.0, 10.0, None), ("b", 5.0, 5.0, None)]),
        counters("2026-10-11T06:00:00Z", [900_300.0, 50_030.0], &[("a", 400.0, 40.0, None), ("b", 9.0, 9.0, None)]),
        counters("2026-10-11T12:00:00Z", [5_000.0, 500.0], &[("a", 700.0, 70.0, None), ("c", 40.0, 20.0, None)]),
    ];
    let before = Period { start: "2026-10-10T18:00:00Z".into(), end: "2026-10-11T00:00:00Z".into() };
    let outside = from_scans(&history, &before, &before);
    assert_eq!(outside.notes, ["The scans Culprit has don't fall inside both periods; pick a longer range."]);
    let (baseline, recent) = default_scan_periods(&history).unwrap();
    let data = from_scans(&history, &baseline, &recent);
    assert_eq!(
        data.periods_from_scans.iter().chain(&data.notes).collect::<Vec<_>>(),
        [
            "Periods follow Culprit's scans: 3 scans between Sun 00:00 UTC and Sun 12:00 UTC.",
            "Between some of these scans the source's totals shrank without a reset (entries evicted or plans \
             dropped), so those stretches count only what the statements still tracked grew by: totals there are a \
             lower bound."
        ]
    );
    let untracked = |data: &PeriodData, id: &str| {
        data.queries
            .iter()
            .find(|q| q.query_id == id)
            .and_then(|q| q.untracked.as_ref())
            .map(ToString::to_string)
            .unwrap_or_default()
    };
    assert_eq!(
        untracked(&data, "b"),
        "it's no longer among the heaviest queries Culprit tracks, and the source doesn't say when it last ran"
    );
    let late = vec![
        counters("2026-10-11T00:00:00Z", [100.0, 100.0], &[("a", 100.0, 100.0, None)]),
        counters("2026-10-11T06:00:00Z", [200.0, 200.0], &[("a", 150.0, 150.0, None), ("c", 10.0, 5.0, None)]),
        counters("2026-10-11T12:00:00Z", [300.0, 300.0], &[("a", 200.0, 200.0, None), ("c", 50.0, 25.0, None)]),
    ];
    let (baseline, recent) = default_scan_periods(&late).unwrap();
    assert_eq!(
        untracked(&from_scans(&late, &baseline, &recent), "c"),
        "Culprit's earlier scans didn't track it (it wasn't among the heaviest queries then)"
    );
    let mut reset = counters("2026-10-11T12:00:00Z", [500.0, 50.0], &[("a", 500.0, 50.0, None)]);
    reset.measurement.as_mut().unwrap().reset = ResetMarker::At("2026-10-11T07:00:00Z".into());
    let empty = vec![
        counters("2026-10-11T00:00:00Z", [0.0, 0.0], &[]),
        counters("2026-10-11T06:00:00Z", [0.0, 0.0], &[]),
        reset,
    ];
    let (baseline, recent) = default_scan_periods(&empty).unwrap();
    assert_eq!(
        untracked(&from_scans(&empty, &baseline, &recent), "a"),
        "Culprit's scans before then recorded no queries at all (the statistics were empty, for example just \
         reset), so there is nothing to compare it with"
    );
}

#[test]
fn too_few_scans_say_so() {
    let history = vec![counters("2026-10-11T00:00:00Z", [1.0, 1.0], &[])];
    let p = Period { start: "2026-10-11T00:00:00Z".into(), end: "2026-10-11T06:00:00Z".into() };
    let data = from_scans(&history, &p, &p);
    assert!(data.unavailable.as_deref().is_some_and(|w| w.contains("at least three scans")));
    let changes: Changes = compare_queries("shop", profile::engine(), None, data, &CompareOptions::default());
    assert!(changes.summary.starts_with("Can't compare yet."), "{}", changes.summary);
    assert!(!changes.summary.contains("No queries ran"));
}

#[test]
fn period_history_retains_one_native_population_without_borrowing_neighbor_counters() {
    use culprit_model::identity::NativeIdentity;
    let mut history = Vec::new();
    for (group, hours, values) in
        [("1", [0, 6, 12], [10_000.0, 50_000.0, 100_000.0]), ("7", [1, 7, 13], [100.0, 250.0, 650.0])]
    {
        for (hour, value) in hours.into_iter().zip(values) {
            let mut point = counters(
                &format!("2026-10-11T{hour:02}:00:00Z"),
                [value, value],
                &[("same-query-id", value, value, None)],
            );
            point.measurement.as_mut().unwrap().population = Some(NativeIdentity::new(group));
            history.push(point);
        }
    }
    let (baseline, recent) = default_scan_periods(&history).unwrap();
    let data = from_scans(&history, &baseline, &recent);
    assert_eq!(data.population, Some(NativeIdentity::new("7")));
    assert_eq!(data.baseline_total.executions, Some(150.0));
    assert_eq!(data.recent_total.executions, Some(400.0));
    let changes: Changes = compare_queries("shop", profile::engine(), None, data, &CompareOptions::default());
    assert_eq!(changes.population, Some(NativeIdentity::new("7")));
    assert_eq!(changes.queries.len(), 1);
}

/// The step is the engine's word and the object a name. A value in one of them stays hidden without access.
#[test]
fn a_plans_hottest_step_can_be_shared() {
    let shared = |operator: &str, object: Option<&str>| {
        let label = trends::PlanHotspot { operator: operator.into(), object: object.map(Into::into) }.label();
        (label.to_string(), label.message().shared(profile::PROFILE.grammar).unwrap().render())
    };
    let same = |text: &str| (text.to_owned(), text.to_owned());
    assert_eq!(shared("Seq Scan", Some("orders")), same("Seq Scan on orders"));
    assert_eq!(shared("Sort", None), same("Sort"));
    for (operator, object) in [("Scan of 'lost'", None), ("Seq Scan", Some("of 'lost'"))] {
        let (own, shared) = shared(operator, object);
        assert!(own.contains("lost") && !shared.contains("lost"), "{shared}");
    }
}

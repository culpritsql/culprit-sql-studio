use super::*;
use culprit_check_kit::test_support::{ScanFixture, profile};
use culprit_model::{Counter, DatabaseIdentity, ScanReference, workload::QueryStat};

/// The database every scan here read.
fn shop() -> DatabaseIdentity {
    DatabaseIdentity::server(profile::ID, "shop", "127.0.0.1", 5432, None)
}

fn query(id: &str, time: f64, runs: f64) -> QueryStat {
    let fixture = ScanFixture::healthy()
        .query(id, "SELECT 1", |query| {
            (query.total_time_ms, query.executions, query.mean_time_ms) = (time, runs, time / runs.max(1.0));
        })
        .admit();
    fixture.base().queries()[0].clone()
}

/// Running totals since `reset`, or since nobody knows when.
fn workload(reset: &str, queries: Vec<QueryStat>) -> Workload {
    let fixture = ScanFixture::healthy().workload(|_| {}).admit();
    let mut workload = fixture.base().fields().workload.clone().unwrap();
    workload.source = "pg_stat_statements".into();
    workload.kind = Some(WorkloadKind::StatementStats);
    workload.windowed = false;
    workload.window_start = (!reset.is_empty()).then(|| reset.into());
    (workload.window_end, workload.window_hours) = (None, Some(1.0));
    workload.total_time_ms = queries.iter().map(|q| q.total_time_ms).sum();
    workload.total_executions = queries.iter().map(|q| q.executions).sum();
    workload.query_count = queries.len() as f64;
    workload.queries = queries;
    workload
}

fn reference(at: &str) -> ScanReference {
    ScanReference { id: None, taken_at: at.into(), database: Some(shop()) }
}

fn measurement(w: &Workload, at: &str) -> MeasurementContext {
    MeasurementContext::workload(shop(), w, at, None)
}

/// The totals of a scan of `shop` taken at `at`.
fn captured(w: &Workload, at: &str) -> Counters {
    Counters::capture(w, reference(at), "shop", Some(measurement(w, at)))
}

fn counters(at: &str, reset: &str, queries: &[(&str, f64, f64)]) -> Counters {
    captured(&workload(reset, queries.iter().map(|(id, t, r)| query(id, *t, *r)).collect()), at)
}

/// Replay a scan of `shop` taken at `at`.
fn rebuild(w: &mut Workload, at: &str, history: &[Counters]) {
    WorkloadPreparation::Replay.apply(w, &captured(&w.clone(), at), &history);
}

/// Prepare a new scan of `shop` taken at `at`.
fn last_seen(w: &mut Workload, at: &str, history: &[Counters]) {
    WorkloadPreparation::Scan { previous: None }.apply(w, &captured(&w.clone(), at), &history);
}

/// Prepare a new scan with nothing but the scan before it.
fn infer_window(w: &mut Workload, current: &Counters, previous: Option<(&Workload, &str)>) {
    let previous = previous.map(|(workload, at)| PreviousWindow {
        workload,
        measurement: measurement(workload, at),
        scan: reference(at),
    });
    let history: &[Counters] = &[];
    WorkloadPreparation::Scan { previous: previous.as_ref() }.apply(w, current, &history);
}

#[test]
fn growth_is_bounded_by_the_measured_step_and_a_known_restart() {
    let at = |s: &str| epoch(s).unwrap();
    let (ta, before) = (at("2026-10-10T00:00:00Z"), [5_000.0, 500.0]);
    let step = |after: [f64; 2], first_seen: Option<f64>| entry_step(StepKind::Growth, before, after, ta, first_seen);
    // More runs: the difference, a time a hair under counting as none.
    assert_eq!(step([5_300.0, 530.0], None), Some([300.0, 30.0]));
    assert_eq!(step([4_999.9, 501.0], None), Some([0.0, 1.0]));
    // More runs in less time, or the same runs in another time: a sum that lost a role's entry. Unknown.
    assert_eq!(step([3_000.0, 600.0], None), None);
    assert_eq!(step([4_000.0, 500.0], None), None);
    // Fewer runs: created again since the earlier scan, counting from zero…
    assert_eq!(step([40.0, 4.0], None), Some([40.0, 4.0]));
    assert_eq!(step([40.0, 4.0], Some(at("2026-10-10T03:00:00Z"))), Some([40.0, 4.0]));
    // …unless it has been counting since before it, or entries were evicted and it doesn't say: what's left of a
    // sum, not what ran.
    assert_eq!(step([4_000.0, 450.0], Some(at("2026-09-20T00:00:00Z"))), None);
    assert_eq!(entry_step(StepKind::Unknown, before, [4_000.0, 450.0], ta, None), None);
}

/// A line has at most 120 points. Beyond that, neighbours are folded together.
#[test]
fn a_trend_has_at_most_120_points() {
    let points = |scans: usize| {
        let counted = |hour: usize| Counters {
            reference: None,
            taken_at: String::new(),
            database: "orders".into(),
            total_time_ms: hour as f64,
            total_executions: hour as f64,
            queries: BTreeMap::new(),
            meta: BTreeMap::new(),
            evictions: None,
            measurement: None,
        };
        let at = |hour: usize| hour as f64 * 3_600.0;
        let earlier: Vec<_> = (0..scans).map(counted).collect();
        let earlier: Vec<_> = earlier.iter().enumerate().map(|(hour, scan)| (at(hour), scan)).collect();
        let fixture = ScanFixture::healthy().admit();
        let mut workload = fixture.base().fields().workload.clone().unwrap();
        timeline_from_scans(&mut workload, &counted(scans), at(scans), &earlier);
        workload.timeline.unwrap().starts.len()
    };
    assert_eq!(points(120), 120);
    assert_eq!(points(121), 61);
}

/// An entry with fewer runs started again, or is a sum that lost a part: only the time of its first run tells.
#[test]
fn a_first_run_a_whole_second_before_a_scan_came_before_it() {
    let scan = epoch("2026-10-10T00:00:00Z").unwrap();
    for (first_seen, after) in [(scan - 1.0, false), (scan - 0.999, true), (scan, true), (scan + 60.0, true)] {
        let ran = entry_step(StepKind::Unknown, [5_000.0, 500.0], [40.0, 4.0], scan, Some(first_seen));
        assert_eq!(ran, after.then_some([40.0, 4.0]), "{} s after the scan", first_seen - scan);
    }
}

#[test]
fn differences_between_scans_become_buckets() {
    let reset = "2026-10-01T00:00:00Z";
    let history = vec![
        counters("2026-10-10T00:00:00Z", reset, &[("a", 100.0, 10.0), ("b", 50.0, 5.0)]),
        counters("2026-10-10T06:00:00Z", reset, &[("a", 160.0, 16.0), ("b", 50.0, 5.0)]),
    ];
    let mut w = workload(reset, vec![query("a", 400.0, 20.0), query("b", 80.0, 8.0)]);
    rebuild(&mut w, "2026-10-10T12:00:00Z", &history);
    let t = w.timeline.as_ref().unwrap();
    assert_eq!(t.source, TimelineSource::Scans);
    assert_eq!(t.starts, vec!["2026-10-10T00:00:00Z", "2026-10-10T06:00:00Z"]);
    assert_eq!(t.time_ms, vec![Some(60.0), Some(270.0)]);
    let a = w.queries[0].trend.as_ref().unwrap();
    assert_eq!(a.time_ms, vec![Some(60.0), Some(240.0)]);
    assert_eq!(a.mean_ms(1), Some(60.0), "four runs averaging 60 ms, up from 10 ms");
}

#[test]
fn scan_history_links_only_unique_ids_while_preserving_complete_database_totals() {
    let reset = "2026-10-01T00:00:00Z";
    let at = "2026-10-10T06:00:00Z";
    let history = [counters("2026-10-10T00:00:00Z", reset, &[("Q", 10.0, 1.0), ("q", 20.0, 2.0)])];
    let mut rows = vec![query("Q", 30.0, 3.0), query("Q", 40.0, 4.0), query(" ", 10.0, 1.0), query("q", 50.0, 5.0)];
    for _ in 0..2 {
        let mut current = workload(reset, rows.clone());
        let saved = captured(&current, at).with_query_details(&current, plan_mark);
        assert_eq!((saved.total_time_ms, saved.total_executions), (130.0, 13.0));
        assert_eq!(saved.queries, std::collections::BTreeMap::from([("q".to_string(), [50.0, 5.0])]));
        assert_eq!(saved.meta.keys().map(String::as_str).collect::<Vec<_>>(), ["q"]);
        last_seen(&mut current, at, &history);
        assert_eq!(current.timeline.as_ref().unwrap().time_ms, [Some(100.0)]);
        let linked = current.query("q").unwrap();
        assert_eq!(linked.trend.as_ref().unwrap().time_ms, [Some(30.0)]);
        assert_eq!(linked.last_seen.as_deref(), Some(at));
        for other in current.queries.iter().filter(|query| query.id != "q") {
            assert!(other.trend.is_none() && other.last_seen.is_none());
        }
        rows.reverse();
    }
}

#[test]
fn a_statement_heavy_since_the_scans_gets_a_trend_whatever_its_total() {
    // Forty statements with years of totals, and one the application began sending since the first scan: its
    // total is the smallest, but it is what grew, and the checks judge a recent entry by its trend.
    let reset = "2023-01-01T00:00:00Z";
    let old: Vec<(String, f64, f64)> =
        (0..TREND_QUERIES).map(|i| (format!("old{i}"), 1_000_000.0 + i as f64, 100_000.0)).collect();
    let mut before: Vec<(&str, f64, f64)> = old.iter().map(|(id, t, r)| (id.as_str(), *t, *r)).collect();
    before.push(("new", 10.0, 20.0));
    let history = vec![counters("2026-10-10T00:00:00Z", reset, &before)];
    let mut queries: Vec<QueryStat> = old.iter().map(|(id, t, r)| query(id, *t, *r)).collect();
    queries.push(query("new", 500.0, 1_000.0));
    let mut w = workload(reset, queries);
    rebuild(&mut w, "2026-10-11T00:00:00Z", &history);
    let new = w.queries.iter().find(|q| q.id == "new").unwrap();
    assert_eq!(new.trend.as_ref().unwrap().executions, vec![Some(980.0)]);
}

#[test]
fn a_statistics_reset_counts_from_zero() {
    let history = vec![counters("2026-10-10T00:00:00Z", "2026-10-01T00:00:00Z", &[("a", 1000.0, 100.0)])];
    let mut w = workload("2026-10-10T03:00:00Z", vec![query("a", 30.0, 3.0)]);
    rebuild(&mut w, "2026-10-10T06:00:00Z", &history);
    let t = w.timeline.as_ref().unwrap();
    assert_eq!((t.time_ms[0], t.executions[0]), (Some(30.0), Some(3.0)));
    assert_eq!(w.queries[0].trend.as_ref().unwrap().time_ms, vec![Some(30.0)]);
}

#[test]
fn untracked_queries_are_unknown_and_other_databases_ignored() {
    let reset = "2026-10-01T00:00:00Z";
    let mut other = counters("2026-10-10T00:00:00Z", reset, &[]);
    other.database = "billing".into();
    let history = vec![other.clone(), counters("2026-10-10T01:00:00Z", reset, &[("a", 10.0, 1.0)])];
    let mut w = workload(reset, vec![query("a", 20.0, 2.0), query("b", 5.0, 1.0)]);
    rebuild(&mut w, "2026-10-10T02:00:00Z", &history);
    assert_eq!(w.timeline.as_ref().unwrap().len(), 1);
    assert_eq!(w.queries[1].trend.as_ref().unwrap().time_ms, vec![None]);

    let mut alone = workload(reset, vec![query("a", 20.0, 2.0)]);
    rebuild(&mut alone, "2026-10-10T02:00:00Z", &[other]);
    assert!(alone.timeline.is_none(), "no earlier scan of this database, no trend");
}

#[test]
fn scans_minutes_apart_fold_together() {
    let reset = "2026-10-01T00:00:00Z";
    let history: Vec<Counters> = (0..10)
        .map(|i| counters(&format!("2026-10-10T00:0{i}:00Z"), reset, &[("a", f64::from(i) * 10.0, f64::from(i))]))
        .collect();
    let mut w = workload(reset, vec![query("a", 100.0, 10.0)]);
    rebuild(&mut w, "2026-10-10T00:10:00Z", &history);
    let t = w.timeline.as_ref().unwrap();
    assert_eq!(t.len(), 2, "ten one-minute steps fold into five-minute buckets");
    assert_eq!(t.time_ms.iter().flatten().sum::<f64>(), 100.0);
    assert_eq!(t.unknown, None);
}

#[test]
fn totals_that_shrink_without_a_reset_are_unknown_not_everything_since_the_reset() {
    // Weeks of totals, then pg_stat_statements evicts a heavy entry ("old") between two scans: the totals shrink,
    // but its reset time hasn't moved. The bucket isn't "everything since the reset".
    let reset = "2026-09-01T00:00:00Z";
    let history = vec![
        counters("2026-10-10T00:00:00Z", reset, &[("a", 1_000.0, 100.0), ("old", 900_000.0, 50_000.0)]),
        counters("2026-10-10T06:00:00Z", reset, &[("a", 1_600.0, 160.0), ("old", 905_000.0, 50_300.0)]),
    ];
    let mut w = workload(reset, vec![query("a", 2_000.0, 200.0), query("new", 300.0, 30.0)]);
    w.total_time_ms = 2_300.0 + 400_000.0;
    w.total_executions = 230.0 + 20_000.0;
    rebuild(&mut w, "2026-10-10T12:00:00Z", &history);
    let t = w.timeline.as_ref().unwrap();
    assert_eq!(t.unknown, Some(vec![false, true]));
    // The first step grew as usual; the second holds only what "a" grew by (the new entry's start is unknown).
    assert_eq!(t.time_ms[1], Some(400.0));
    assert!(t.time_ms[1].is_some_and(|ms| ms < 10_000.0), "not weeks of totals in one bucket");
    assert_eq!(w.queries[0].trend.as_ref().unwrap().time_ms, vec![Some(600.0), Some(400.0)]);

    // Evictions counted by the source flag a step even when the totals still grew.
    let mut a = counters("2026-10-10T00:00:00Z", reset, &[("a", 100.0, 10.0)]);
    let mut b = counters("2026-10-10T06:00:00Z", reset, &[("a", 200.0, 20.0)]);
    let original = Counter::new(9_007_199_254_740_992);
    let next = Counter::new(original.get() + 1);
    (a.evictions, b.evictions) = (Some(original), Some(next));
    let saved = serde_json::to_string(&b).unwrap();
    let mut b: Counters = serde_json::from_str(&saved).unwrap();
    assert_eq!(b.evictions, Some(next));
    assert_eq!(step_kind(&a, &b), StepKind::Unknown);
    b.evictions = Some(original);
    assert_eq!(step_kind(&a, &b), StepKind::Growth);
}

#[test]
fn a_summed_time_that_moves_in_its_last_digits_is_not_a_new_entry() {
    // pg_stat_statements per role, summed by the provider: the same entries added in another order come out a hair
    // lower. That statement didn't run, and its whole lifetime isn't put in the bucket.
    let reset = "2026-09-01T00:00:00Z";
    let history =
        vec![counters("2026-10-10T00:00:00Z", reset, &[("q", 110_822.000_000_2, 21_936.0), ("a", 100.0, 10.0)])];
    let mut w = workload(reset, vec![query("q", 110_821.999_999_9, 21_936.0), query("a", 3_198.0, 400.0)]);
    rebuild(&mut w, "2026-10-10T06:00:00Z", &history);
    let t = w.timeline.as_ref().unwrap();
    assert_eq!((t.time_ms[0], t.executions[0]), (Some(3_098.0), Some(390.0)));
    let q = w.queries.iter().find(|q| q.id == "q").unwrap().trend.as_ref().unwrap();
    assert_eq!((q.time_ms[0], q.executions[0]), (Some(0.0), Some(0.0)));

    let ta = epoch("2026-10-10T00:00:00Z").unwrap();
    // Whatever an entry seems to say, a statement doesn't run more than the whole database did.
    let a = counters("2026-10-10T00:00:00Z", reset, &[("q", 900_000.0, 90_000.0), ("b", 100.0, 10.0)]);
    let mut b = counters("2026-10-10T06:00:00Z", reset, &[("q", 800_000.0, 80_000.0), ("b", 200.0, 20.0)]);
    (b.total_time_ms, b.total_executions) = (a.total_time_ms + 3_000.0, a.total_executions + 300.0);
    assert_eq!(step_kind(&a, &b), StepKind::Growth);
    assert_eq!(query_step(StepKind::Growth, ta, &a, &b, "q", None), None);
    assert_eq!(query_step(StepKind::Growth, ta, &a, &b, "b", None), Some([100.0, 10.0]));
}

#[test]
fn last_run_comes_from_the_scans_that_saw_the_count_grow() {
    let reset = "2026-10-01T00:00:00Z";
    let history = vec![
        counters("2026-10-10T00:00:00Z", reset, &[("a", 10.0, 1.0), ("b", 50.0, 5.0), ("c", 9.0, 9.0)]),
        counters("2026-10-10T06:00:00Z", reset, &[("a", 20.0, 2.0), ("b", 50.0, 5.0), ("c", 9.0, 9.0)]),
        counters("2026-10-10T12:00:00Z", reset, &[("a", 20.0, 2.0), ("b", 50.0, 5.0)]),
    ];
    let mut w =
        workload(reset, vec![query("a", 20.0, 2.0), query("b", 60.0, 6.0), query("c", 9.0, 9.0), query("d", 1.0, 1.0)]);
    last_seen(&mut w, "2026-10-10T18:00:00Z", &history);
    let seen = |i: usize| w.queries[i].last_seen.clone();
    // "a" last grew between the 00:00 and 06:00 scans.
    assert_eq!(seen(0).as_deref(), Some("2026-10-10T06:00:00Z"));
    // "b" grew since the last scan.
    assert_eq!(seen(1).as_deref(), Some("2026-10-10T18:00:00Z"));
    // "c" wasn't tracked by the 12:00 scan: it ran since 06:00, unknown when.
    assert_eq!(seen(2), None);
    // "d" was never tracked.
    assert_eq!(seen(3), None);

    // A statistics reset after a scan stops the comparison there: it ran after the reset, by the next scan.
    let history = vec![
        counters("2026-10-10T00:00:00Z", "2026-10-01T00:00:00Z", &[("a", 500.0, 50.0)]),
        counters("2026-10-10T06:00:00Z", "2026-10-10T03:00:00Z", &[("a", 20.0, 2.0)]),
    ];
    let mut w = workload("2026-10-10T03:00:00Z", vec![query("a", 20.0, 2.0)]);
    last_seen(&mut w, "2026-10-10T12:00:00Z", &history);
    assert_eq!(w.queries[0].last_seen.as_deref(), Some("2026-10-10T06:00:00Z"));
}

#[test]
fn an_unknown_window_takes_the_previous_scans_while_the_counters_keep_counting() {
    // PostgreSQL 13 with pg_stat_statements.save on: the provider can't say when the counters started.
    let infer = |w: &Workload, before: &Workload| {
        let mut w = w.clone();
        let current = captured(&w, "2026-10-11T00:00:00Z");
        infer_window(&mut w, &current, Some((before, "2026-10-10T00:00:00Z")));
        w
    };
    let mut unknown = workload("", vec![query("a", 200.0, 20.0)]);
    unknown.window_hours = None;
    assert!(unknown.window_unknown());
    // The scan before had narrowed its own window the same way: a bound, not a reset time.
    let mut before = workload("2026-09-01T00:00:00Z", vec![query("a", 100.0, 10.0)]);
    before.window_hours = Some(39.0 * 24.0);
    before.history_inputs.push(culprit_model::identity::BaselineReference {
        purpose: culprit_model::identity::BaselinePurpose::WindowInference,
        scan: culprit_model::identity::ScanReference::dated("2026-08-31T00:00:00Z"),
        measurement: None,
        redaction_stamps: None,
    });
    let w = infer(&unknown, &before);
    assert_eq!(w.window_start.as_deref(), Some("2026-09-01T00:00:00Z"));
    assert!((w.measurement_hours().unwrap() - 40.0 * 24.0).abs() < 1e-6);
    assert!(w.history_inputs.iter().any(|r| r.purpose == culprit_model::identity::BaselinePurpose::WindowInference
        && r.scan.taken_at == "2026-10-10T00:00:00Z"
        && r.measurement.is_some()));

    // The counters started over after the previous scan: the window is at most the time since it.
    let mut reset = workload("", vec![query("a", 5.0, 1.0)]);
    reset.window_hours = None;
    let reset = infer(&reset, &before);
    assert_eq!(reset.window_start.as_deref(), Some("2026-10-10T00:00:00Z"));
    assert!((reset.window_hours.unwrap() - 24.0).abs() < 1e-6);

    // With two possible peers, neither a reset nor continued counters are proven.
    let mut ambiguous = workload("", vec![query("a", 5.0, 1.0), query("a", 15.0, 12.0)]);
    ambiguous.window_hours = None;
    for _ in 0..2 {
        let current = infer(&ambiguous, &before);
        assert!(current.window_unknown());
        assert!(current.history_inputs.is_empty());
        ambiguous.queries.reverse();
    }

    // An eviction shrinks the totals too, but what stays keeps counting: the same counters.
    let mut evicted_before = before.clone();
    evicted_before.queries.push(query("gone", 10_000.0, 1_000.0));
    evicted_before.total_time_ms += 10_000.0;
    evicted_before.total_executions += 1_000.0;
    let w = infer(&unknown, &evicted_before);
    assert_eq!(w.window_start.as_deref(), Some("2026-09-01T00:00:00Z"));

    // Kept counting from a start the scan before didn't know either: still unknown.
    let mut unknown_before = workload("", vec![query("a", 100.0, 10.0)]);
    unknown_before.window_hours = None;
    assert!(infer(&unknown, &unknown_before).window_unknown());

    // A digest table's totals come and go with its entries: shrinking says nothing of when they started.
    let (mut digests, mut digests_before) = (reset_workload(), unknown_before.clone());
    digests.kind = Some(WorkloadKind::PerformanceSchema);
    digests_before.kind = Some(WorkloadKind::PerformanceSchema);
    assert!(infer(&digests, &digests_before).window_unknown());

    // Scans that don't say which database they read compare with nothing.
    let mut unidentified = reset_workload();
    let current = Counters { measurement: None, ..captured(&unidentified, "2026-10-11T00:00:00Z") };
    infer_window(&mut unidentified, &current, Some((&before, "2026-10-10T00:00:00Z")));
    assert!(unidentified.window_unknown());

    // No earlier scan: still unknown.
    let mut alone = unknown.clone();
    infer_window(&mut alone, &captured(&unknown, "2026-10-11T00:00:00Z"), None);
    assert!(alone.window_unknown());
}

/// A PostgreSQL 13 workload whose totals started over since the scan before.
fn reset_workload() -> Workload {
    let mut w = workload("", vec![query("a", 5.0, 1.0)]);
    w.window_hours = None;
    w
}

// A production reading: "about 2.9K a day" from 15,090 eviction rounds since a reset three years back, while
// Culprit's scans saw 137 rounds in 3.8 days (9.1K entries a day), the baseline being the scan ten minutes before.
// Like a statement's runs, the rate is the scans': the oldest scan a day or more back that the count continues.
#[test]
fn evictions_are_read_against_the_oldest_scan_a_day_back() {
    let reset = "2023-04-17T10:00:21Z";
    // A scan of the same database, counting since `start`, with the context it records.
    let scan = |at: &str, start: &str, evictions: u64| {
        let mut w = workload(start, vec![query("a", 1.0, 1.0)]);
        w.eviction_rounds = Some(Counter::new(evictions));
        captured(&w, at)
    };
    let history = vec![
        scan("2026-10-11T14:31:51Z", reset, 14_953),
        scan("2026-10-13T12:00:00Z", reset, 15_000),
        scan("2026-10-15T08:28:00Z", reset, 15_088),
    ];
    let current = scan("2026-10-15T08:38:38Z", reset, 15_090);
    let mut w = workload(reset, vec![query("a", 1.0, 1.0)]);
    let mut baseline = |history: &[Counters]| WorkloadPreparation::Replay.apply(&mut w, &current, &history);
    let b = baseline(&history).expect("a scan a day back");
    assert_eq!((b.reference.taken_at.as_str(), b.count.get(), b.restarted), ("2026-10-11T14:31:51Z", 14_953, false));
    // Reset since the oldest: the oldest the count continues.
    let mut history = history;
    history[0] = scan("2026-10-11T14:31:51Z", "2022-01-01T00:00:00Z", 14_953);
    assert_eq!(baseline(&history).map(|b| b.reference.taken_at), Some("2026-10-13T12:00:00Z".into()));
    // Only scans under a day back: none (the scan before is the baseline then).
    assert_eq!(baseline(&history[2..]), None);
}

const RESET: &str = "2026-10-01T00:00:00Z";
const MIDNIGHT: &str = "2026-10-10T00:00:00Z";
const MORNING: &str = "2026-10-10T06:00:00Z";

/// Two scans share a series when they counted the same totals of the same database.
#[test]
fn only_totals_of_the_same_database_are_compared() {
    use culprit_model::{MeasurementScope, time::MeasurementPeriod};
    let compared = |change: fn(&mut Counters)| {
        let before = counters(MIDNIGHT, RESET, &[]);
        let mut after = counters(MORNING, RESET, &[]);
        change(&mut after);
        assert_eq!(before.same_series(&after), after.same_series(&before));
        before.same_series(&after)
    };
    assert!(compared(|_| {}));
    assert!(!compared(|after| after.measurement = None));
    assert!(!compared(|after| after.database = "billing".into()));
    assert!(!compared(|after| after.measurement.as_mut().unwrap().scope = MeasurementScope::Server));
    assert!(!compared(|after| {
        after.measurement.as_mut().unwrap().period = MeasurementPeriod::Instant { at: MORNING.into() };
    }));
}

/// A scan's reference is trusted only when it names this very scan.
#[test]
fn totals_refer_to_the_scan_they_came_from() {
    let of = |change: fn(&mut Counters)| {
        let mut scan = counters(MIDNIGHT, RESET, &[]);
        scan.reference.as_mut().unwrap().id = Some("scan-1".into());
        change(&mut scan);
        scan.scan_reference().id.is_some()
    };
    assert!(of(|_| {}));
    assert!(!of(|scan| scan.reference.as_mut().unwrap().taken_at = MORNING.into()));
    assert!(!of(|scan| {
        let elsewhere = DatabaseIdentity::server(profile::ID, "billing", "127.0.0.1", 5432, None);
        scan.reference.as_mut().unwrap().database = Some(elsewhere);
    }));
}

/// A reading within the current second can't show growth, and one from long ago says nothing about now.
#[test]
fn only_earlier_scans_of_the_last_month_are_compared() {
    let used = |at: &str| {
        let current = counters(MORNING, RESET, &[]);
        let history = [counters(at, RESET, &[])];
        let mut window = HistoryWindow::before(MORNING).unwrap();
        window.since = epoch(MIDNIGHT).unwrap();
        comparable_points(&history, &current, window).len()
    };
    assert_eq!(used("2026-10-10T05:59:58Z"), 1);
    assert_eq!(used("2026-10-10T05:59:59Z"), 0);
    assert_eq!(used(MIDNIGHT), 1);
    assert_eq!(used("2026-10-09T23:59:59Z"), 0);
}

/// A statement can't run more than the whole database did, give or take a rounding.
#[test]
fn a_statement_runs_no_more_than_the_database() {
    let ta = epoch(MIDNIGHT).unwrap();
    let ran = |time: f64, runs: f64| {
        let a = counters(MIDNIGHT, RESET, &[("q", 0.0, 0.0)]);
        let mut b = counters(MORNING, RESET, &[("q", time, runs)]);
        (b.total_time_ms, b.total_executions) = (100.0, 10.0);
        query_step(StepKind::Growth, ta, &a, &b, "q", None)
    };
    assert_eq!(ran(100.5, 10.5), Some([100.5, 10.5]));
    assert_eq!(ran(100.6, 10.0), None);
    assert_eq!(ran(100.0, 10.6), None);

    let step = |kind, id: &str, before: &[(&str, f64, f64)], first_seen: Option<f64>| {
        let (a, b) = (counters(MIDNIGHT, RESET, before), counters(MORNING, RESET, &[("q", 90.0, 9.0)]));
        query_step(kind, ta, &a, &b, id, first_seen)
    };
    assert_eq!(step(StepKind::Growth, "gone", &[("gone", 1.0, 1.0)], None), None);
    assert_eq!(step(StepKind::Reset, "q", &[("q", 50.0, 5.0)], None), Some([90.0, 9.0]));
    assert_eq!(step(StepKind::Growth, "q", &[], None), None);
    assert_eq!(step(StepKind::Growth, "q", &[], Some(ta)), Some([90.0, 9.0]));
    assert_eq!(step(StepKind::Growth, "q", &[], Some(ta - 60.0)), None);
}

#[test]
fn half_a_millisecond_of_summed_time_is_no_time() {
    let step = |after: [f64; 2]| entry_step(StepKind::Growth, [100.0, 10.0], after, 0.0, None);
    assert_eq!(step([99.6, 11.0]), Some([0.0, 1.0]));
    assert_eq!(step([99.5, 11.0]), None);
    assert_eq!(step([100.5, 10.0]), Some([0.0, 0.0]));
    assert_eq!(step([100.6, 10.0]), None);
}

/// A chart needs wide enough bars: short steps join until each bar is wide enough, the last one with the bar before.
#[test]
fn short_steps_join_their_neighbours() {
    let merged = |ends: &[f64]| {
        let mut start = 0.0;
        let steps = ends
            .iter()
            .map(|&end| {
                let step =
                    Step { start, end, time_ms: 1.0, executions: 1.0, unknown: false, queries: vec![Some([1.0, 1.0])] };
                start = end;
                step
            })
            .collect();
        merge(steps, 10.0, 1).iter().map(|step| (step.end, step.queries[0].unwrap()[1])).collect::<Vec<_>>()
    };
    assert_eq!(merged(&[10.0, 20.0]), [(10.0, 1.0), (20.0, 1.0)]);
    assert_eq!(merged(&[9.0, 20.0]), [(20.0, 2.0)]);
    assert_eq!(merged(&[10.0, 15.0]), [(10.0, 1.0), (15.0, 1.0)]);
    assert_eq!(merged(&[10.0, 14.0]), [(14.0, 2.0)]);
    assert_eq!(merged(&[4.0]), [(4.0, 1.0)]);

    let known = |first: Option<[f64; 2]>, second: Option<[f64; 2]>| {
        let step =
            |end, queries| Step { start: end - 5.0, end, time_ms: 0.0, executions: 0.0, unknown: false, queries };
        merge(vec![step(5.0, vec![first]), step(10.0, vec![second])], 10.0, 1)[0].queries[0]
    };
    assert_eq!(known(Some([1.0, 2.0]), Some([3.0, 4.0])), Some([4.0, 6.0]));
    assert_eq!(known(None, Some([3.0, 4.0])), None);
    assert_eq!(known(Some([1.0, 2.0]), None), None);
}

/// Totals started over when most of what was counted before counts less now.
#[test]
fn totals_started_over_when_most_statements_count_less() {
    let over = |before: &[(&str, f64, f64)], after: &[(&str, f64, f64)]| {
        let of = |rows: &[(&str, f64, f64)]| workload(RESET, rows.iter().map(|(id, t, r)| query(id, *t, *r)).collect());
        started_over(&of(before), &of(after))
    };
    assert_eq!(over(&[("a", 100.0, 10.0)], &[("a", 99.5, 10.0)]), Some(false), "the same sum in another order");
    assert_eq!(over(&[("a", 100.0, 10.0)], &[("a", 100.0, 10.0)]), Some(false));
    assert_eq!(over(&[("a", 100.0, 10.0)], &[("b", 1.0, 1.0)]), Some(true), "nothing is left");
    assert_eq!(over(&[("a", 60.0, 10.0), ("b", 50.0, 10.0)], &[("a", 1.0, 1.0), ("b", 51.0, 11.0)]), Some(true));
    assert_eq!(over(&[("a", 50.0, 10.0), ("b", 50.0, 10.0)], &[("a", 1.0, 1.0), ("b", 51.0, 11.0)]), Some(false));
    assert_eq!(over(&[("a", 100.0, 10.0), ("a", 5.0, 1.0)], &[("a", 1.0, 1.0)]), None);
}

/// The scans date a statement's last run by when its count last grew.
#[test]
fn the_last_run_is_dated_by_the_scan_that_saw_it() {
    let last = |now: f64, scans: &[&[(&str, f64, f64)]]| {
        let current = counters("2026-10-10T18:00:00Z", RESET, &[("a", now, now)]);
        let at = ["2026-10-10T12:00:00Z", MORNING, MIDNIGHT];
        let scans: Vec<_> = scans.iter().zip(at).map(|(rows, at)| counters(at, RESET, rows)).collect();
        let points: Vec<_> = scans.iter().map(|scan| (epoch(&scan.taken_at).unwrap(), scan)).collect();
        last_ran(&points, &current, "a", now, &mut Default::default()).map(|at| at[11..13].to_owned())
    };
    let hour = |hour: &str| Some(hour.to_owned());
    assert_eq!(last(5.0, &[&[("a", 4.0, 4.0)]]), hour("18"));
    assert_eq!(last(5.0, &[&[("a", 4.6, 4.6)]]), hour("12"), "a rounded count isn't a run");
    assert_eq!(last(5.0, &[&[("a", 4.5, 4.5)]]), hour("12"));
    assert_eq!(last(5.0, &[&[("a", 5.5, 5.5)]]), hour("12"));
    assert_eq!(last(5.0, &[&[("a", 5.6, 5.6)]]), None, "its entry started over");
    assert_eq!(last(5.0, &[&[("a", 5.0, 5.0)], &[("a", 5.0, 5.0)], &[("a", 5.0, 5.0)]]), hour("00"));
    assert_eq!(last(5.0, &[&[("a", 5.0, 5.0)], &[]]), hour("12"));
    assert_eq!(last(5.0, &[&[]]), None);
}

/// The step that takes most of a plan's time names it, and its shape tells two plans apart.
#[test]
fn a_plan_is_marked_by_its_steps_and_their_objects() {
    use culprit_check_kit::test_support::{plan_of, step};
    use culprit_model::plan::NodeKind;
    let mark = |object: Option<&str>, index: Option<&str>| {
        let mut plan = plan_of(profile::ID, step(NodeKind::Scan, 1.0), "app", "orders");
        (plan.root.object, plan.root.index) = (object.map(Into::into), index.map(Into::into));
        let (shape, hot) = plan_mark(&plan);
        (shape, hot.object)
    };
    assert_eq!(mark(Some("[shop].[dbo].[orders]"), None), ("Read(orders)".into(), Some("orders".into())));
    assert_eq!(mark(Some("app.\"orders\""), Some("ix_day")).0, "Read(orders ix_day)");
    assert_eq!(mark(None, Some("ix_day")), ("Read".into(), None));
}

/// A replay keeps the engine's own timeline. One made of scans is made again.
#[test]
fn a_replay_replaces_only_a_timeline_of_scans() {
    let replayed = |source, history: &[Counters]| {
        let mut current = workload(RESET, vec![query("a", 30.0, 3.0)]);
        current.timeline = Some(Timeline {
            source,
            starts: vec![MIDNIGHT.into()],
            end: MORNING.into(),
            time_ms: vec![Some(1.0)],
            executions: vec![Some(1.0)],
            unknown: None,
        });
        current.queries[0].trend =
            Some(QueryTrend { time_ms: vec![Some(1.0)], executions: vec![Some(1.0)], ..Default::default() });
        rebuild(&mut current, "2026-10-10T18:00:00Z", history);
        (current.timeline.unwrap().end, current.queries[0].trend.as_ref().map(|trend| trend.time_ms.len()))
    };
    let history = [counters(MIDNIGHT, RESET, &[("a", 10.0, 1.0)]), counters(MORNING, RESET, &[("a", 20.0, 2.0)])];
    assert_eq!(replayed(TimelineSource::IntervalHistory, &history), (MORNING.into(), Some(1)));
    assert_eq!(replayed(TimelineSource::Scans, &history).0, "2026-10-10T18:00:00Z");
    assert_eq!(replayed(TimelineSource::Scans, &[]), (MORNING.into(), Some(1)), "its scans are gone, so it stays");
}

/// A statement's activity refers to the scans that dated it, beside every other reference.
#[test]
fn a_dated_statement_replaces_only_its_own_references() {
    use culprit_model::identity::{BaselinePurpose, BaselineReference};
    let old = |purpose| BaselineReference {
        purpose,
        scan: ScanReference::dated("2026-10-09T00:00:00Z"),
        measurement: None,
        redaction_stamps: None,
    };
    let mut current = workload(RESET, vec![query("a", 20.0, 2.0)]);
    current.history_inputs = vec![old(BaselinePurpose::QueryActivity), old(BaselinePurpose::WindowInference)];
    last_seen(&mut current, "2026-10-10T18:00:00Z", &[counters(MIDNIGHT, RESET, &[("a", 10.0, 1.0)])]);
    let kept = |purpose| {
        let inputs = current.history_inputs.iter().filter(|input| input.purpose == purpose);
        inputs.map(|input| input.scan.taken_at.as_str()).collect::<Vec<_>>()
    };
    assert_eq!(kept(BaselinePurpose::QueryActivity), [MIDNIGHT]);
    assert_eq!(kept(BaselinePurpose::WindowInference), ["2026-10-09T00:00:00Z"]);
}

/// Two scans of the same second have no known order. Their larger count is the one the next scan grew from.
#[test]
fn scans_of_the_same_second_are_read_together() {
    let last = |runs: f64, scans: [(&str, f64); 2]| {
        let current = counters("2026-10-10T18:00:00Z", MORNING, &[("a", runs, runs)]);
        let scans = scans.map(|(reset, runs)| counters(MORNING, reset, &[("a", runs, runs)]));
        let points: Vec<_> = scans.iter().map(|scan| (epoch(&scan.taken_at).unwrap(), scan)).collect();
        last_ran(&points, &current, "a", runs, &mut Default::default())
    };
    let taken_at = Some("2026-10-10T18:00:00Z".to_owned());
    assert_eq!(last(3.0, [(MORNING, 2.0), (MORNING, 3.0)]).as_deref(), Some(MORNING));
    assert_eq!(last(3.0, [(MORNING, 3.0), (MORNING, 2.0)]).as_deref(), Some(MORNING));
    assert_eq!(last(4.0, [(MORNING, 2.0), (MORNING, 3.0)]), taken_at);
}

/// Only an unknown start is inferred, and only when neither scan's source knows it.
#[test]
fn a_known_start_is_never_replaced() {
    let inferred = |reset: &str, hours: Option<f64>, before: &str| {
        let mut current = workload(reset, vec![query("a", 200.0, 20.0)]);
        current.window_hours = hours;
        let before = workload(before, vec![query("a", 100.0, 10.0)]);
        let captured = captured(&current, MORNING);
        infer_window(&mut current, &captured, Some((&before, MIDNIGHT)));
        (current.window_start, current.window_hours, current.history_inputs.len())
    };
    assert_eq!(inferred(RESET, Some(1.0), RESET), (Some(RESET.into()), Some(1.0), 0));
    assert_eq!(inferred("", None, RESET), (None, None, 0), "the scan before had a reset time, this one lost it");
}

/// Totals shrink when the time falls by more than a rounding, or any run is missing.
#[test]
fn totals_that_shrank_started_over() {
    let restarted = |time: f64, runs: f64| {
        let before = workload(RESET, vec![query("a", 100.0, 10.0)]);
        started_over(&before, &workload(RESET, vec![query("a", time, runs)]))
    };
    assert_eq!(restarted(100.0, 10.0), Some(false));
    assert_eq!(restarted(99.5, 10.0), Some(false));
    assert_eq!(restarted(200.0, 9.0), Some(true));
    assert_eq!(restarted(99.4, 9.0), Some(true));
    assert_eq!(restarted(99.4, 10.0), Some(false), "it lost time, but the statement still counts on");
}

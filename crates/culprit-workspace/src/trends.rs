use culprit_checks::history::trends::{
    Counters, PlanHotspot, StepKind, TREND_QUERIES, WorkloadPreparation, query_step, step_kind,
};
use culprit_core::analysis::history::{Preparation, counters as snapshot_counters};
use culprit_core::{SnapshotDraft as Snapshot, Workload};
use culprit_model::Counter;
use culprit_model::period::epoch;
use culprit_model::{WorkloadKind, time::MeasurementContext, workload::TimelineSource};

#[test]
fn persisted_plan_hotspots_are_worded_when_read() {
    let hotspot = PlanHotspot { operator: "Seq Scan".into(), object: Some("orders".into()) };
    let stored = serde_json::to_string(&hotspot).unwrap();
    assert!(!stored.contains(" on "));
    let restored: PlanHotspot = serde_json::from_str(&stored).unwrap();
    assert_eq!(culprit_model::i18n::scope("en", || restored.label()), "Seq Scan on orders");
    assert_eq!(culprit_model::i18n::scope("fr", || restored.label()), "Seq Scan sur orders");
}

use culprit_core::QueryStat;

fn query(id: &str, time: f64, runs: f64) -> QueryStat {
    let mut q: QueryStat = serde_json::from_value(serde_json::json!({
        "id": id, "query_hash": null, "text": "SELECT 1", "parameters": null, "object_name": null,
        "executions": runs, "total_time_ms": time, "mean_time_ms": time / runs.max(1.0), "max_time_ms": null,
        "stddev_time_ms": null, "cpu_time_ms": null, "rows": null, "logical_reads": null, "physical_reads": null,
        "temporary_work": null, "first_seen": null, "last_seen": null, "plans": [], "plan": null, "waits": []
    }))
    .unwrap();
    q.trend = None;
    q
}

fn workload(reset: &str, queries: Vec<QueryStat>) -> Workload {
    Workload {
        population: None,
        population_catalog: None,
        source_label: None,
        counter_set: None,
        eviction_rounds: None,
        history_inputs: Vec::new(),
        source: "pg_stat_statements".into(),
        kind: Some(culprit_model::WorkloadKind::StatementStats),
        windowed: false,
        window_start: (!reset.is_empty()).then(|| reset.into()),
        window_end: None,
        window_hours: Some(1.0),
        total_time_ms: queries.iter().map(|q| q.total_time_ms).sum(),
        total_cpu_ms: None,
        total_executions: queries.iter().map(|q| q.executions).sum(),
        query_count: queries.len() as f64,
        queries,
        timeline: None,
        untracked_time_ms: None,
        hourly_time_ms: None,
        min_logged_ms: None,
        log: None,
    }
}

/// A scan of `shop` taken at `at` whose workload is `w`; identified, as a provider's scan is, unless `identified`
/// is false.
fn scan_of(w: Workload, at: &str, identified: bool) -> Snapshot {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/postgres-demo.json");
    let mut s = crate::reports::load_snapshot(&path).expect("fixture");
    (s.server.database, s.taken_at, s.workload, s.identity) = ("shop".into(), at.into(), Some(w), None);
    s.settings.clear();
    if identified {
        s.bind_identity(culprit_model::identity::DatabaseIdentity::server(
            culprit_portable_roster::engine_ids::POSTGRES,
            "shop",
            "127.0.0.1",
            5432,
            None,
        ));
    }
    s
}

fn scan(w: Workload, at: &str) -> Snapshot {
    scan_of(w, at, true)
}

fn infer_window(current: &mut Snapshot, previous: Option<&Snapshot>) {
    let history: &[Counters] = &[];
    Preparation::Scan { previous, recorded: vec![] }.prepare_workload(current, &history);
}

fn counters(at: &str, reset: &str, queries: &[(&str, f64, f64)]) -> Counters {
    let w = workload(reset, queries.iter().map(|(id, t, r)| query(id, *t, *r)).collect());
    snapshot_counters(&scan(w, at)).unwrap()
}

/// Replay a scan of `shop` taken at `at`.
fn rebuild(w: &mut Workload, at: &str, history: &[Counters]) {
    let current = snapshot_counters(&scan(w.clone(), at)).unwrap();
    WorkloadPreparation::Replay.apply(w, &current, &history);
}

/// Prepare a new scan of `shop` taken at `at`.
fn last_seen(w: &mut Workload, at: &str, history: &[Counters]) {
    let current = snapshot_counters(&scan(w.clone(), at)).unwrap();
    WorkloadPreparation::Scan { previous: None }.apply(w, &current, &history);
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
        let saved = culprit_core::analysis::history::recorded_counters(&scan(current.clone(), at)).unwrap();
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
        let mut s = scan(w.clone(), "2026-10-11T00:00:00Z");
        infer_window(&mut s, Some(&scan(before.clone(), "2026-10-10T00:00:00Z")));
        s.workload.unwrap()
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
    let mut s = scan_of(reset_workload(), "2026-10-11T00:00:00Z", false);
    infer_window(&mut s, Some(&scan_of(before.clone(), "2026-10-10T00:00:00Z", false)));
    assert!(s.workload.unwrap().window_unknown());

    // No earlier scan: still unknown.
    let mut alone = scan(unknown.clone(), "2026-10-11T00:00:00Z");
    infer_window(&mut alone, None);
    assert!(alone.workload.unwrap().window_unknown());
}

#[test]
fn replay_refreshes_trends_from_the_same_series_without_rewriting_observed_activity() {
    let reset = "2026-10-10T00:00:00Z";
    let at = "2026-10-10T15:00:00Z";
    let first = counters("2026-10-10T01:00:00Z", reset, &[("q", 10.0, 1.0)]);
    let second = counters("2026-10-10T08:00:00Z", reset, &[("q", 20.0, 2.0)]);
    let later = counters("2026-10-10T16:00:00Z", reset, &[("q", 40.0, 4.0)]);
    let mut current = scan(workload(reset, vec![query("q", 30.0, 3.0)]), at);
    let history = [second.clone(), later, first];
    Preparation::Scan { previous: None, recorded: vec![] }.prepare_workload(&mut current, &history.as_slice());
    let captured = serde_json::to_value(&current.workload).unwrap();
    assert_eq!(current.workload.as_ref().unwrap().timeline.as_ref().unwrap().time_ms.len(), 2);

    Preparation::Replay.prepare_workload(&mut current, &history.as_slice());
    assert_eq!(serde_json::to_value(&current.workload).unwrap(), captured);
    let recent = [second];
    Preparation::Replay.prepare_workload(&mut current, &recent.as_slice());
    let refreshed = current.workload.as_ref().unwrap();
    assert_eq!(refreshed.timeline.as_ref().unwrap().time_ms, vec![Some(10.0)]);
    assert_eq!(refreshed.queries[0].trend.as_ref().unwrap().time_ms, vec![Some(10.0)]);
    assert_eq!(refreshed.queries[0].last_seen.as_deref(), Some(at));
    assert_eq!(
        refreshed
            .history_inputs
            .iter()
            .filter(|input| input.purpose == culprit_model::identity::BaselinePurpose::WorkloadTrend)
            .count(),
        1
    );
}

#[test]
fn replay_without_history_keeps_a_captured_scan_timeline_and_its_references() {
    let w = workload("2026-10-10T00:00:00Z", vec![query("q", 300.0, 3.0)]);
    let mut current = scan(w, "2026-10-11T00:00:00Z");
    let before = scan(workload("2026-10-10T00:00:00Z", vec![query("q", 100.0, 1.0)]), "2026-10-10T01:00:00Z");
    let history = [snapshot_counters(&before).expect("fixture counters")];
    Preparation::Scan { previous: Some(&before), recorded: vec![] }.prepare_workload(&mut current, &history.as_slice());
    let prepared = serde_json::to_value(&current.workload).unwrap();
    assert!(prepared["timeline"].is_object());
    Preparation::Replay.prepare_workload(&mut current, &&history[..0]);
    assert_eq!(serde_json::to_value(&current.workload).unwrap(), prepared);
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
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/postgres-demo.json");
    let mut s = crate::reports::load_snapshot(&path).expect("fixture");
    let reset = "2023-04-17T10:00:21Z";
    s.taken_at = "2026-10-15T08:38:38Z".into();
    s.workload.as_mut().unwrap().window_start = Some(reset.into());
    s.workload.as_mut().unwrap().eviction_rounds = Some(Counter::new(15_090));
    // An earlier scan of the same database, counting since `start`, with the context it records.
    let scan = |at: &str, start: &str, evictions: u64| {
        let mut c = counters(at, start, &[("a", 1.0, 1.0)]);
        c.database = s.server.database.clone();
        c.evictions = Some(Counter::new(evictions));
        let mut w = s.workload.clone().unwrap();
        w.window_start = Some(start.into());
        c.measurement = Some(MeasurementContext::workload(s.identity.clone().unwrap(), &w, at, None));
        c
    };
    let history = vec![
        scan("2026-10-11T14:31:51Z", reset, 14_953),
        scan("2026-10-13T12:00:00Z", reset, 15_000),
        scan("2026-10-15T08:28:00Z", reset, 15_088),
    ];
    let current = snapshot_counters(&s).unwrap();
    let mut w = s.workload.clone().unwrap();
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

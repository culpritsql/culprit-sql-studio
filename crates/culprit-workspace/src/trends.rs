use culprit_checks::history::trends::{Counters, PlanHotspot};
use culprit_core::analysis::history::{Preparation, counters as snapshot_counters};
use culprit_core::{SnapshotDraft as Snapshot, Workload};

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
        recorded_totals: None,
        contributors: None,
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

/// A scan of `shop` taken at `at` whose workload is `w`, identified as a provider's scan is.
fn scan(w: Workload, at: &str) -> Snapshot {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/postgres-demo.json");
    let mut s = crate::reports::load_snapshot(&path).expect("fixture");
    (s.server.database, s.taken_at, s.workload, s.identity) = ("shop".into(), at.into(), Some(w), None);
    s.settings.clear();
    s.bind_identity(culprit_model::identity::DatabaseIdentity::server(
        culprit_portable_roster::engine_ids::POSTGRES,
        "shop",
        "127.0.0.1",
        5432,
        None,
    ));
    s
}

fn counters(at: &str, reset: &str, queries: &[(&str, f64, f64)]) -> Counters {
    let w = workload(reset, queries.iter().map(|(id, t, r)| query(id, *t, *r)).collect());
    snapshot_counters(&scan(w, at)).unwrap()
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

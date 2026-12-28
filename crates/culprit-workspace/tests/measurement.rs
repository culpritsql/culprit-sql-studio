//! Context is enforced at the history/analysis seams, including readers of saved data.
use crate::capture_fixtures::mssql_test_ext::{IndexContentionMssqlTestExt, SnapshotMssqlTestExt};
use crate::common::assert_recorded_workload_note;
use culprit_checks::history::trends::{self, Counters};
use culprit_core::analysis::history::{self, Preparation, counters as snapshot_counters};
use culprit_core::{SnapshotDraft as Snapshot, analysis::history::eviction_comparison};
use culprit_model::reports::verification::VerifyStatus;
use culprit_model::{MeasurementScope, changes::Period, identity::DatabaseIdentity, time::MeasurementPeriod};
use culprit_mssql::catalog::index_operations::contention::IndexContention;
use culprit_portable_roster::engine_ids;
use culprit_workspace::reports::SavedHistory;

fn snapshot(host: &str, at: &str, time: f64, runs: f64) -> Snapshot {
    let mut s: Snapshot = serde_json::from_str(include_str!("../../../fixtures/postgres-demo.json")).unwrap();
    s.server.database = "shop".into();
    s.server.started_at = Some("2026-10-01T00:00:00Z".into());
    s.taken_at = at.into();
    s.id = at.replace(['-', ':'], "");
    let w = s.workload.as_mut().unwrap();
    w.window_start = Some("2026-10-01T00:00:00Z".into());
    w.window_end = Some(at.into());
    w.window_hours = Some(
        (culprit_model::format::epoch_seconds(at).unwrap()
            - culprit_model::format::epoch_seconds(w.window_start.as_deref().unwrap()).unwrap())
            / 3600.0,
    );
    w.timeline = None;
    w.queries.truncate(1);
    let q = &mut w.queries[0];
    q.executions = runs;
    q.total_time_ms = time;
    q.mean_time_ms = time / runs;
    q.trend = None;
    q.last_seen = None;
    q.first_seen = Some("2026-10-01T00:00:00Z".into());
    w.total_time_ms = time;
    w.total_executions = runs;
    s.bind_identity(DatabaseIdentity::server(engine_ids::POSTGRES, "shop", host, 5432, None));
    s
}
fn build(s: &mut Snapshot, history: &[Counters]) {
    Preparation::Scan { previous: None, recorded: vec![] }.prepare_workload(s, &history);
}

fn bind_index_endpoint(scan: &mut Snapshot, host: &str) {
    scan.bind_identity(DatabaseIdentity::server(engine_ids::MSSQL, &scan.server.database, host, 1433, None));
}

fn index_snapshot(host: &str, at: &str) -> Snapshot {
    let mut scan: Snapshot = serde_json::from_str(include_str!("../../../fixtures/mssql-demo.json")).unwrap();
    scan.taken_at = at.into();
    scan.id = at.replace(['-', ':'], "");
    scan.indexes.truncate(1);
    scan.indexes[0].native = Some(native_contention().into_native());
    bind_index_endpoint(&mut scan, host);
    scan
}

fn native_contention() -> IndexContention {
    use culprit_model::identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind};
    IndexContention {
        source_owner: Some(SharedResourceIdentity {
            engine: engine_ids::MSSQL,
            kind: SharedResourceKind::Node,
            namespace: NativeIdentity::new("controlled-native-cluster"),
            native: NativeIdentity::new("controlled-native-member"),
        }),
        reset: culprit_model::time::ResetMarker::Generation("controlled-native-index-generation".into()),
        ..Default::default()
    }
}

#[test]
fn cumulative_history_never_blends_same_named_databases_on_different_endpoints() {
    let old = snapshot("first.example", "2026-10-10T00:00:00Z", 100.0, 10.0);
    let history = vec![snapshot_counters(&old).unwrap()];
    let mut current = snapshot("second.example", "2026-10-11T00:00:00Z", 200.0, 20.0);
    build(&mut current, &history);
    assert!(current.workload.as_ref().unwrap().timeline.is_none());
    let mut same = snapshot("first.example", "2026-10-11T00:00:00Z", 200.0, 20.0);
    build(&mut same, &history);
    let timeline = same.workload.as_ref().unwrap().timeline.as_ref().unwrap();
    assert_eq!(timeline.time_ms.iter().flatten().sum::<f64>(), 100.0);
}

#[test]
fn saved_counter_context_round_trips_and_counters_without_one_join_no_series() {
    let old = snapshot("first.example", "2026-10-10T00:00:00Z", 100.0, 10.0);
    let counters = snapshot_counters(&old).unwrap();
    let saved = serde_json::to_string(&counters).unwrap();
    let loaded: Counters = serde_json::from_str(&saved).unwrap();
    assert_eq!(loaded.measurement, counters.measurement);
    // A counters file that doesn't state the context (another version's) isn't read.
    let mut older = serde_json::to_value(&counters).unwrap();
    older.as_object_mut().unwrap().remove("measurement");
    assert!(serde_json::from_value::<Counters>(older).is_err());
    // An unidentified scan's counters carry no context: nothing is filled in for them.
    let mut contextless = serde_json::to_value(&counters).unwrap();
    contextless["measurement"] = serde_json::Value::Null;
    let contextless: Counters = serde_json::from_value(contextless).unwrap();
    assert!(contextless.measurement.is_none());
    assert!(!loaded.same_series(&contextless));
    let mut current = snapshot("first.example", "2026-10-11T00:00:00Z", 200.0, 20.0);
    build(&mut current, &[contextless]);
    assert!(current.workload.as_ref().unwrap().timeline.is_none());
}

#[test]
fn another_endpoints_counters_cannot_make_a_query_look_stopped() {
    let old = snapshot("first.example", "2026-10-07T00:00:00Z", 100.0, 10.0);
    let history = vec![snapshot_counters(&old).unwrap()];
    let mut current = snapshot("second.example", "2026-10-11T00:00:00Z", 100.0, 10.0);
    build(&mut current, &history);
    assert!(current.workload.as_ref().unwrap().queries[0].last_seen.is_none());
    let mut same = snapshot("first.example", "2026-10-11T00:00:00Z", 100.0, 10.0);
    build(&mut same, &history);
    assert_eq!(same.workload.as_ref().unwrap().queries[0].last_seen.as_deref(), Some("2026-10-07T00:00:00Z"));
}

#[test]
fn invalid_scope_cannot_enter_database_findings_or_cumulative_trends() {
    let roster = culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES]).unwrap();
    let engine = roster.require(&engine_ids::POSTGRES).unwrap();
    let old = snapshot("first.example", "2026-10-10T00:00:00Z", 100.0, 10.0);
    let mut current = snapshot("first.example", "2026-10-11T00:00:00Z", 1_000_000.0, 1_000.0);
    // Counters kept per node, some of which can't say when they started counting: not this database's alone.
    current.workload.as_mut().unwrap().counter_set = Some(culprit_model::workload::CounterSet {
        scope: culprit_model::workload::CounterScope::Node,
        members: [("node-a".to_string(), None)].into(),
        complete: true,
    });
    assert_eq!(current.workload_measurement().unwrap().scope, MeasurementScope::Unknown);
    build(&mut current, &[snapshot_counters(&old).unwrap()]);
    assert!(current.workload.as_ref().unwrap().timeline.is_none());
    let report = culprit_core::analysis::analyze_admitted(current, &[], &roster, engine).unwrap();
    assert!(report.snapshot.workload.is_none());
    assert!(report.findings.iter().all(|f| f.queries.is_empty()));
    assert!(report.snapshot.notes.iter().any(|n| n.message.text().contains("does not isolate this database")));
    assert_recorded_workload_note(
        &report.snapshot.notes,
        culprit_model::message!("pipeline.note.workload_not_isolated"),
    );
}

#[test]
fn a_mismatched_database_leaves_a_translatable_workload_explanation() {
    let roster = culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES]).unwrap();
    let engine = roster.require(&engine_ids::POSTGRES).unwrap();
    let mut current = snapshot("first.example", "2026-10-11T00:00:00Z", 200.0, 20.0);
    current.bind_identity(DatabaseIdentity::server(engine_ids::POSTGRES, "other", "first.example", 5432, None));
    assert_eq!(current.workload_measurement().unwrap().scope, MeasurementScope::Database);
    // Admission refuses this inconsistent identity before preparation. Exercise the portable check directly.
    let decision = culprit_checks::pipeline::evaluate_measurement_context(
        current.identified_measurement(),
        current.identity_names_this_database(),
    );
    let culprit_checks::pipeline::MeasurementDecision::DropWorkload(note) = decision else {
        panic!("measurements from another database must be excluded")
    };
    assert_recorded_workload_note(&[note], culprit_model::message!("pipeline.note.workload_of_another_database"));
    let error = culprit_core::analysis::analyze_admitted(current, &[], &roster, engine).unwrap_err();
    assert_eq!(error.code, culprit_model::ErrorCode::InvalidInput);
}

#[test]
fn every_counter_baseline_checks_database_identity_itself() {
    let mut old = snapshot("first.example", "2026-10-10T00:00:00Z", 100.0, 10.0);
    old.workload.as_mut().unwrap().eviction_rounds = Some(culprit_model::Counter::new(2));
    let mut same = snapshot("first.example", "2026-10-11T00:00:00Z", 200.0, 20.0);
    same.workload.as_mut().unwrap().eviction_rounds = Some(culprit_model::Counter::new(4));
    assert!(eviction_comparison(&old, &same).is_some());
    same.bind_identity(DatabaseIdentity::server(engine_ids::POSTGRES, "shop", "second.example", 5432, None));
    assert!(eviction_comparison(&old, &same).is_none());
    assert!(!old.same_database(&same));

    let old = index_snapshot("first.example", "2026-10-10T00:00:00Z");
    let mut same = index_snapshot("first.example", "2026-10-11T00:00:00Z");
    let matched = same.index_baselines_from(&old);
    assert!(matched.escalations.is_some());
    assert!(matched.contention.is_some());
    bind_index_endpoint(&mut same, "second.example");
    let different = same.index_baselines_from(&old);
    assert!(different.escalations.is_none());
    assert!(different.contention.is_none());
    assert!(!old.same_database(&same));
}

#[test]
fn verification_and_digest_do_not_call_another_database_a_fix() {
    let roster = culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES]).unwrap();
    let engine = roster.require(&engine_ids::POSTGRES).unwrap();
    let before = culprit_core::analysis::analyze_admitted(
        snapshot("first.example", "2026-10-10T00:00:00Z", 1_000_000.0, 1_000.0),
        &[],
        &roster,
        engine,
    )
    .unwrap();
    let mut after = culprit_core::analysis::analyze_admitted(
        snapshot("second.example", "2026-10-11T00:00:00Z", 1_000_000.0, 1_000.0),
        &[],
        &roster,
        engine,
    )
    .unwrap();
    assert!(!before.findings.is_empty());
    after.findings.clear();
    let verification = culprit_core::compare_reports(
        &before,
        &after,
        &before.findings.iter().map(|f| f.id.to_string()).collect::<Vec<_>>(),
    );
    assert!(verification.findings.iter().all(|f| f.status == VerifyStatus::Unknown));
    assert!(verification.new_findings.is_empty());
    let before = culprit_core::ResolvedReport::resolve(&before, &roster).unwrap();
    let after = culprit_core::ResolvedReport::resolve(&after, &roster).unwrap();
    let baseline = culprit_core::analysis::digest_in(&before, None, 5, 5).unwrap();
    let digest = culprit_core::analysis::digest_since_in(&after, &baseline, 5, 5).unwrap();
    assert!(digest.since.is_none());
    assert!(culprit_core::analysis::digest_in(&after, Some(&before), 5, 5).unwrap().since.is_none());
}

#[test]
fn different_selected_windows_do_not_verify_query_findings_as_fixed() {
    let roster = culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES]).unwrap();
    let engine = roster.require(&engine_ids::POSTGRES).unwrap();
    let before = culprit_core::analysis::analyze_admitted(
        snapshot("first.example", "2026-10-10T00:00:00Z", 1_000_000.0, 1_000.0),
        &[],
        &roster,
        engine,
    )
    .unwrap();
    let query = before.findings.iter().find(|f| !f.queries.is_empty()).expect("planted query finding");
    let mut after = before.clone();
    after.findings.clear();
    let w = after.snapshot.workload.as_mut().unwrap();
    (w.windowed, w.window_hours) = (true, Some(1.0));
    (w.window_start, w.window_end) = (Some("2026-10-10T23:00:00Z".into()), Some("2026-10-11T00:00:00Z".into()));
    assert!(matches!(
        after.snapshot.workload_measurement().unwrap().period,
        MeasurementPeriod::Window { span: Some(Period { .. }), hours: Some(1.0), .. }
    ));
    let verification = culprit_core::compare_reports(&before, &after, &[query.id.to_string()]);
    assert_eq!(verification.findings[0].status, VerifyStatus::Unknown);
}

#[test]
fn source_and_period_changes_never_enter_counter_deltas_or_stopped_query_inference() {
    use culprit_model::WorkloadKind;
    let old = snapshot("db.example", "2026-10-10T00:00:00Z", 100.0, 10.0);
    let previous = snapshot_counters(&old).unwrap();
    for source in [WorkloadKind::PlanCache, WorkloadKind::PerformanceSchema] {
        let mut current = snapshot("db.example", "2026-10-11T00:00:00Z", 100.0, 10.0);
        current.workload.as_mut().unwrap().kind = Some(source);
        build(&mut current, std::slice::from_ref(&previous));
        let w = current.workload.as_ref().unwrap();
        assert!(w.timeline.is_none());
        assert!(w.queries[0].last_seen.is_none());
    }
    let mut current = old.clone();
    current.workload.as_mut().unwrap().windowed = true;
    assert!(snapshot_counters(&current).is_none());
}

#[test]
fn cache_entry_ages_never_establish_source_resets() {
    use culprit_model::WorkloadKind;
    let mut old = snapshot("db.example", "2026-10-10T00:00:00Z", 100.0, 10.0);
    let mut current = snapshot("db.example", "2026-10-11T00:00:00Z", 100.0, 10.0);
    for s in [&mut old, &mut current] {
        let w = s.workload.as_mut().unwrap();
        w.kind = Some(WorkloadKind::PlanCache);
        w.window_end = Some("2026-10-09T00:00:00Z".into());
    }
    // The oldest entry changed between scans, but the tracked entry's count did not change.
    current.workload.as_mut().unwrap().window_start = Some("2026-10-10T12:00:00Z".into());
    let before = snapshot_counters(&old).unwrap();
    let after = snapshot_counters(&current).unwrap();
    assert_eq!(trends::step_kind(&before, &after), trends::StepKind::Growth);
    build(&mut current, &[before]);
    assert_eq!(current.workload.as_ref().unwrap().queries[0].last_seen.as_deref(), Some(old.taken_at.as_str()));
}

#[test]
fn every_selected_window_retains_actual_source_coverage() {
    use culprit_model::{WorkloadKind, snapshot_options::SnapshotOptions, time::MeasurementContext};
    let mut s = snapshot("db.example", "2026-10-11T00:00:00Z", 100.0, 10.0);
    for hours in [1, 6, 24, 7 * 24, 30 * 24] {
        let options = SnapshotOptions::default().with_window_minutes(hours * 60).unwrap();
        let identity = s.database_identity();
        let w = s.workload.as_mut().unwrap();
        w.kind = Some(WorkloadKind::IntervalHistory);
        w.windowed = true;
        w.window_hours = Some(0.5);
        w.window_start = Some("2026-10-10T23:30:00Z".into());
        w.window_end = Some("2026-10-11T00:00:00Z".into());
        let context = MeasurementContext::workload(identity, w, &s.taken_at, Some(options.window_in_minutes()));
        assert_eq!(context.period.hours(), Some(0.5), "requested duration never invents source history");
        assert!(
            matches!(context.period, MeasurementPeriod::Window { requested_minutes: Some(m), .. } if m == hours * 60)
        );
    }
}

#[test]
fn persisted_growth_and_reread_baselines_skip_another_endpoint() {
    let old = snapshot("first.example", "2026-10-09T00:00:00Z", 100.0, 10.0);
    let current = snapshot("second.example", "2026-10-11T00:00:00Z", 200.0, 20.0);
    let rebased = reread_on_original_endpoint(old, current);
    assert!(rebased.native.is_none());

    let old = index_snapshot("first.example", "2026-10-09T00:00:00Z");
    let current = index_snapshot("second.example", "2026-10-11T00:00:00Z");
    let rebased = reread_on_original_endpoint(old, current);
    assert!(rebased.mssql().unwrap().contention_before.is_some());
    assert!(rebased.mssql().unwrap().escalations_before.is_some());
}

fn reread_on_original_endpoint(old: Snapshot, mut current: Snapshot) -> Snapshot {
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&old.server.engine)).unwrap();
    let engine = roster.require(&old.server.engine).unwrap();
    let originally_read = old.identity.clone().unwrap();
    let dir = std::env::temp_dir().join(format!("culprit-measurement-baselines-{}", std::process::id()));
    culprit_workspace::reports::save(
        &dir,
        &culprit_core::analysis::analyze_admitted(old, &[], &roster, engine).unwrap(),
    )
    .unwrap();
    assert!(history::growth_baseline(&SavedHistory::new(&dir, &roster), &current).is_none());
    culprit_workspace::reports::rebase_on_scans_for_roster(&dir, &mut current, &roster).unwrap();
    assert!(current.mssql().is_none_or(|facts| facts.contention_before.is_none()));
    assert!(current.mssql().is_none_or(|facts| facts.escalations_before.is_none()));
    current.bind_identity(originally_read);
    assert!(history::growth_baseline(&SavedHistory::new(&dir, &roster), &current).is_some());
    culprit_workspace::reports::rebase_on_scans_for_roster(&dir, &mut current, &roster).unwrap();
    std::fs::remove_dir_all(dir).unwrap();
    current
}

#[test]
fn public_comparisons_reject_a_scan_whose_identity_names_another_database() {
    let roster = culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES]).unwrap();
    let engine = roster.require(&engine_ids::POSTGRES).unwrap();
    let before = snapshot("db.example", "2026-10-10T00:00:00Z", 100.0, 10.0);
    let mut after = snapshot("db.example", "2026-10-11T00:00:00Z", 200.0, 20.0);
    after.server.database = "orders".into();
    assert!(!before.report_comparison(&after).allows_comparison());
    assert!(snapshot_counters(&after).is_none());
    assert_eq!(
        culprit_core::ResolvedSnapshot::resolve(&after, &roster).err(),
        Some(culprit_model::EngineRefusal::InvalidSource)
    );
    let report = culprit_core::analysis::analyze_admitted(before, &[], &roster, engine).unwrap();
    let report = culprit_core::ResolvedReport::resolve(&report, &roster).unwrap();
    let digest = culprit_core::analysis::digest_in(&report, None, 5, 5).unwrap();
    assert!(!after.digest_comparison(&digest).allows_comparison());
}

#[test]
fn typed_count_baselines_distinguish_resets_from_unexplained_shrinking_counters() {
    use culprit_model::time::ResetMarker;
    use culprit_model::{Counter, ScanReference, resources::CountBaseline};
    let before = snapshot("db.example", "2026-10-10T00:00:00Z", 100.0, 10.0).workload_measurement().unwrap();
    let mut after = snapshot("db.example", "2026-10-11T00:00:00Z", 200.0, 20.0).workload_measurement().unwrap();
    let reference =
        ScanReference { taken_at: "2026-10-10T00:00:00Z".into(), database: Some(before.database.clone()), id: None };
    let compare = |now, later: &culprit_model::MeasurementContext| {
        CountBaseline::in_context(reference.clone(), Counter::new(10), Counter::new(now), &before, later)
    };
    assert!(compare(5, &after).is_none());
    after.reset = ResetMarker::At("2026-10-10T12:00:00Z".into());
    let reset = compare(5, &after).unwrap();
    assert!(reset.restarted);
    assert_eq!(reset.count.get(), 10);
    assert!(reset.continued_delta(Counter::new(5), &after).is_none());
    after.scope = MeasurementScope::Server;
    assert!(compare(20, &after).is_none());
}

use crate::capture_fixtures::mssql_test_ext::{IndexContentionMssqlTestExt, SnapshotMssqlTestExt};
use culprit_portable_roster::engine_ids;
use std::{path::PathBuf, sync::Arc};

use async_trait::async_trait;
use culprit_core::analysis::history::{Preparation, counters};
use culprit_core::{
    LiveState, SnapshotDraft as Snapshot, analysis::history::eviction_comparison, signals::size_baseline,
};
use culprit_model::resources::{OperationalCounter, OperationalCounterKind};
use culprit_model::{
    AuthKind, ComponentVersion,
    analysis_provenance::{AnalysisOrigin, CollectionProvenance},
    catalog::Setting,
    error::{Error, Result},
    identity::{BaselinePurpose, DatabaseIdentity},
    interactive::{ExplainMode, ResultSet},
    resources::FileScope,
    snapshot_options::SnapshotOptions,
};
use culprit_mssql::catalog::index_operations::contention::IndexContention;
use culprit_portable_roster::BuiltinPlan as Plan;
use culprit_workspace::{NewConnection, Provider, ProviderReads, Workspace, reading, reports};

fn snapshot() -> Snapshot {
    serde_json::from_str(include_str!("../../../fixtures/mssql-demo.json")).unwrap()
}

fn home(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("culprit-provenance-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

#[test]
fn saved_readers_replay_original_input_and_keep_collection_without_rewriting_the_file() {
    let home = home("readers");
    let roster = Arc::new(culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL]).unwrap());
    let engine = roster.require(&engine_ids::MSSQL).unwrap();
    let ws = Workspace::open_in(&home, roster.clone());
    let collected = snapshot();
    let expected_tables = collected.tables.len();
    let mut report = culprit_core::analysis::analyze_admitted(collected.clone(), &[], &roster, engine).unwrap();
    report.evidence.as_mut().unwrap().collected = Some(Box::new(collected.clone()));
    let provenance = &mut report.provenance;
    provenance.collection = Some(CollectionProvenance {
        collector: ComponentVersion::package("example-collector", "1", None),
        started_at: collected.taken_at.clone(),
        completed_at: None,
    });
    provenance.analyzer = ComponentVersion::package("older-analyzer", "0.1", None);
    // Simulate preparation in a previous build that discarded useful evidence from its rendered picture.
    report.snapshot.tables.clear();
    report.snapshot.workload = None;
    report.summary.workload_assessment = None;
    let dir = ws.paths().reports_dir(&collected.connection);
    reports::save(&dir, &report).unwrap();
    let path = dir.join(format!("{}.json", collected.id));
    let persisted = std::fs::read(&path).unwrap();
    let loaded = ws.reports().analyze_file(&path).unwrap();
    assert_eq!(loaded.snapshot.tables.len(), expected_tables);
    assert!(loaded.snapshot.workload.is_some());
    assert_eq!(loaded.provenance.origin, AnalysisOrigin::RetainedInput);
    assert_eq!(loaded.provenance.previous_analyzer.as_ref().unwrap().component, "older-analyzer");
    assert_eq!(
        serde_json::to_value(loaded.evidence.as_ref().unwrap().collected.as_ref().unwrap()).unwrap(),
        serde_json::to_value(&collected).unwrap()
    );
    assert_eq!(
        ws.reports().latest(&collected.connection, Default::default()).unwrap().unwrap().snapshot.tables.len(),
        expected_tables
    );
    assert_eq!(reading::open_in(&path, ws.roster()).unwrap().snapshot.tables.len(), expected_tables);
    let fresh = culprit_core::analysis::analyze_admitted(collected, &[], &roster, engine).unwrap();
    let admitted = culprit_workspace::resolve_report(&fresh, &roster).unwrap();
    let expected = culprit_workspace::index_advice_in(&admitted);
    assert_eq!(
        serde_json::to_value(ws.reports().index_advice_for_report(report).unwrap()).unwrap(),
        serde_json::to_value(expected).unwrap()
    );
    assert_eq!(std::fs::read(&path).unwrap(), persisted, "rereading never replaces collected evidence on disk");
    std::fs::remove_dir_all(home).unwrap();
}

#[test]
fn snapshot_consumers_skip_replay_metadata_and_replay_skips_obsolete_views() {
    let home = home("focused-readers");
    let roster = Arc::new(culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL]).unwrap());
    let engine = roster.require(&engine_ids::MSSQL).unwrap();
    let ws = Workspace::open_in(&home, roster.clone());
    let snapshot = snapshot();
    let table_count = snapshot.tables.len();
    let mut report = culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, engine).unwrap();
    report.snapshot.tables.truncate(1);
    let name = &report.snapshot.connection;
    let dir = ws.paths().reports_dir(name);
    reports::save(&dir, &report).unwrap();
    let path = dir.join(format!("{}.json", report.snapshot.id));
    let mut value: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    value["findings"] = serde_json::json!("obsolete findings");
    value["summary"] = serde_json::json!({"obsolete": "summary"});
    std::fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
    assert!(reports::load(&path).is_err());
    let replayed = ws.reports().latest(name, Default::default()).unwrap().unwrap();
    assert_eq!(replayed.snapshot.tables.len(), table_count);
    assert_eq!(replayed.provenance.origin, AnalysisOrigin::RetainedInput);

    value["_culprit_store"]["input"] = serde_json::json!("invalid retained difference");
    std::fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
    assert!(ws.reports().latest(name, Default::default()).is_err());
    let prepared = ws.reports().latest_snapshot(name).unwrap().unwrap();
    assert_eq!(prepared.tables.len(), 1);
    assert_eq!(prepared.id, report.snapshot.id);
    std::fs::remove_dir_all(home).unwrap();
}

#[test]
fn repeated_replay_is_stable_and_does_not_nest_or_accumulate_evidence() {
    let home = home("stable");
    let roster = Arc::new(culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL]).unwrap());
    let engine = roster.require(&engine_ids::MSSQL).unwrap();
    let ws = Workspace::open_in(&home, roster.clone());
    let path = home.join("report.json");
    std::fs::create_dir_all(&home).unwrap();
    let mut report = culprit_core::analysis::analyze_admitted(snapshot(), &[], &roster, engine).unwrap();
    report.provenance.analyzer = ComponentVersion::package("older-analyzer", "0.1", None);
    std::fs::write(&path, serde_json::to_vec(&report).unwrap()).unwrap();
    let first = ws.reports().analyze_file(&path).unwrap();
    std::fs::write(&path, serde_json::to_vec(&first).unwrap()).unwrap();
    let second = ws.reports().analyze_file(&path).unwrap();
    assert_eq!(serde_json::to_value(&first).unwrap(), serde_json::to_value(&second).unwrap());
    assert!(serde_json::to_value(&second.evidence.as_ref().unwrap().input).unwrap().get("evidence").is_none());
    std::fs::remove_dir_all(home).unwrap();
}

#[test]
fn prepared_reports_require_provenance_while_raw_snapshots_start_a_new_analysis() {
    let home = home("prepared");
    let roster = Arc::new(culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL]).unwrap());
    let engine = roster.require(&engine_ids::MSSQL).unwrap();
    let ws = Workspace::create_in(
        home.join("workspace"),
        roster.clone(),
        std::sync::Arc::new(culprit_workspace::secrets::Memory::default()),
    )
    .unwrap();
    std::fs::create_dir_all(&home).unwrap();
    let snapshot = snapshot();
    let mut report =
        serde_json::to_value(culprit_core::analysis::analyze_admitted(snapshot.clone(), &[], &roster, engine).unwrap())
            .unwrap();
    report.as_object_mut().unwrap().remove("evidence");
    let path = home.join("prepared.json");
    std::fs::write(&path, serde_json::to_vec(&report).unwrap()).unwrap();
    let result = ws.reports().analyze_file(&path).unwrap();
    assert_eq!(result.provenance.origin, AnalysisOrigin::PreparedReport);
    assert!(result.provenance.previous_analyzer.is_none());
    assert!(result.provenance.collection.is_none());
    assert!(result.evidence.as_ref().unwrap().collected.is_none());

    report.as_object_mut().unwrap().remove("provenance");
    std::fs::write(&path, serde_json::to_vec(&report).unwrap()).unwrap();
    assert!(ws.reports().analyze_file(&path).is_err());

    std::fs::write(&path, serde_json::to_vec(&snapshot).unwrap()).unwrap();
    assert_eq!(ws.reports().analyze_file(&path).unwrap().provenance.origin, AnalysisOrigin::Snapshot);
    std::fs::remove_dir_all(home).unwrap();
}

struct ReplicaReplay;
#[async_trait]
impl culprit_workspace::ScanSource for ReplicaReplay {
    fn engine(&self) -> culprit_model::Engine {
        culprit_portable_roster::builtin_roster().require(&(engine_ids::POSTGRES)).unwrap()
    }
    fn source_shutdown(&self) -> culprit_protocol::SourceShutdown {
        culprit_protocol::SourceShutdown::Quiescent
    }
    async fn probe(&self) -> Result<culprit_model::ServerInfo> {
        Ok(replica().server)
    }
    async fn acquire(&self, _: &str, _: &SnapshotOptions) -> Result<culprit_core::SnapshotAcquisition> {
        culprit_core::SnapshotAcquisition::from_snapshot(replica())
    }
}

impl ProviderReads for ReplicaReplay {}

#[async_trait]
impl culprit_workspace::QuerySession for ReplicaReplay {
    async fn explain(&self, _: &str, _: ExplainMode) -> Result<Plan> {
        Err(Error::invalid("replay does not explain"))
    }
    async fn live(&self) -> Result<LiveState> {
        Err(Error::invalid("replay has no live sessions"))
    }
    async fn run(&self, _: &str, _: usize) -> Result<ResultSet> {
        Err(Error::invalid("replay does not execute"))
    }
}

impl Provider for ReplicaReplay {}

fn replica() -> Snapshot {
    let mut s: Snapshot = serde_json::from_str(include_str!("../../../fixtures/postgres-demo.json")).unwrap();
    s.settings.push(Setting {
        name: culprit_model::catalog::REPLICA_SETTING.into(),
        value: "standby".into(),
        default_value: None,
        scope: "server".into(),
    });
    s.indexes[0].reads = Some(123.0);
    s
}

#[tokio::test]
async fn scan_keeps_provider_counters_before_history_and_does_not_invent_a_runtime_collectors_version() {
    let home = home("collection");
    let ws = Workspace::create_in(
        &home,
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
        std::sync::Arc::new(culprit_workspace::secrets::Memory::default()),
    )
    .unwrap()
    .with_provider(
        engine_ids::POSTGRES,
        culprit_workspace::ProviderRegistration::new(
            engine_ids::POSTGRES,
            Arc::new(|_, _context| Ok(Box::new(ReplicaReplay) as Box<dyn Provider>)),
            culprit_workspace::ProviderConstructionPolicy::DeferredNativeWork,
            Vec::new(),
        )
        .unwrap(),
    )
    .unwrap();
    ws.connections()
        .add(NewConnection {
            name: "replayed".into(),
            input: "postgres://reader@replay.invalid:5432/demo".into(),
            auth: Some(AuthKind::NONE),
            ..Default::default()
        })
        .unwrap();
    let report =
        crate::observed::run(&ws, culprit_protocol::provider_observation::ProviderReadKind::Scan, async |operation| {
            ws.scan("replayed", &SnapshotOptions::default(), operation).await
        })
        .await
        .unwrap();
    let source = report.evidence.as_ref().unwrap().collected.as_ref().unwrap();
    assert_eq!(source.indexes[0].reads, Some(123.0));
    assert_eq!(report.analysis_input().indexes[0].reads, None);
    assert_eq!(report.snapshot.indexes[0].reads, None);
    let provenance = &report.provenance;
    assert_eq!(provenance.origin, AnalysisOrigin::Collected);
    let collection = provenance.collection.as_ref().unwrap();
    assert_eq!(collection.collector.component, "external provider");
    assert!(collection.collector.version.is_none());
    assert!(collection.completed_at.is_some());
    let saved = ws.reports().latest("replayed", Default::default()).unwrap().unwrap();
    assert_eq!(saved.evidence.as_ref().unwrap().collected.as_ref().unwrap().indexes[0].reads, Some(123.0));
    assert_eq!(saved.provenance.collection, provenance.collection);
    std::fs::remove_dir_all(home).unwrap();
}

#[test]
fn lock_and_growth_baselines_keep_exact_source_ids_and_legacy_dates_do_not_borrow_the_current_endpoint() {
    use culprit_model::identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind};
    let mut previous = snapshot();
    previous.id = "20261010T000000.123Z".into();
    previous.taken_at = "2026-10-10T00:00:00Z".into();
    previous.server.started_at = Some("2026-10-01T00:00:00Z".into());
    previous.bind_identity(DatabaseIdentity::server(
        engine_ids::MSSQL,
        &previous.server.database.clone(),
        "locks.invalid",
        1433,
        None,
    ));
    previous.indexes.truncate(1);
    previous.indexes[0].native = Some(
        IndexContention {
            source_owner: Some(SharedResourceIdentity {
                engine: engine_ids::MSSQL,
                kind: SharedResourceKind::Node,
                namespace: NativeIdentity::new("controlled-native-cluster"),
                native: NativeIdentity::new("controlled-native-member"),
            }),
            reset: culprit_model::time::ResetMarker::Generation("controlled-native-index-generation".into()),
            row_lock_waits: 2.0,
            row_lock_wait_ms: 4.0,
            ..Default::default()
        }
        .into_native(),
    );
    let mut current = previous.clone();
    current.id = "20261012T000000.456Z".into();
    current.taken_at = "2026-10-12T00:00:00Z".into();
    current.evictions_before = None;
    current.clear_counters();
    current.workload.as_mut().unwrap().history_inputs.clear();
    current.mssql_mut().unwrap().escalations_before =
        Some(current.index_baselines_from(&previous).escalations.unwrap());
    current.mssql_mut().unwrap().contention_before = Some(current.index_baselines_from(&previous).contention.unwrap());
    current.sizes_before = Some(size_baseline(&previous).unwrap());
    let refs = current.baseline_references();
    for purpose in [BaselinePurpose::Escalations, BaselinePurpose::Contention, BaselinePurpose::TableGrowth] {
        let reference = refs.iter().find(|r| r.purpose == purpose).unwrap();
        assert_eq!(reference.scan.id.as_deref(), Some(previous.id.as_str()));
        assert_eq!(reference.scan.database, previous.identity);
        assert!(reference.measurement.is_none(), "index counters do not borrow the workload clock");
    }
    let mut legacy = serde_json::to_value(current).unwrap();
    for field in ["/native/facts/escalations_before", "/native/facts/contention_before", "/sizes_before"] {
        legacy.pointer_mut(field).unwrap().as_object_mut().unwrap().remove("reference");
    }
    let legacy: Snapshot = serde_json::from_value(legacy).unwrap();
    for reference in legacy.baseline_references() {
        assert!(reference.scan.id.is_none());
        assert!(reference.scan.database.is_none());
        assert_eq!(reference.scan.taken_at, previous.taken_at);
    }
}

fn point(host: &str, at: &str, id: &str, runs: f64) -> Snapshot {
    let mut s: Snapshot = serde_json::from_str(include_str!("../../../fixtures/postgres-demo.json")).unwrap();
    s.id = id.into();
    s.taken_at = at.into();
    s.server.database = "shop".into();
    s.server.started_at = Some("2026-10-01T00:00:00Z".into());
    let w = s.workload.as_mut().unwrap();
    w.windowed = false;
    w.window_start = Some("2026-10-01T00:00:00Z".into());
    w.window_end = Some(at.into());
    w.window_hours = Some(
        (culprit_model::format::epoch_seconds(at).unwrap()
            - culprit_model::format::epoch_seconds(w.window_start.as_deref().unwrap()).unwrap())
            / 3600.0,
    );
    w.total_time_ms = runs * 10.0;
    w.total_executions = runs;
    w.queries.truncate(1);
    w.queries[0].executions = runs;
    w.queries[0].total_time_ms = runs * 10.0;
    w.queries[0].last_seen = None;
    w.queries[0].first_seen = w.window_start.clone();
    w.queries[0].trend = None;
    w.timeline = None;
    w.history_inputs.clear();
    s.bind_identity(DatabaseIdentity::server(engine_ids::POSTGRES, "shop", host, 5432, None));
    s
}

#[test]
fn replay_builds_an_initial_scan_timeline_and_replaces_only_the_history_it_used() {
    let roster = culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES]).unwrap();
    let engine = roster.require(&engine_ids::POSTGRES).unwrap();
    let home = home("initial-timeline");
    let old = point("first.invalid", "2026-10-10T00:00:00Z", "20261010T000000.000Z", 10.0);
    let mut current = point("first.invalid", "2026-10-11T00:00:00Z", "20261011T000000.000Z", 20.0);
    reports::save(&home, &culprit_core::analysis::analyze_admitted(old.clone(), &[], &roster, engine).unwrap())
        .unwrap();
    assert!(current.workload.as_ref().unwrap().timeline.is_none());
    reports::rebase_on_scans_for_roster(&home, &mut current, &roster).unwrap();
    let w = current.workload.as_ref().unwrap();
    assert_eq!(w.timeline.as_ref().unwrap().time_ms.iter().flatten().sum::<f64>(), 100.0);
    let refs = w.history_inputs.clone();
    reports::rebase_on_scans_for_roster(&home, &mut current, &roster).unwrap();
    assert_eq!(current.workload.as_ref().unwrap().history_inputs, refs);
    assert_eq!(refs.iter().filter(|r| r.purpose == BaselinePurpose::WorkloadTrend).count(), 1);
    // Pruning the old artifact does not erase measurements already retained with a historical scan.
    current.sizes_before = size_baseline(&old);
    let retained = current.sizes_before.clone();
    std::fs::remove_dir_all(&home).unwrap();
    reports::rebase_on_scans_for_roster(&home, &mut current, &roster).unwrap();
    assert_eq!(current.sizes_before, retained);
    assert!(current.workload.as_ref().unwrap().timeline.is_some());
    assert_eq!(current.workload.as_ref().unwrap().history_inputs, refs);
}

#[test]
fn workload_history_keeps_distinct_ids_with_the_same_rounded_time_and_excludes_other_endpoints() {
    let at = "2026-10-10T00:00:00Z";
    let first = point("first.invalid", at, "20261010T000000.001Z", 1.0);
    let second = point("first.invalid", at, "20261010T000000.999Z", 2.0);
    let foreign = point("other.invalid", at, "20261010T000000.500Z", 100.0);
    let history: Vec<_> = [&first, &second, &foreign].into_iter().map(|s| counters(s).unwrap()).collect();
    let mut current = point("first.invalid", "2026-10-11T00:00:00Z", "20261011T000000.000Z", 3.0);
    Preparation::Scan { previous: None, recorded: vec![] }.prepare_workload(&mut current, &history.as_slice());
    let refs = current.baseline_references();
    let ids: Vec<_> = refs
        .iter()
        .filter(|r| r.purpose == BaselinePurpose::WorkloadTrend)
        .map(|r| r.scan.id.as_deref().unwrap())
        .collect();
    assert_eq!(ids, vec![first.id.as_str(), second.id.as_str()]);
    assert!(refs.iter().all(|r| r.scan.id.as_deref() != Some(foreign.id.as_str())));
    assert!(refs.iter().all(|r| r.measurement.is_some()));
}

#[test]
fn eviction_and_operational_comparisons_retain_their_actual_source_point() {
    let mut previous = point("first.invalid", "2026-10-10T00:00:00Z", "20261010T000000.123Z", 1.0);
    previous.workload.as_mut().unwrap().eviction_rounds = Some(culprit_model::Counter::new(4));
    previous.set_counters(vec![OperationalCounter {
        kind: OperationalCounterKind::StandbyConflicts,
        subject: "standby".into(),
        scope: FileScope::Database,
        count: 1.0,
        since: Some("2026-10-01T00:00:00Z".into()),
        last_event_at: None,
        before: None,
    }]);
    let mut current = point("first.invalid", "2026-10-11T00:00:00Z", "20261011T000000.456Z", 3.0);
    current.workload.as_mut().unwrap().eviction_rounds = Some(culprit_model::Counter::new(7));
    current.set_counters(previous.counters().cloned().collect());
    current.counters_mut().next().unwrap().count = 2.0;
    current.evictions_before = Some(eviction_comparison(&previous, &current).unwrap());
    culprit_core::operations::compare(&previous, &mut current);
    let refs = current.baseline_references();
    for purpose in [BaselinePurpose::Evictions, BaselinePurpose::Operations] {
        assert_eq!(refs.iter().find(|r| r.purpose == purpose).unwrap().scan.id.as_deref(), Some(previous.id.as_str()));
    }
    assert!(refs.iter().find(|r| r.purpose == BaselinePurpose::Evictions).unwrap().measurement.is_some());
    assert!(refs.iter().find(|r| r.purpose == BaselinePurpose::Operations).unwrap().measurement.is_none());
}

#[test]
fn simultaneous_readings_do_not_make_a_quiet_query_look_recently_active() {
    let at = "2026-10-10T00:00:00Z";
    let first = point("first.invalid", at, "20261010T000000.001Z", 1.0);
    let second = point("first.invalid", at, "20261010T000000.999Z", 2.0);
    for sources in [[&first, &second], [&second, &first]] {
        let history: Vec<_> = sources.into_iter().map(|s| counters(s).unwrap()).collect();
        let mut current = point("first.invalid", "2026-10-11T00:00:00Z", "20261011T000000.000Z", 2.0);
        Preparation::Scan { previous: None, recorded: vec![] }.prepare_workload(&mut current, &history.as_slice());
        assert_eq!(current.workload.as_ref().unwrap().queries[0].last_seen.as_deref(), Some(at));
        let refs = current.baseline_references();
        assert_eq!(refs.iter().filter(|r| r.purpose == BaselinePurpose::QueryActivity).count(), 2);
    }
}

#[test]
fn digest_replays_retained_input_and_leaves_archived_private_evidence_out() {
    let home = home("digest");
    let roster = Arc::new(culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL]).unwrap());
    let engine = roster.require(&engine_ids::MSSQL).unwrap();
    let ws = Workspace::create_in(
        home.join("workspace"),
        roster.clone(),
        std::sync::Arc::new(culprit_workspace::secrets::Memory::default()),
    )
    .unwrap();
    std::fs::create_dir_all(&home).unwrap();
    let mut source = snapshot();
    source.workload.as_mut().unwrap().queries[0].text.push_str(" /* ARCHIVED_PRIVATE_SQL */");
    let mut report = culprit_core::analysis::analyze_admitted(source.clone(), &[], &roster, engine).unwrap();
    report.evidence.as_mut().unwrap().collected = Some(Box::new(source));
    report.evidence.as_mut().unwrap().recorded_changes.push(culprit_core::ChangeEvent::new(
        culprit_model::events::EventKind::Table,
        culprit_model::events::EventSource::Database,
        "private",
        "2026-10-10T00:00:00Z",
        "ARCHIVED_PRIVATE_CHANGE",
    ));
    // Saved as a scan is, with its retained evidence.
    let dir = home.join("saved");
    let path = dir.join(format!("{}.json", report.snapshot.id));
    culprit_workspace::reports::save(&dir, &report).unwrap();
    let expected = ws
        .reports()
        .digest(culprit_workspace::DigestOptions {
            name: None,
            report: Some(&path),
            since: None,
            top: 100,
            top_queries: 100,
        })
        .unwrap();
    report.snapshot.workload = None;
    report.summary.workload_assessment = None;
    report.snapshot.tables.clear();
    report.findings.clear();
    culprit_workspace::reports::save(&dir, &report).unwrap();
    let actual = ws
        .reports()
        .digest(culprit_workspace::DigestOptions {
            name: None,
            report: Some(&path),
            since: None,
            top: 100,
            top_queries: 100,
        })
        .unwrap();
    assert_eq!(serde_json::to_value(actual.clone()).unwrap(), serde_json::to_value(expected).unwrap());
    let json = serde_json::to_string(&actual).unwrap();
    assert!(!json.contains("ARCHIVED_PRIVATE_SQL"));
    assert!(!json.contains("ARCHIVED_PRIVATE_CHANGE"));
    std::fs::remove_dir_all(home).unwrap();
}

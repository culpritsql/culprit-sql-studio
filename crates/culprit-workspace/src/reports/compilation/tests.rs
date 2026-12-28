use super::*;
use crate::capture_fixtures::compilation_intervals::compilation_interval_evidence;
use crate::capture_fixtures::mssql_test_ext::{CompilationSnapshot, SnapshotMssqlTestExt};
use culprit_core::{SnapshotDraft as Snapshot, telemetry::TelemetryRecord};
use culprit_model::{
    Roster,
    coverage::{SourceOutcome, SourceState},
    identity::{BaselinePurpose, NativeIdentity},
};
use culprit_mssql::read_sources::query_store::QUERY_COMPILATION;
use culprit_mssql_portable::reports::compilation::CompilationComparisonIssue;
use culprit_portable_roster::engine_ids;

fn snapshot(point: usize) -> Snapshot {
    let (source, records) = compilation_interval_evidence().into_iter().nth(point).unwrap();
    let context = source.snapshot_read_context().unwrap();
    let database = context.target.database().unwrap().clone();
    let mut snapshot: Snapshot =
        serde_json::from_str(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/mssql-demo.json")))
            .unwrap();
    snapshot.server.database = database.database.clone();
    snapshot.identity = Some(database);
    snapshot.id = ["20200101T120001.000Z", "20200101T120101.000Z"][point].into();
    snapshot.taken_at = context.observed_until.clone();
    snapshot.mssql_mut().unwrap().compilations_before = None;
    snapshot.options.as_mut().unwrap().workload_population = None;
    let observations = records
        .into_iter()
        .map(|record| match record {
            TelemetryRecord::Operational(row) => row,
            _ => panic!("native compilation fixture"),
        })
        .collect();
    let source_name = source.observation.snapshot().unwrap().sources[0].source.clone();
    snapshot.sources.push(SourceOutcome {
        source: culprit_model::SourceId::parse(&source_name).expect("a valid source identifier"),
        state: SourceState::Collected,
        reason: None,
    });
    culprit_mssql::facts::scan::set_query_compilation(
        &mut snapshot,
        Some(CompilationSnapshot {
            source: source_name,
            observed_from: source.observation.snapshot().unwrap().observed_from.clone(),
            observed_until: source.observation.snapshot().unwrap().observed_until.clone(),
            context: Some(context),
            observations,
        }),
    )
    .unwrap();
    snapshot
}

fn comparison(
    snapshot: Snapshot,
    roster: &Roster,
) -> culprit_mssql_portable::reports::compilation::CompilationComparisonReport {
    let owner = roster.require(&engine_ids::MSSQL).unwrap();
    culprit_core::analysis::analyze_admitted(snapshot, &[], roster, owner)
        .unwrap()
        .sections
        .engine_reports()
        .find_map(|own| match own {
            culprit_core::EngineReport::Mssql(culprit_mssql::own_reports::MssqlReport::QueryCompilation(v)) => {
                Some(v.comparison.clone())
            }
            _ => None,
        })
        .flatten()
        .unwrap()
}

#[test]
fn history_uses_one_original_default_read_without_summing_runtime_population_copies() {
    let roster = culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL]).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let previous = snapshot(0);
    save(
        directory.path(),
        &culprit_core::analysis::analyze_admitted(
            previous.clone(),
            &[],
            &roster,
            roster.require(&engine_ids::MSSQL).unwrap(),
        )
        .unwrap(),
    )
    .unwrap();
    let mut selected = previous.clone();
    selected.id = "20200101T120030.000Z".into();
    selected.taken_at = "2020-01-01T12:00:30Z".into();
    selected.options.as_mut().unwrap().workload_population = Some(NativeIdentity::new("native-runtime-group"));
    save(
        directory.path(),
        &culprit_core::analysis::analyze_admitted(
            selected.clone(),
            &[],
            &roster,
            roster.require(&engine_ids::MSSQL).unwrap(),
        )
        .unwrap(),
    )
    .unwrap();
    let mut current = snapshot(1);
    apply(directory.path(), &mut current, Some(&selected), &roster);
    let before = current.mssql().unwrap().compilations_before.as_ref().unwrap();
    assert_eq!(before.reference.as_ref().unwrap().id.as_deref(), Some(previous.id.as_str()));
    assert_eq!(before.points.len(), 1);
    let references = current.baseline_references();
    let references =
        references.iter().filter(|reference| reference.purpose == BaselinePurpose::Compilation).collect::<Vec<_>>();
    assert_eq!(references.len(), 1);
    assert!(references[0].measurement.is_none());
    let report = comparison(current.clone(), &roster);
    assert_eq!(report.entries[0].compilations, "1");
    current.options.as_mut().unwrap().workload_population = selected.options.unwrap().workload_population;
    assert_eq!(
        comparison(current, &roster).entries[0].compilations,
        "1",
        "the same query-global change is not a runtime-group share"
    );
}

#[test]
fn an_immediate_compilation_baseline_avoids_even_an_unreadable_directory() {
    let roster = culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL]).unwrap();
    let file = tempfile::NamedTempFile::new().unwrap();
    let history = SavedHistory::new(file.path(), &roster);
    let previous = snapshot(0);
    let mut current = snapshot(1);
    culprit_core::analysis::history::apply_native_baselines(&history, &mut current, Some(&previous));
    assert!(current.mssql().unwrap().compilations_before.is_some());
    assert_eq!(history.counts(), HistoryReadCounts::default());
}

#[test]
fn a_compile_read_without_an_answer_leaves_the_start_to_an_older_scan() {
    let roster = culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL]).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let mut older = snapshot(0);
    older.id = "20200101T115901.000Z".into();
    older.taken_at = "2020-01-01T11:59:01Z".into();
    save(directory.path(), &crate::fixture_admission::analyze_fixture(older.clone())).unwrap();
    let starts_at = |previous: &Snapshot| {
        let mut current = snapshot(1);
        apply(directory.path(), &mut current, Some(previous), &roster);
        let before = current.mssql().unwrap().compilations_before.clone().unwrap();
        (before.reference.unwrap().id.unwrap(), before.source_state)
    };
    let ended = |state| {
        let mut previous = snapshot(0);
        let read = culprit_mssql::facts::scan::query_compilation(&previous).unwrap().source.clone();
        previous.sources.iter_mut().find(|source| *source.source == *read).unwrap().state = state;
        previous
    };
    let previous = snapshot(0).id;
    let whole = Some(SourceState::Collected);
    assert_eq!(starts_at(&ended(SourceState::Collected)), (previous.clone(), whole));
    assert_eq!(starts_at(&ended(SourceState::Partial)), (previous, Some(SourceState::Partial)), "it names its gap");
    assert_eq!(starts_at(&ended(SourceState::Unavailable)), (older.id.clone(), whole), "refused");

    let mut unread = snapshot(0);
    culprit_mssql::facts::scan::set_query_compilation(&mut unread, None).unwrap();
    assert_eq!(starts_at(&unread), (older.id.clone(), whole), "the read never ended, so it left no fact");
    let mut foreign = snapshot(0);
    let row = foreign.observations.iter_mut().find(|row| {
        let fact = row.body.engine_fact();
        fact.and_then(|fact| fact.singleton_envelope()).is_some_and(|(source, _)| source == QUERY_COMPILATION.id)
    });
    row.unwrap().key = "one-of-many".into();
    assert_eq!(starts_at(&foreign), (older.id, whole), "the row isn't the one that the read made");
}

#[test]
fn a_compact_scan_time_baseline_and_its_provenance_survive_report_pruning() {
    let roster = culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL]).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let previous = snapshot(0);
    let mut current = snapshot(1);
    apply(directory.path(), &mut current, Some(&previous), &roster);
    let expected = current.mssql().unwrap().compilations_before.clone().unwrap();
    save(
        directory.path(),
        &culprit_core::analysis::analyze_admitted(
            current.clone(),
            &[],
            &roster,
            roster.require(&engine_ids::MSSQL).unwrap(),
        )
        .unwrap(),
    )
    .unwrap();
    let path = directory.path().join(format!("{}.json", current.id));
    let mut restored = load_snapshot(&path).unwrap();
    apply(directory.path(), &mut restored, None, &roster);
    assert_eq!(restored.mssql().unwrap().compilations_before, Some(expected));
    let report = comparison(restored, &roster);
    assert_eq!(report.baseline.as_ref().unwrap().id.as_deref(), Some(previous.id.as_str()));
    assert_eq!(report.entries[0].compilations, "1");
    assert!(!directory.path().join(format!("{}.json", previous.id)).exists());
}

#[test]
fn original_namespace_changes_stay_explicit_and_do_not_fall_back_to_endpoint_or_older_counts() {
    let roster = culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL]).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let mut previous = snapshot(0);
    let mut context = culprit_mssql::facts::scan::query_compilation(&previous).unwrap().context.clone().unwrap();
    let culprit_protocol::CollectionTarget::Database(database) = &mut context.target else { panic!() };
    database.incarnation = Some("another-native-database".into());
    previous.identity = Some(database.clone());
    culprit_mssql::facts::scan::query_compilation_mut(&mut previous).unwrap().context = Some(context);
    let mut current = snapshot(1);
    apply(directory.path(), &mut current, Some(&previous), &roster);
    let report = comparison(current, &roster);
    assert!(report.entries.is_empty());
    assert_eq!(report.issues, [CompilationComparisonIssue::DifferentSource]);
    assert!(report.baseline.is_some(), "the original unavailable comparison remains inspectable");
}

#[test]
fn a_foreign_source_attached_to_another_snapshot_is_not_a_baseline_candidate() {
    let roster = culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL]).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let mut previous = snapshot(0);
    previous.identity.as_mut().unwrap().incarnation = Some("a-different-snapshot-database".into());
    let mut current = snapshot(1);
    apply(directory.path(), &mut current, Some(&previous), &roster);
    assert!(current.mssql().unwrap().compilations_before.is_none());
}

#[test]
fn scan_locator_order_preserves_subsecond_precision_without_supplying_native_counter_time() {
    let roster = culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL]).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let mut before = snapshot(0);
    let mut after = snapshot(1);
    before.taken_at = "2026-11-13T10:00:00.000000001Z".into();
    after.taken_at = "2026-11-13T10:00:00.000000002Z".into();
    apply(directory.path(), &mut after, Some(&before), &roster);
    let report = comparison(after, &roster);
    assert_eq!(report.entries[0].compilations, "1");
    assert_eq!(report.observed_from.as_deref(), Some("2020-01-01T12:00:00Z"));
    assert_eq!(report.observed_until.as_deref(), Some("2020-01-01T12:01:01Z"));
    assert_eq!(report.baseline.unwrap().taken_at, before.taken_at);
}

#[test]
fn replay_prefers_the_newest_compilation_read_across_offsets_and_submillisecond_instants() {
    let roster = culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL]).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let newer = ("20200101T120001.100Z", "2020-01-01T12:00:01.000000002Z");
    let older = ("20200101T120001.900Z", "2020-01-01T14:00:01.000000001+02:00");
    // Both the filename order and the wall-clock spelling favor the older observation.
    for (id, taken_at) in [newer, older] {
        let mut previous = snapshot(0);
        previous.id = id.into();
        previous.taken_at = taken_at.into();
        save(directory.path(), &crate::fixture_admission::analyze_fixture(previous)).unwrap();
    }

    let mut current = snapshot(1);
    apply(directory.path(), &mut current, None, &roster);
    let reference = current.mssql().unwrap().compilations_before.clone().unwrap().reference.unwrap();
    assert_eq!(reference.id.as_deref(), Some(newer.0));
    assert_eq!(reference.taken_at, newer.1);
    assert_eq!(latest_summary(directory.path(), None).unwrap().unwrap().id, newer.0);
    let history = list(directory.path()).unwrap();
    assert_eq!(history.reports.iter().map(|scan| scan.taken_at.as_str()).collect::<Vec<_>>(), [newer.1, older.1]);
}

#[test]
fn scoped_replay_admits_the_original_compilation_neighbor_before_using_it() {
    use crate::capture_fixtures::readable_secondary_recovery::ReadableSecondaryCase;
    use crate::capture_fixtures::readable_secondary_recovery::readable_secondary_evidence;

    let directory = tempfile::tempdir().unwrap();
    let previous = snapshot(0);
    let current = snapshot(1);
    let path = directory.path().join(format!("{}.json", current.id));
    let roster = culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL]).unwrap();

    save(directory.path(), &crate::fixture_admission::analyze_fixture(current)).unwrap();
    let mut previous_report = crate::fixture_admission::analyze_fixture(previous.clone());
    save(directory.path(), &previous_report).unwrap();
    let control = crate::reading::open_in(&path, &roster).unwrap();
    let baseline = control.snapshot.mssql().unwrap().compilations_before.as_ref().unwrap();
    assert_eq!(baseline.reference.as_ref().unwrap().id.as_deref(), Some(previous.id.as_str()));

    let (_, mut native) = readable_secondary_evidence(ReadableSecondaryCase::PostgresRelation);
    let TelemetryRecord::Operational(foreign) = native.remove(0) else { panic!("native observation") };
    let mut invalid = previous_report.clone();
    invalid.snapshot.observations.push(foreign);
    let all = culprit_portable_roster::builtin_roster();
    // A native observation belongs to its scan owner, even with both engines installed.
    assert!(all.admit_value(&invalid.snapshot).is_err());
    assert!(roster.admit_value(&invalid.snapshot).is_err());
    save(directory.path(), &invalid).unwrap();
    for owners in [&all, &roster] {
        let replay = crate::reading::open_in(&path, owners).unwrap();
        assert!(replay.snapshot.mssql().unwrap().compilations_before.is_none());
    }

    // A detached plan has its own owner. Only a roster admitting both engines may use this neighbor.
    let postgres: Snapshot =
        serde_json::from_str(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/postgres-demo.json")))
            .unwrap();
    let plan = postgres.workload.unwrap().queries.into_iter().find_map(|query| query.plan).unwrap();
    assert_eq!(plan.engine, engine_ids::POSTGRES);
    previous_report.snapshot.workload.as_mut().unwrap().queries[0].plan = Some(plan);
    assert!(all.admit_value(&previous_report.snapshot).is_ok());
    assert!(roster.admit_value(&previous_report.snapshot).is_err());
    save(directory.path(), &previous_report).unwrap();
    let full = crate::reading::open_in(&path, &all).unwrap();
    assert_eq!(full.snapshot.mssql().unwrap().compilations_before.as_ref(), Some(baseline));
    let narrow = crate::reading::open_in(&path, &roster).unwrap();
    assert!(narrow.snapshot.mssql().unwrap().compilations_before.is_none());
}

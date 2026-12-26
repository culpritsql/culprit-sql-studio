use super::{Evidence, SourceState, explain_read, fixture, t};
use crate::analysis::views::mssql::completed_spills::explain_snapshot;
use crate::telemetry::{CachedRuntimeRead, CapturedOperationalRead};
use culprit_model::Counter;
use culprit_mssql::plan_cache::runtime::CachedRuntimeMetric;
use culprit_mssql::plan_cache::runtime::read::CachedRuntimeReadOrigin;
use culprit_mssql::plan_cache::runtime::spills_report::explain_captured;
use culprit_mssql::plan_capture::cache::CACHED_RUNTIME_READ_SOURCE;
use culprit_protocol::CollectionTarget;
use culprit_protocol::captured_snapshot::{CapturedSnapshotOrigin, CapturedSnapshotPosition};

fn read(input: &Evidence) -> CachedRuntimeRead {
    let mut read = input.runtime_read();
    let positions = input
        .records
        .iter()
        .zip(&input.references)
        .map(|(record, reference)| {
            let exported = {
                let source: &crate::telemetry::CollectionDescription = &input.source;
                let roster = culprit_portable_roster::builtin_subset(&[source.target.engine()]).unwrap();
                let owner = roster.require(&source.target.engine()).unwrap();
                crate::telemetry::ExportedRecord::new_in(source, &reference.capture, record.clone(), owner)
            }
            .unwrap();
            CapturedSnapshotPosition::from_export(&exported, reference.row_ordinal).unwrap()
        })
        .collect();
    read.origin = CachedRuntimeReadOrigin::Captured(
        CapturedSnapshotOrigin::captured(&input.source, input.references[0].capture_ref(), positions).unwrap(),
    );
    assert!(read.is_valid());
    read
}

fn original(read: CachedRuntimeRead) -> CapturedOperationalRead {
    let CachedRuntimeReadOrigin::Captured(origin) = read.origin else { panic!() };
    CapturedOperationalRead {
        origin,
        description: read.description,
        observations: read.observations,
        read_complete: read.read_complete,
    }
}

#[test]
fn one_shared_explanation_preserves_captured_receipts_instead_of_relabelling_local_input_native() {
    let input = Evidence::runtime(Some(9_007_199_254_740_993));
    let stored = read(&input);
    let view = explain_read(&stored).unwrap();
    let direct = explain_captured(&original(stored)).unwrap();
    assert_eq!(serde_json::to_value(&view).unwrap(), serde_json::to_value(&direct).unwrap());
    assert_eq!(view.entries[0].observation.captured(), Some(&input.references[0]));
    assert!(view.read_complete);
    assert_eq!((view.native_rows, view.observed_rows), (1, 1));
    assert_eq!(view.entries[0].metrics[0].text.as_deref(), Some("9007199254740993"));
    let archived = fixture::report(&input, None);
    assert_eq!(
        serde_json::to_value(&view.entries[0].metrics).unwrap(),
        serde_json::to_value(&archived.entries[0].metrics).unwrap()
    );
    assert_eq!(view.entries[0].explanation, archived.entries[0].explanation);
}

#[test]
fn an_omitted_body_never_loses_original_captured_population_or_its_partial_qualification() {
    let input = Evidence::runtime(Some(17));
    let mut missing = read(&input);
    missing.observations.clear();
    let CachedRuntimeReadOrigin::Captured(CapturedSnapshotOrigin { positions, .. }) = &mut missing.origin else {
        panic!()
    };
    positions.clear();
    missing.read_complete = false;
    let view = explain_read(&missing).unwrap();
    let direct = explain_captured(&original(missing)).unwrap();
    assert_eq!(serde_json::to_value(&view).unwrap(), serde_json::to_value(&direct).unwrap());
    assert_eq!((view.native_rows, view.observed_rows), (1, 0));
    assert!(!view.read_complete);
    assert_eq!(view.sources[0].state, SourceState::Partial);
    assert!(view.entries.is_empty());
    assert!(view.limitations.contains(&t!("view.completed_spills.limit.partial")));
}

#[test]
fn canonical_changed_bytes_and_foreign_source_namespace_cannot_reuse_a_captured_origin() {
    let input = Evidence::runtime(Some(17));
    for changed_scope in [false, true] {
        let mut changed = read(&input);
        if changed_scope {
            let CollectionTarget::Database(database) = &mut changed.description.target else { panic!() };
            database.incarnation = Some("another-database-incarnation".into());
        } else {
            let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                crate::facts::MssqlFact::MssqlCachedRuntime(point),
            )) = &mut changed.observations[0].body
            else {
                panic!()
            };
            point.counters.get_mut(&CachedRuntimeMetric::SpilledPages).unwrap().total = Counter::new(18);
        }
        assert!(explain_read(&changed).is_err());
        assert!(explain_captured(&original(changed)).is_err());
    }
}

#[test]
fn a_valid_independent_captured_read_cannot_borrow_an_enclosing_scans_known_namespace() {
    let input = Evidence::runtime(Some(17));
    let CollectionTarget::Database(database) = &input.source.target else { panic!() };
    let mut snapshot: crate::SnapshotDraft =
        serde_json::from_str(include_str!("../../../../../../../../fixtures/mssql-demo.json")).unwrap();
    snapshot.server.engine = database.engine.clone();
    snapshot.server.database = database.database.clone();
    snapshot.identity = Some(database.clone());
    culprit_mssql::facts::scan::set_cached_runtime(&mut snapshot, Some(Box::new(read(&input)))).unwrap();
    assert!(explain_snapshot(&snapshot).unwrap().is_some());

    let mut foreign = Evidence::runtime(Some(17));
    let CollectionTarget::Database(database) = &mut foreign.source.target else { panic!() };
    database.database = "independently-captured-other-db".into();
    database.incarnation = Some("independently-captured-other-generation".into());
    foreign.refresh();
    let foreign = read(&foreign);
    assert!(foreign.is_valid());
    assert!(explain_read(&foreign).is_ok(), "independent analysis remains valid in its original namespace");
    culprit_mssql::facts::scan::set_cached_runtime(&mut snapshot, Some(Box::new(foreign))).unwrap();
    assert!(explain_snapshot(&snapshot).is_err());

    culprit_mssql::facts::scan::set_cached_runtime(&mut snapshot, Some(Box::new(read(&input)))).unwrap();
    snapshot.identity = None;
    assert!(explain_snapshot(&snapshot).is_err(), "a captured population cannot borrow an unknown scan identity");
    let unavailable = {
        let snapshot = snapshot.clone();
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    assert!(unavailable.sections.completed_spills().is_none());
    assert!(
        unavailable
            .snapshot
            .sources
            .iter()
            .any(|source| { source.source == CACHED_RUNTIME_READ_SOURCE && source.state == SourceState::Unavailable })
    );
    culprit_mssql::facts::scan::set_cached_runtime(&mut snapshot, Some(Box::new(input.runtime_read()))).unwrap();
    let independent = explain_snapshot(&snapshot).unwrap().unwrap();
    assert!(independent.entries[0].observation.captured().is_none());
    assert!(independent.limitations.contains(&t!("view.observations.limit.namespace")));
}

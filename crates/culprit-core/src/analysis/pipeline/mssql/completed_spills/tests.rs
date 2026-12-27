use crate::SnapshotDraft as Snapshot;
use crate::analysis::views::mssql::completed_spills::tests::{explain_snapshot, fixture};
use culprit_model::coverage::SourceState;
use culprit_mssql::{
    plan_cache::runtime::spills_report::CompletedSpillReport, plan_capture::cache::CACHED_RUNTIME_READ_SOURCE,
};
use culprit_protocol::CollectionTarget;

fn snapshot() -> Snapshot {
    let mut snapshot: Snapshot =
        serde_json::from_str(include_str!("../../../../../../../fixtures/mssql-demo.json")).unwrap();
    let mut read = fixture::Evidence::runtime(Some(9_007_199_254_740_993)).runtime_read();
    read.description.target = snapshot.database_identity().into();
    culprit_mssql::facts::scan::set_cached_runtime(&mut snapshot, Some(Box::new(read))).unwrap();
    snapshot
}

/// The section as Core's preparation makes it, together with what it says about the read.
fn section_of(snapshot: &mut Snapshot) -> Option<CompletedSpillReport> {
    let access = crate::analysis::test_engine_access(snapshot);
    let sections = crate::analysis::pipeline::operational_reports::explain(snapshot, access).unwrap();
    sections.completed_spills().cloned()
}

#[test]
fn pipeline_explains_exact_entries_without_replacing_or_lending_the_aggregate_population() {
    let original = snapshot();
    let aggregate = serde_json::to_value(&original.workload).unwrap();
    let expected = explain_snapshot(&original).unwrap().unwrap();
    let report = {
        let snapshot = original;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    let explained = report.sections.completed_spills().unwrap();
    assert_eq!(explained.entries[0].identity, expected.entries[0].identity);
    assert_eq!(
        serde_json::to_value(&explained.entries[0].metrics).unwrap(),
        serde_json::to_value(&expected.entries[0].metrics).unwrap()
    );
    assert_eq!(serde_json::to_value(&report.evidence.as_ref().unwrap().input.workload).unwrap(), aggregate);
    assert!(culprit_mssql::facts::scan::cached_runtime(&report.snapshot).is_some());
}

#[test]
fn ordinary_aggregate_snapshots_do_not_manufacture_entry_evidence() {
    let mut snapshot = snapshot();
    culprit_mssql::facts::scan::set_cached_runtime(&mut snapshot, None).unwrap();
    assert!(explain_snapshot(&snapshot).unwrap().is_none());
    assert!(
        {
            let snapshot = snapshot;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        }
        .sections
        .completed_spills()
        .is_none()
    );
}

#[test]
fn known_foreign_namespaces_are_withheld_while_unknown_scan_identity_remains_explicit() {
    for change in ["engine", "database", "endpoint", "incarnation"] {
        let mut snapshot = snapshot();
        let read = culprit_mssql::facts::scan::cached_runtime_mut(&mut snapshot).unwrap();
        let CollectionTarget::Database(database) = &mut read.description.target else { panic!() };
        match change {
            "engine" => database.engine = culprit_portable_roster::engine_ids::POSTGRES,
            "database" => database.database = "another-database".into(),
            "endpoint" => {
                database.incarnation = None;
                database.location = culprit_model::identity::DatabaseLocation::Server {
                    host: "foreign-cache.invalid".into(),
                    port: 1433,
                    instance: None,
                };
                snapshot.identity.as_mut().unwrap().incarnation = None;
            }
            "incarnation" => {
                database.incarnation = Some("another-native-incarnation".into());
                snapshot.identity.as_mut().unwrap().incarnation = Some("original-native-incarnation".into());
            }
            _ => unreachable!(),
        }
        assert!(explain_snapshot(&snapshot).is_err(), "{change}");
        assert!(section_of(&mut snapshot).is_none());
        assert!(
            snapshot
                .sources
                .iter()
                .any(|source| source.source == CACHED_RUNTIME_READ_SOURCE && source.state == SourceState::Unavailable)
        );
    }
    let mut snapshot = snapshot();
    snapshot.identity = None;
    let explained = explain_snapshot(&snapshot).unwrap().unwrap();
    assert!(explained.limitations.contains(&culprit_model::t!("view.observations.limit.namespace")));
    assert_eq!(explained.entries.len(), 1);
}

#[test]
fn a_partial_body_preserves_original_native_scope_and_never_disappears_into_an_empty_healthy_report() {
    let mut snapshot = snapshot();
    let read = culprit_mssql::facts::scan::cached_runtime_mut(&mut snapshot).unwrap();
    read.observations.clear();
    read.read_complete = false;
    let report = section_of(&mut snapshot).unwrap();
    assert_eq!((report.native_rows, report.observed_rows), (1, 0));
    assert!(!report.read_complete);
    assert_eq!(report.sources[0].state, SourceState::Partial);
    assert!(report.entries.is_empty());
    assert!(
        culprit_mssql::facts::scan::cached_runtime(&snapshot)
            .unwrap()
            .description
            .observation
            .snapshot()
            .unwrap()
            .sources[0]
            .complete_scope
    );
}

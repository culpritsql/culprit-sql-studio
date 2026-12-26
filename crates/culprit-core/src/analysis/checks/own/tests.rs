use super::{admitted_plans, beside, engines, permits_index_on, requested_indexes};
use crate::{ResolvedSnapshot, SnapshotDraft, analysis::indexes::diagnosis::admitted_catalog};
use culprit_check_kit::{Contributions, Scan, SharedCheck, index_findings::links::CatalogLinks};
use culprit_model::IndexState;
use culprit_portable_roster::engine_ids::{MSSQL, POSTGRES};
use std::collections::BTreeSet;

fn scanned<R>(
    snapshot: &SnapshotDraft,
    read: impl FnOnce(ResolvedSnapshot<'_>, &culprit_model::SnapshotBase) -> R,
) -> R {
    let roster = culprit_portable_roster::builtin_roster();
    let source = ResolvedSnapshot::resolve(snapshot, &roster).unwrap();
    let inputs = crate::analysis::portable::ScanInputs::new(source).unwrap();
    read(source, inputs.base())
}

#[test]
fn a_plan_cannot_stand_beside_another_statement_even_when_the_scan_id_matches() {
    let snapshot = crate::analysis::waits::snapshot_with(MSSQL);
    let mut reordered = snapshot.clone();
    let queries = &mut reordered.workload.as_mut().unwrap().queries;
    assert_ne!(queries[0].id, queries[1].id);
    queries.swap(0, 1);
    scanned(&snapshot, |source, base| {
        assert_eq!(
            admitted_plans(base, source.wire().queries(), source.plans()).unwrap().len(),
            snapshot.queries().len()
        );
        let roster = culprit_portable_roster::builtin_roster();
        let other = ResolvedSnapshot::resolve(&reordered, &roster).unwrap();
        assert!(
            admitted_plans(base, other.wire().queries(), other.plans()).is_err(),
            "the scan alone cannot authorize an ordinal join"
        );
        let supplied = Contributions::default();
        let scan = Scan::open(base, source.engine(), &supplied, source.policies()).unwrap();
        assert!(admitted_catalog(other, &scan).is_err());
    });
}

/// Every engine of the list, so that a new one has nothing to add here.
#[test]
fn every_own_check_has_one_place_in_the_order_and_belongs_to_its_engine() {
    let roster = culprit_portable_roster::builtin_roster();
    for engine in engines() {
        let owner = roster.require(engine.id()).unwrap();
        for (_, check) in engine.checks() {
            let declaration = check.declaration();
            let runs = super::super::builtins().filter(|other| std::ptr::eq(other.declaration(), declaration)).count();
            assert_eq!(runs, 1, "{} has to run once", declaration.id);
            assert!(declaration.applies(owner, &[]), "{} must run on {}", declaration.id, engine.id());
        }
    }
}

/// A check that is written and listed but left out of `CHECKS` would never run, and nothing else would say so.
#[test]
fn every_check_in_an_engine_s_list_runs() {
    let runs: BTreeSet<_> = super::super::builtins().map(|check| check.declaration().id.as_str()).collect();
    for engine in engines() {
        let missing: Vec<_> = engine.listed().into_iter().filter(|name| !runs.contains(name)).collect();
        assert!(missing.is_empty(), "{} lists {missing:?} but doesn't run them", engine.id());
    }
}

#[test]
fn an_engine_without_requests_of_its_own_neither_objects_nor_asks() {
    let snapshot = crate::analysis::waits::snapshot_with(POSTGRES);
    assert!(permits_index_on(&snapshot, "missing", "missing"));
    let links = CatalogLinks::new([]);
    scanned(&snapshot, |source, _| assert!(requested_indexes(source, source.plans(), &links).unwrap().is_empty()));
}

/// Only a server that keeps an index after its build failed has something to add to the check for unused indexes. The
/// other shared checks stand alone on every engine.
#[test]
fn an_engine_adds_its_own_findings_to_a_shared_check_and_leaves_the_others_alone() {
    let unused = &*culprit_checks::indexes::unused::DECLARATION;
    for engine in engines() {
        let snapshot = crate::analysis::waits::snapshot_with(engine.id().clone());
        scanned(&snapshot, |source, base| {
            let supplied = Contributions::default();
            let scan = Scan::open(base, source.engine(), &supplied, source.policies()).unwrap();
            let context = crate::analysis::checks::context::CheckContext::new(source, &scan).unwrap();
            let adds = |check| beside(check, unused, &context).unwrap().is_some();
            let profile = source.engine().spec();
            let policy = profile.server_policy(&snapshot.server).unwrap();
            let keeps_failed_builds = profile.inactive_index_state(policy) == IndexState::Invalid;
            assert_eq!(adds(SharedCheck::UnusedIndex), keeps_failed_builds, "{}", engine.id());
            assert!(!adds(SharedCheck::DuplicateIndex), "{}", engine.id());
        });
    }
}

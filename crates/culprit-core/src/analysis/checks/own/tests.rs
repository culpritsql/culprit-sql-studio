use super::{CheckContext, Evidence, admitted_plans, beside, engines, permits_index_on, requested_indexes};
use crate::{
    ResolvedSnapshot, SnapshotDraft,
    analysis::{checks::test_own_run, indexes::diagnosis::admitted_catalog, waits::snapshot_with},
    engines::place::tests::shop::{self, Shop},
};
use culprit_check_kit::{
    Contributions, Scan, SharedCheck, index_findings::links::CatalogLinks, own_checks::OwnEvidence,
};
use culprit_model::{
    FileKind, IndexState,
    resources::{FileScope, SpaceUsage},
    workload::QueryFamily,
};
use culprit_mssql::plan_cache::PlanCacheUse;
use culprit_portable_roster::{
    AnyNativePlan,
    engine_ids::{MSSQL, POSTGRES, YUGABYTE},
};
use culprit_protocol::derived_diagnosis::responsibility::Responsibility;
use culprit_yugabyte_portable::plan::{DocdbMetrics, YugabytePlanFacts};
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
        for (_, check) in engine.checks() {
            let declaration = check.declaration();
            let runs = super::super::builtins().filter(|other| std::ptr::eq(other.declaration(), declaration)).count();
            assert_eq!(runs, 1, "{} has to run once", declaration.id);
            for other in roster.engines() {
                let (is_its_own, runs_on) = (&other.id() == engine.id(), other.id());
                assert_eq!(declaration.applies(other, &[]), is_its_own, "{} on {runs_on}", declaration.id);
            }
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

/// A check that expects nobody but a statement, because of the work that was measured, says which work that is. Without it
/// each of its findings would only suspect a statement whose part in the title is a measured number.
#[test]
fn every_check_about_the_work_of_a_statement_says_which_work_it_is() {
    let shows_no_work_of_one_statement = BTreeSet::from([
        // The shape of a plan, or a warning in it.
        "plan-insights",
        "plan-warnings",
        "tuning-advice",
        // Samples of sessions. Nobody measured how long they ran.
        "sampled-share",
        // Several statements together.
        "query-family",
        // The rows of the plan cache are found by their hash, and two statements can have the same.
        "memory-grant",
        "query-spills",
        // The table is what has to change.
        "lock-escalations",
        // Another transaction was first.
        "internal-retries",
        // Its runs differ, and what makes them differ isn't established.
        "parameter-sensitive",
    ]);
    let only_by_its_work: Responsibility = culprit_check_kit::who::MEASURED_STATEMENT;
    let Responsibility::OneOf { who: only_by_its_work, .. } = only_by_its_work else { panic!() };
    let silent: BTreeSet<_> = super::super::builtins()
        .map(|check| check.declaration())
        .filter(|declaration| {
            let expected =
                matches!(declaration.responsible, Responsibility::OneOf { who, .. } if who == only_by_its_work);
            expected && declaration.work.is_none()
        })
        .map(|declaration| declaration.id.as_str())
        .collect();
    assert_eq!(silent, shows_no_work_of_one_statement);
}

#[test]
fn an_engine_without_requests_of_its_own_neither_objects_nor_asks() {
    let snapshot = crate::analysis::waits::snapshot_with(POSTGRES);
    assert!(permits_index_on(&snapshot, "missing", "missing"));
    let links = CatalogLinks::new([]);
    scanned(&snapshot, |source, _| assert!(requested_indexes(source, source.plans(), &links).unwrap().is_empty()));
}

#[test]
fn what_only_the_engine_finds_follows_the_shared_findings_of_the_same_check() {
    let mut snapshot = crate::analysis::waits::snapshot_with(MSSQL);
    snapshot.query_families = vec![QueryFamily {
        key: "orders-by-state".into(),
        sample: "SELECT id FROM orders WHERE state IN ('open', 'held')".into(),
        variants: 22.0,
        executions: 30.0,
        total_time_ms: 100.0,
        cached_bytes: None,
        query_ids: Vec::new(),
    }];
    snapshot.mssql_mut().unwrap().plan_cache = Some(PlanCacheUse {
        single_use_plans: 10_000.0,
        total_plans: 12_000.0,
        single_use_bytes: 512.0 * 1024.0 * 1024.0,
        total_bytes: 768.0 * 1024.0 * 1024.0,
    });
    let found = test_own_run(&culprit_check_kit::workload_family::DECLARATION, &snapshot);
    let ids: Vec<_> = found.iter().map(|finding| finding.id.as_str()).collect();
    assert_eq!(ids, ["query-family:orders-by-state", "query-family:plan-cache"]);
}

/// Only a server that keeps an index after its build failed has something to add to the check for unused indexes. The
/// other shared checks stand alone on every engine.
#[test]
fn an_engine_adds_its_own_findings_to_a_shared_check_and_leaves_the_others_alone() {
    let unused = &*culprit_checks::indexes::unused::DECLARATION;
    for engine in engines() {
        let snapshot = snapshot_with(engine.id().clone());
        scanned(&snapshot, |source, base| {
            let supplied = Contributions::default();
            let scan = Scan::open(base, source.engine(), &supplied, source.policies()).unwrap();
            let context = CheckContext::new(source, &scan).unwrap();
            let adds = |check| !beside(check, unused, &context).unwrap().is_empty();
            let profile = source.engine().spec();
            let policy = profile.server_policy(&snapshot.server).unwrap();
            let keeps_failed_builds = profile.inactive_index_state(policy) == IndexState::Invalid;
            assert_eq!(adds(SharedCheck::UnusedIndex), keeps_failed_builds, "{}", engine.id());
            assert!(!adds(SharedCheck::DuplicateIndex), "{}", engine.id());
        });
    }
}

/// What a scan lends the checks of the made-up engine.
fn lent<R>(snapshot: &SnapshotDraft, read: impl FnOnce(&dyn OwnEvidence<'_, Shop>) -> R) -> R {
    let roster = culprit_portable_roster::builtin_roster();
    let source = ResolvedSnapshot::resolve(snapshot, &roster).unwrap();
    let inputs = crate::analysis::portable::ScanInputs::new(source).unwrap();
    let supplied = Contributions::default();
    let scan = inputs.scan(&supplied).unwrap();
    let context = CheckContext::new(source, &scan).unwrap();
    read(&Evidence { place: &shop::place(), context: &context, plans: source.plans() })
}

#[test]
fn a_statement_of_the_application_brings_its_plan_and_what_only_its_engine_read_from_it() {
    let mut snapshot = snapshot_with(YUGABYTE);
    let queries = &mut snapshot.workload.as_mut().unwrap().queries;
    queries.truncate(3);
    assert_eq!(queries.len(), 3);
    let docdb = DocdbMetrics { retries: Some(7.0), ..Default::default() };
    let own = YugabytePlanFacts { docdb: Some(docdb), ..Default::default() };
    queries[0].text = "SELECT * FROM pg_catalog.pg_stat_activity".into();
    queries[0].plan = None;
    queries[1].plan.as_mut().unwrap().set_native(Some(AnyNativePlan::Yugabyte(Box::new(own.clone())))).unwrap();
    queries[2].plan = None;
    lent(&snapshot, |evidence| {
        let statements = evidence.app_statements().unwrap();
        let positions: Vec<_> = statements.iter().map(|statement| statement.position).collect();
        assert_eq!(positions, [1, 2], "the first only watches the server");
        assert!(statements[0].plan.is_some());
        assert_eq!(statements[0].own, Some(&own));
        assert!(statements[1].plan.is_none() && statements[1].own.is_none());
    });
}

#[test]
fn a_check_reads_how_full_every_file_of_the_scan_is() {
    let mut snapshot = snapshot_with(YUGABYTE);
    let file = SpaceUsage {
        origin: None,
        name: "orders".into(),
        kind: FileKind::Data,
        scope: FileScope::Database,
        total_bytes: 100.0,
        used_bytes: 60.0,
        parts: Vec::new(),
        growth_enabled: None,
        limit_bytes: None,
        reuse_wait: None,
    };
    let before = lent(&snapshot, |evidence| evidence.spaces().len());
    snapshot.push_space(file);
    lent(&snapshot, |evidence| {
        let added: Vec<_> = evidence.spaces().iter().skip(before).map(|space| space.name.as_str()).collect();
        assert_eq!(added, ["orders"]);
    });
}

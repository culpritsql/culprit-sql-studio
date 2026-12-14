use super::{LockTotal, WaitSource, read_locks, wait_source};
use crate::WaitStat;
use culprit_model::waits::QueryWaitCoverage;
use culprit_model::{WorkloadKind, waits::WaitClass};

fn wait(class: WaitClass, ms: f64) -> WaitStat {
    WaitStat { mechanism: None, category: class.category().into(), wait_type: None, wait_ms: Some(ms), tasks: None }
}

#[test]
fn qualified_zero_depends_on_the_declared_class_instead_of_engine_identity() {
    let mut snapshot = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::MSSQL);
    for engine in culprit_portable_roster::builtin_roster().engines().map(|owner| owner.id()) {
        snapshot.server.engine = engine.clone();
        let mut query = crate::analysis::support::tests::sample();
        query.waits = vec![wait(WaitClass::Io, 1000.0)];
        assert_eq!(read_locks(&snapshot, &query), None);
        query.waits_coverage = Some(QueryWaitCoverage { classes: vec![WaitClass::Io], complete: true });
        assert_eq!(read_locks(&snapshot, &query), None);
        query.waits_coverage = Some(QueryWaitCoverage { classes: vec![WaitClass::Lock], complete: false });
        assert_eq!(read_locks(&snapshot, &query), None);
        query.waits_coverage.as_mut().unwrap().complete = true;
        assert_eq!(read_locks(&snapshot, &query).unwrap().total, LockTotal::Measured(0.0));
    }
}

#[test]
fn partial_or_malformed_coverage_keeps_observed_positive_lock_subtotals() {
    let snapshot = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::MSSQL);
    for coverage in [
        None,
        Some(QueryWaitCoverage { classes: vec![WaitClass::Lock], complete: false }),
        Some(QueryWaitCoverage { classes: vec![WaitClass::Io], complete: true }),
        Some(QueryWaitCoverage { classes: vec![WaitClass::Lock, WaitClass::Lock], complete: true }),
    ] {
        let mut query = crate::analysis::support::tests::sample();
        query.waits = vec![wait(WaitClass::Lock, 10.0), wait(WaitClass::Lock, 12.0)];
        query.waits_coverage = coverage;
        assert_eq!(read_locks(&snapshot, &query).unwrap().total, LockTotal::Observed(22.0));
    }
}

#[test]
fn a_native_timer_does_not_establish_whole_class_absence_without_qualification() {
    let snapshot = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::MYSQL);
    let mut query = crate::analysis::support::tests::sample();
    query.spread = Some(culprit_model::workload::Spread { lock_ms: Some(0.0), ..Default::default() });
    assert_eq!(read_locks(&snapshot, &query), None);
    query.spread.as_mut().unwrap().lock_ms = Some(15.0);
    assert_eq!(read_locks(&snapshot, &query).unwrap().total, LockTotal::Observed(15.0));
    query.waits_coverage = Some(QueryWaitCoverage { classes: vec![WaitClass::Lock], complete: true });
    assert_eq!(read_locks(&snapshot, &query).unwrap().total, LockTotal::Measured(15.0));
    query.spread.as_mut().unwrap().lock_ms = Some(0.0);
    assert_eq!(read_locks(&snapshot, &query).unwrap().total, LockTotal::Measured(0.0));
    for ms in [f64::NAN, f64::INFINITY, -1.0] {
        query.spread.as_mut().unwrap().lock_ms = Some(ms);
        query.waits = vec![wait(WaitClass::Lock, ms)];
        assert_eq!(read_locks(&snapshot, &query), None);
    }
}

#[test]
fn source_wording_requires_the_declared_workload_kind() {
    let mut snapshot = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::MSSQL);
    snapshot.workload.as_mut().unwrap().kind = None;
    assert_eq!(wait_source(&snapshot), WaitSource::Engine);
    snapshot.workload.as_mut().unwrap().kind = Some(WorkloadKind::IntervalHistory);
    let recorded = wait_source(&snapshot);
    assert!(matches!(recorded, WaitSource::IntervalHistory(_)));
    assert_eq!(recorded.label("server"), culprit_model::t!("provider.mssql.source.query_store"));
}

#[test]
fn an_interval_kind_cannot_borrow_a_foreign_wait_store_label() {
    let mut snapshot = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::POSTGRES);
    let workload = snapshot.workload.as_mut().unwrap();
    workload.kind = Some(WorkloadKind::IntervalHistory);
    workload.source = "Query Store".into();
    let recorded = wait_source(&snapshot);
    assert_eq!(recorded, WaitSource::Engine);
    assert_eq!(recorded.label("PostgreSQL"), "PostgreSQL");
}

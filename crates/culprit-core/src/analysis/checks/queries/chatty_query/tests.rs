use super::{ChattyQueryCheck, Finding};
use crate::SnapshotDraft as Snapshot;
use crate::WaitStat;
use culprit_model::waits::{QueryWaitCoverage, WaitClass};

fn counter() -> Snapshot {
    let mut snapshot = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::MSSQL);
    let workload = snapshot.workload.as_mut().unwrap();
    workload.queries.truncate(1);
    let query = &mut workload.queries[0];
    query.text = "UPDATE dbo.counters SET n = n + 1 OUTPUT inserted.n WHERE name = @P1".into();
    (query.executions, query.mean_time_ms, query.total_time_ms) = (30_000.0, 1.0, 30_000.0);
    query.rows = Some(30_000.0);
    query.rows_affected = None;
    query.first_seen = None;
    query.last_seen = None;
    query.waits.clear();
    query.waits_coverage = None;
    query.spread = None;
    workload.total_time_ms = query.total_time_ms;
    workload.total_executions = query.executions;
    workload.window_hours = Some(1.0);
    snapshot
}

fn wait(class: WaitClass, ms: f64) -> WaitStat {
    WaitStat { mechanism: None, category: class.category().into(), wait_type: None, wait_ms: Some(ms), tasks: None }
}

fn one_finding(snapshot: &Snapshot) -> Finding {
    let mut findings = crate::analysis::checks::test_kit_run(&ChattyQueryCheck, snapshot);
    assert_eq!(findings.len(), 1);
    findings.pop().unwrap()
}

#[test]
fn counter_advice_requires_the_incremented_column_in_the_native_return_expression() {
    let mut snapshot = counter();
    let statement = |snapshot: &mut Snapshot, sql: &str| {
        let query = &mut snapshot.workload.as_mut().unwrap().queries[0];
        query.text = sql.into();
        query.plan = None;
        one_finding(snapshot)
    };
    for text in [
        "UPDATE dbo.counters SET n = n + 1 OUTPUT inserted.status WHERE id = @P1",
        "UPDATE dbo.counters SET n = n + 1 OUTPUT deleted.n WHERE id = @P1",
        "UPDATE dbo.counters SET n = n + 1 OUTPUT inserted.n + 1 WHERE id = @P1",
        "UPDATE dbo.counters SET n = n + 1 /* OUTPUT inserted.n */ WHERE id = @P1",
        "UPDATE dbo.counters SET n = n + 1 WHERE label = 'OUTPUT inserted.n'",
        "UPDATE dbo.counters SET n = n + 1 WHERE id = @P1 RETURNING n",
        "UPDATE dbo.counters SET n = LAST_INSERT_ID(n + 1) WHERE id = @P1",
        "UPDATE dbo.counters SET n = other.n + 1 OUTPUT inserted.n FROM dbo.other AS other",
        "UPDATE dbo.counters SET n = n + 1 OUTPUT inserted.n INTO dbo.history WHERE id = @P1",
        "UPDATE dbo.counters SET n = n + 1 OUTPUT inserted.n; DELETE FROM dbo.notes",
    ] {
        let finding = statement(&mut snapshot, text);
        assert!(finding.summary.contains("small updates"), "{text}: {}", finding.summary);
        assert!(!finding.summary.contains("returns the new value"), "{text}");
    }

    for text in [
        "UPDATE dbo.counters SET n += 1 OUTPUT inserted.n WHERE id = @P1",
        "UPDATE dbo.counters SET n = dbo.counters.n /* add */ + 1 OUTPUT inserted.n WHERE id = @P1",
    ] {
        let finding = statement(&mut snapshot, text);
        assert!(
            finding.summary.contains("adds to n in one row of counters and returns the new value"),
            "{text}: {}",
            finding.summary
        );
    }
}

#[test]
fn a_sparse_other_class_never_adds_zero_lock_time_to_a_counter_finding() {
    let mut snapshot = counter();
    snapshot.workload.as_mut().unwrap().queries[0].waits = vec![wait(WaitClass::Io, 1000.0)];
    let finding = one_finding(&snapshot);
    assert!(!finding.summary.contains("lock waits"), "{}", finding.summary);
}

#[test]
fn the_decision_keeps_qualified_zero_separate_from_observed_positive_lock_time() {
    let mut snapshot = counter();
    snapshot.workload.as_mut().unwrap().queries[0].waits_coverage =
        Some(QueryWaitCoverage { classes: vec![WaitClass::Lock], complete: true });
    let finding = one_finding(&snapshot);
    assert!(finding.summary.contains("recorded 0 ms of lock waits"), "{}", finding.summary);

    let query = &mut snapshot.workload.as_mut().unwrap().queries[0];
    query.waits_coverage.as_mut().unwrap().complete = false;
    query.waits = vec![wait(WaitClass::Lock, 1000.0)];
    let finding = one_finding(&snapshot);
    assert!(finding.summary.contains("At least 1.0 s of lock waits"), "{}", finding.summary);
    assert!(finding.summary.contains("incomplete"), "{}", finding.summary);
}

#[test]
fn a_successful_native_projection_does_not_assign_query_store_from_sql_server_identity() {
    let mut snapshot = counter();
    let workload = snapshot.workload.as_mut().unwrap();
    workload.kind = None;
    workload.queries[0].waits_coverage = Some(QueryWaitCoverage { classes: vec![WaitClass::Lock], complete: true });
    let finding = one_finding(&snapshot);
    assert!(finding.summary.contains("SQL Server counted 0 ms of lock waits"), "{}", finding.summary);
    assert!(!finding.summary.contains("Query Store recorded"), "{}", finding.summary);
}

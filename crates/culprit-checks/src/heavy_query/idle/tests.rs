use culprit_check_kit::test_support::ScanFixture;

use super::*;

/// A one-second run with next to no CPU, and what it read.
fn idle(reads_per_run: f64, unit: ReadUnit) -> Option<IdleKind> {
    let fixture = ScanFixture::healthy()
        .query("wait", "SELECT total FROM app.orders WHERE id = 7", |query| {
            query.executions = 10.0;
            query.mean_time_ms = 1_000.0;
            query.total_time_ms = 10_000.0;
            query.cpu_time_ms = Some(100.0);
            query.logical_reads = Some(reads_per_run * query.executions);
        })
        .admit();
    let workload = fixture.base().fields().workload.as_ref().unwrap();
    idle_time(WaitSource::Engine, &workload.queries[0], unit).map(|idle| idle.kind())
}

/// Reading may explain at most a tenth of a run that is called idle.
#[test]
fn a_row_costs_a_millisecond_and_a_page_ten() {
    for (reads, unit, expected) in [
        (99.0, ReadUnit::RowsExamined, Some(IdleKind::Unknown)),
        (100.0, ReadUnit::RowsExamined, None),
        (99.0, ReadUnit::RowsRead, Some(IdleKind::Unknown)),
        (100.0, ReadUnit::RowsRead, None),
        (9.0, ReadUnit::Pages, Some(IdleKind::Unknown)),
        (10.0, ReadUnit::Pages, None),
    ] {
        assert_eq!(idle(reads, unit), expected, "{reads} {unit:?} a run");
    }
}

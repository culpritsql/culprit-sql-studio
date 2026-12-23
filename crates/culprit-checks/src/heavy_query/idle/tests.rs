use culprit_check_kit::test_support::ScanFixture;

use super::*;
use culprit_model::workload::StatementTemporaryWork;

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

/// A second of a statement that ran ten times, with this much CPU and these recorded waits.
fn waiting(cpu_ms: Option<f64>, waits: &[(WaitClass, f64)]) -> QueryStat {
    let mut fixture = None;
    ScanFixture::healthy().query("wait", "SELECT total FROM app.orders WHERE id = 7", |query| {
        (query.executions, query.mean_time_ms, query.total_time_ms) = (10.0, 1_000.0, 10_000.0);
        query.cpu_time_ms = cpu_ms;
        query.waits = waits
            .iter()
            .map(|(class, wait_ms)| culprit_model::waits::WaitStat {
                mechanism: None,
                category: Some(*class),
                wait_type: None,
                wait_ms: Some(*wait_ms),
                tasks: None,
            })
            .collect();
        fixture = Some(query.clone());
    });
    fixture.unwrap()
}

fn kind_of(query: &QueryStat) -> Option<IdleKind> {
    idle_time(WaitSource::Engine, query, ReadUnit::Pages).map(|idle| idle.kind())
}

/// A wait explains idle time from a quarter of the run, and only with a CPU time that leaves room for it.
#[test]
fn a_recorded_wait_explains_time_without_work() {
    let kind = |cpu, waits: &[_]| kind_of(&waiting(cpu, waits));
    assert_eq!(kind(Some(1_999.0), &[(WaitClass::Lock, 2_500.0)]), Some(IdleKind::Locks));
    assert_eq!(kind(Some(2_000.0), &[(WaitClass::Lock, 2_500.0)]), None);
    assert_eq!(kind(Some(0.0), &[(WaitClass::Lock, 2_499.0)]), None);
    assert_eq!(kind(None, &[(WaitClass::Lock, 9_000.0)]), None, "its CPU time wasn't measured");
    assert_eq!(kind(Some(-1.0), &[(WaitClass::Lock, 9_000.0)]), None);
    assert_eq!(kind(Some(0.0), &[(WaitClass::Network, 3_000.0)]), Some(IdleKind::Client));
    assert_eq!(kind(Some(0.0), &[(WaitClass::Memory, 3_000.0)]), Some(IdleKind::Memory));
    assert_eq!(kind(Some(0.0), &[(WaitClass::Latch, 3_000.0)]), Some(IdleKind::Latch));
    let both = [(WaitClass::Lock, 3_000.0), (WaitClass::Network, 4_000.0), (WaitClass::Cpu, 9_000.0)];
    assert_eq!(kind(Some(0.0), &both), Some(IdleKind::Client), "the largest wait that isn't for a CPU");
}

/// Storage, the log and compiling have checks of their own, so little CPU isn't called waiting for something unknown.
#[test]
fn a_wait_with_its_own_check_is_left_to_it() {
    for class in [WaitClass::Io, WaitClass::Log, WaitClass::Parallelism, WaitClass::Compilation] {
        let mut query = waiting(Some(0.0), &[(class, 3_000.0)]);
        query.logical_reads = Some(10.0);
        assert_eq!(kind_of(&query), None, "{class:?}");
        query.waits.clear();
        assert_eq!(kind_of(&query), Some(IdleKind::Unknown));
    }
}

/// A run under a tenth of a second is too short to explain.
#[test]
fn only_a_long_run_is_worth_explaining() {
    let at = |mean_ms: f64, total_ms: f64| {
        let mut query = waiting(Some(0.0), &[]);
        (query.mean_time_ms, query.total_time_ms, query.logical_reads) = (mean_ms, total_ms, Some(0.0));
        kind_of(&query)
    };
    assert_eq!((at(100.0, 1_000.0), at(99.0, 990.0)), (Some(IdleKind::Unknown), None));
    assert_eq!((at(100.0, 0.0), at(f64::NAN, 1_000.0), at(100.0, f64::INFINITY)), (None, None, None));
}

/// The source's own lock time decides from half of the run, whatever its CPU.
#[test]
fn lock_time_the_source_recorded_is_enough() {
    let at = |lock_ms: f64| {
        let mut query = waiting(None, &[]);
        query.spread = Some(culprit_model::workload::Spread { lock_ms: Some(lock_ms), ..Default::default() });
        kind_of(&query)
    };
    assert_eq!((at(5_000.0), at(4_999.0), at(f64::NAN)), (Some(IdleKind::Locks), None, None));
}

/// Work on temporary files explains a run that reads few pages.
#[test]
fn temporary_work_is_not_waiting() {
    let mut query = waiting(Some(0.0), &[]);
    query.logical_reads = Some(10.0);
    let with = |query: &QueryStat, work| {
        let mut query = query.clone();
        query.temporary_work = Some(work);
        kind_of(&query)
    };
    let blocks = |read: Option<u64>| StatementTemporaryWork::BlockIo {
        source: "fixture".into(),
        bytes_per_block: None,
        read_blocks: read.map(culprit_model::Counter::new),
        written_blocks: None,
        read_time_ms: None,
        write_time_ms: None,
    };
    assert_eq!(with(&query, blocks(None)), None, "nothing says it did none");
    assert_eq!(with(&query, blocks(Some(0))), Some(IdleKind::Unknown));
    assert_eq!(with(&query, blocks(Some(1))), None);
}

#[test]
fn a_call_that_waits_is_known_by_its_name() {
    let kind = |text: &str| {
        let mut query = waiting(None, &[]);
        (query.text, query.mean_time_ms) = (text.into(), 1.0);
        kind_of(&query)
    };
    for sleep in ["SELECT pg_sleep(5)", "SELECT SLEEP (5)", "WAITFOR DELAY '00:00:05'", "waitfor  time '10:00'"] {
        assert_eq!(kind(sleep), Some(IdleKind::Sleep), "{sleep}");
    }
    for lock in ["SELECT GET_LOCK('a', 1)", "EXEC sp_getapplock @Resource = 'a'", "SELECT pg_advisory_xact_lock(1)"] {
        assert_eq!(kind(lock), Some(IdleKind::AppLock), "{lock}");
    }
    assert_eq!(kind("SELECT oversleep(5)"), None);
}

/// The largest wait of at least half the run is the one to explain.
#[test]
fn the_dominant_wait_takes_half_of_the_run() {
    let on = |waits: &[_]| dominant_wait(&waiting(None, waits)).map(|wait| wait.on);
    assert_eq!(on(&[(WaitClass::Io, 5_000.0)]), Some(WaitOn::Storage));
    assert_eq!(on(&[(WaitClass::Io, 4_999.0)]), None);
    assert_eq!(on(&[(WaitClass::Io, 5_000.0), (WaitClass::Log, 6_000.0)]), Some(WaitOn::Log));
    assert_eq!(on(&[(WaitClass::Cpu, 9_000.0), (WaitClass::Latch, 5_000.0)]), Some(WaitOn::Latches));
    assert_eq!(on(&[(WaitClass::Io, f64::INFINITY)]), None);
    let mut empty = waiting(None, &[(WaitClass::Io, 5_000.0)]);
    empty.total_time_ms = 0.0;
    assert!(dominant_wait(&empty).is_none());
    empty.total_time_ms = f64::NAN;
    assert!(dominant_wait(&empty).is_none());
}

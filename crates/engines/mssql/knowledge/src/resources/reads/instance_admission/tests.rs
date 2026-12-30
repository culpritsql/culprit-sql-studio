use super::*;
use crate::resources::reads::history::fixture::instance_pressure_row;
use crate::row::{NativeRow, Val, replace};
use crate::session::{ReadError, scripted::FakeRead};
use culprit_model::LimitedResource::{self, Cpu, DataReads, LogWrites, MemoryGrants, ServerMemory, Workers};
use culprit_protocol::recipes::ReadUse;

fn admit(point: &InstancePressurePoint, uses: ReadUse) -> culprit_model::Result<()> {
    point.check(uses).report_to(&mut FakeRead::new(vec![])).map_err(ReadError::into_error)
}

#[tokio::test]
async fn healthy_native_instance_point_uses_one_read_without_azure_percentages_or_retry() {
    let mut reader = FakeRead::new(vec![Ok(vec![instance_pressure_row()])]);
    let point = read_instance_pressure(&mut reader).await.unwrap();
    assert_eq!(point.observed_at, "2026-11-18T12:00:00.000000000Z");
    assert!(point.is_complete());
    assert!(admit(&point, ReadUse::EVERYTHING).is_ok());
    assert_eq!(reader.calls.len(), 1);
    assert_eq!(reader.calls[0].limit, 1);
    assert!(reader.calls[0].parameters.is_empty());
    assert_eq!(reader.closed, 0, "the enclosing original source retains native shutdown ownership");
    let sql = &reader.calls[0].sql;
    for native in [
        "sys.dm_os_schedulers",
        "sys.dm_os_process_memory",
        "sys.dm_os_sys_memory",
        "sys.dm_exec_query_memory_grants",
        "sys.dm_io_pending_io_requests",
        "sys.dm_os_workers",
        "sys.dm_os_sys_info",
    ] {
        assert_eq!(sql.matches(native).count(), 1, "one bounded population per native DMV");
    }
    for forbidden in [
        // Costs seconds while a thousand sessions wait for one lock.
        "sys.dm_os_waiting_tasks",
        "sys.dm_db_resource_stats",
        "io_pending_ms_ticks",
        "sys.dm_exec_sql_text",
        "sys.dm_exec_query_plan",
        "ORDER BY",
        "COALESCE",
        "ISNULL",
    ] {
        assert!(!sql.contains(forbidden));
    }
    assert!(sql.contains("TOP(1025)") && sql.matches("TOP(257)").count() == 3 && sql.matches("TOP(2)").count() == 2);
    assert!(sql.ends_with("OPTION(MAXDOP 1)"));
}

/// What changes in a read, and what the changed numbers measure.
type AtLimit = (Vec<(&'static str, Val)>, &'static [LimitedResource]);

/// One change at a time that puts a number at its limit.
fn full() -> [AtLimit; 9] {
    [
        (vec![("runnable_tasks", Val::Int(2))], &[Cpu]),
        (vec![("worker_queue", Val::Int(1))], &[Workers]),
        (vec![("failed_worker_creations", Val::Int(1))], &[Workers]),
        (vec![("process_physical_low", Val::Int(1))], &[MemoryGrants]),
        (vec![("process_virtual_low", Val::Int(1))], &[ServerMemory]),
        (vec![("system_memory_low", Val::Int(1))], &[ServerMemory]),
        (vec![("grant_rows", Val::Int(1)), ("grant_waiters", Val::Int(1))], &[MemoryGrants]),
        // Both can be for the data as well as for the log.
        (vec![("pending_io_rows", Val::Int(32)), ("os_pending_io", Val::Int(32))], &[DataReads, LogWrites]),
        (
            vec![
                ("io_waiter_population_rows", Val::Int(1)),
                ("io_waiter_rows", Val::Int(1)),
                ("longest_io_related_wait_ms", Val::Int(1000)),
            ],
            &[DataReads, LogWrites],
        ),
    ]
}

#[tokio::test]
async fn every_native_pressure_dimension_refuses_optional_work_independently() {
    for (changes, resources) in full() {
        let mut reader = FakeRead::new(vec![Ok(vec![replace(&instance_pressure_row(), &changes)])]);
        let refused = admit_instance_resources(&mut reader).await.unwrap_err();
        assert_eq!(refused.stop(), Some(CollectionStop::Pressure));
        let reading = refused.into_error().diagnostic().unwrap().pressure.clone().unwrap();
        let (metric, Val::Int(value)) = changes.last().unwrap() else { panic!("a native count") };
        assert_eq!((reading.metric.as_deref(), reading.resource), (Some(*metric), resources.first().copied()));
        // The server's own flags have no limit of Culprit's.
        let limit = (!metric.ends_with("_low")).then_some(*value as f64);
        assert_eq!((reading.value, reading.limit), (Some(*value as f64), limit), "each stands at its limit");
        assert_eq!((reader.calls.len(), reader.measured_loads.passed.as_slice()), (1, [].as_slice()));
    }
}

/// So the question about a shortage is asked while it lasts, and the others still wait for that load.
#[tokio::test]
async fn a_server_that_is_short_of_one_resource_answers_the_reads_that_add_nothing_to_it() {
    const NOTHING: ReadUse = ReadUse {
        workers: false,
        data_reads: false,
        log_writes: false,
        memory_grants: false,
        may_run_at_high_cpu: false,
    };
    let uses = |resource| ReadUse {
        workers: resource == Workers,
        data_reads: resource == DataReads,
        log_writes: resource == LogWrites,
        memory_grants: resource == MemoryGrants,
        may_run_at_high_cpu: false,
    };
    for (changes, resources) in full() {
        let row = replace(&instance_pressure_row(), &changes);
        let mut reader = FakeRead::new(vec![Ok(vec![row.clone()])]).declaring(NOTHING);
        let answered = admit_instance_resources(&mut reader).await.is_ok();
        assert_eq!(answered, !resources.iter().any(|resource| NOTHING.adds_to(*resource)), "{changes:?}");
        let full = |load: &&culprit_model::MeasuredLoad| resources.contains(&load.resource);
        assert_eq!(reader.measured_loads.passed.iter().find(full), None, "{changes:?}");
        assert_eq!(reader.measured_loads.passed.len(), if answered { 6 - resources.len() } else { 0 });
        let high: Vec<_> = reader.measured_loads.high.iter().filter_map(|reading| reading.resource).collect();
        assert_eq!(high, resources, "{changes:?}");
        assert!(reader.measured_loads.is_valid());
        for resource in [Workers, DataReads, LogWrites, MemoryGrants] {
            let mut reader = FakeRead::new(vec![Ok(vec![row.clone()])]).declaring(uses(resource));
            let expected = answered && !resources.contains(&resource);
            assert_eq!(admit_instance_resources(&mut reader).await.is_ok(), expected, "{changes:?} {resource:?}");
        }
    }
}

#[tokio::test]
async fn documented_wait_and_os_pending_counts_keep_their_independent_thresholds() {
    let row = replace(
        &instance_pressure_row(),
        &[
            ("runnable_tasks", Val::Int(1)),
            ("pending_io_rows", Val::Int(31)),
            ("os_pending_io", Val::Int(31)),
            ("io_waiter_population_rows", Val::Int(1)),
            ("io_waiter_rows", Val::Int(1)),
            ("longest_io_related_wait_ms", Val::Int(999)),
        ],
    );
    let mut reader = FakeRead::new(vec![Ok(vec![row])]);
    assert!(admit_instance_resources(&mut reader).await.is_ok());
    // OS-completed work awaiting SQL completion is not a native storage-pending queue or inferred I/O age.
    let row = replace(
        &instance_pressure_row(),
        &[("pending_io_rows", Val::Int(32)), ("completion_pending_io", Val::Int(32))],
    );
    let mut reader = FakeRead::new(vec![Ok(vec![row])]);
    let point = read_instance_pressure(&mut reader).await.unwrap();
    assert_eq!(point.pending_io.os_pending, Some(0));
    assert_eq!(point.pending_io.completion_pending, Some(32));
    assert!(admit(&point, ReadUse::EVERYTHING).is_ok());
}

#[tokio::test]
async fn bounded_overflow_and_missing_native_populations_cannot_be_admitted() {
    for changes in [
        vec![("scheduler_population_rows", Val::Int(1025))],
        vec![("scheduler_rows", Val::Int(0))],
        vec![
            ("process_memory_rows", Val::Int(0)),
            ("process_physical_low", Val::Null),
            ("process_virtual_low", Val::Null),
            ("process_physical_used_kib", Val::Null),
            ("process_virtual_committed_kib", Val::Null),
            ("process_virtual_available_kib", Val::Null),
        ],
        vec![
            ("process_memory_rows", Val::Int(2)),
            ("process_physical_low", Val::Null),
            ("process_virtual_low", Val::Null),
            ("process_physical_used_kib", Val::Null),
            ("process_virtual_committed_kib", Val::Null),
            ("process_virtual_available_kib", Val::Null),
        ],
        vec![
            ("system_memory_rows", Val::Int(0)),
            ("system_memory_low", Val::Null),
            ("system_total_kib", Val::Null),
            ("system_available_kib", Val::Null),
        ],
        vec![
            ("system_memory_rows", Val::Int(2)),
            ("system_memory_low", Val::Null),
            ("system_total_kib", Val::Null),
            ("system_available_kib", Val::Null),
        ],
        vec![("grant_rows", Val::Int(257)), ("grant_waiters", Val::Int(257))],
        vec![("pending_io_rows", Val::Int(257)), ("completion_pending_io", Val::Int(257))],
        vec![
            ("io_waiter_population_rows", Val::Int(257)),
            ("io_waiter_rows", Val::Int(257)),
            ("longest_io_related_wait_ms", Val::Int(1)),
        ],
    ] {
        let mut reader = FakeRead::new(vec![Ok(vec![replace(&instance_pressure_row(), &changes)])]);
        let point = read_instance_pressure(&mut reader).await.unwrap();
        assert!(!point.is_complete());
        assert_eq!(
            CollectionStop::from_error(&admit(&point, ReadUse::EVERYTHING).unwrap_err()),
            CollectionStop::PressureUnavailable
        );
        assert_eq!(reader.calls.len(), 1);
    }
}

#[tokio::test]
async fn native_null_flags_and_partial_summaries_remain_unknown_with_accessible_positives() {
    for changes in [
        vec![("failed_worker_creations", Val::Null), ("scheduler_invalid", Val::Int(1))],
        vec![("runnable_tasks", Val::Null), ("scheduler_invalid", Val::Int(1))],
        vec![("worker_queue", Val::Null), ("scheduler_invalid", Val::Int(1))],
        vec![("process_physical_low", Val::Null), ("process_memory_invalid", Val::Int(1))],
        vec![("process_virtual_low", Val::Null), ("process_memory_invalid", Val::Int(1))],
        vec![("system_memory_low", Val::Null), ("system_memory_invalid", Val::Int(1))],
        vec![
            ("pending_io_rows", Val::Int(1)),
            ("pending_io_invalid", Val::Int(1)),
            ("os_pending_io", Val::Null),
            ("completion_pending_io", Val::Null),
        ],
        vec![
            ("io_waiter_population_rows", Val::Int(1)),
            ("io_waiter_rows", Val::Int(1)),
            ("io_waiter_unknown_durations", Val::Int(1)),
            ("longest_io_related_wait_ms", Val::Null),
        ],
    ] {
        let mut reader = FakeRead::new(vec![Ok(vec![replace(&instance_pressure_row(), &changes)])]);
        let point = read_instance_pressure(&mut reader).await.unwrap();
        assert_eq!(point.memory.physical_used_kib, Some(32768));
        assert_eq!(
            CollectionStop::from_error(&admit(&point, ReadUse::EVERYTHING).unwrap_err()),
            CollectionStop::PressureUnavailable
        );
    }
}

#[tokio::test]
async fn optional_native_memory_detail_keeps_exact_large_zero_and_null_without_replacing_flags() {
    let row = replace(
        &instance_pressure_row(),
        &[
            ("process_physical_used_kib", Val::Int(9007199254740993)),
            ("process_virtual_committed_kib", Val::Int(0)),
            ("process_virtual_available_kib", Val::Null),
            ("system_total_kib", Val::Null),
            ("system_available_kib", Val::Int(0)),
        ],
    );
    let mut reader = FakeRead::new(vec![Ok(vec![row])]);
    let point: InstancePressurePoint = read_instance_pressure(&mut reader).await.unwrap();
    assert_eq!(point.memory.physical_used_kib, Some(9007199254740993));
    assert_eq!(point.memory.virtual_committed_kib, Some(0));
    assert_eq!(point.memory.virtual_available_kib, None);
    assert_eq!(point.memory.system_total_kib, None);
    assert_eq!(point.memory.system_available_kib, Some(0));
    assert!(admit(&point, ReadUse::EVERYTHING).is_ok());
    let row = replace(
        &instance_pressure_row(),
        &[
            ("process_physical_used_kib", Val::Null),
            ("process_virtual_committed_kib", Val::Null),
            ("process_virtual_available_kib", Val::Null),
            ("system_total_kib", Val::Null),
            ("system_available_kib", Val::Null),
            ("system_memory_low", Val::Int(1)),
        ],
    );
    let mut reader = FakeRead::new(vec![Ok(vec![row])]);
    assert_eq!(admit_instance_resources(&mut reader).await.unwrap_err().stop(), Some(CollectionStop::Pressure));
}

#[tokio::test]
async fn malformed_shape_types_clock_or_incoherent_native_counts_fail_closed() {
    for changes in [
        vec![("observed_at", Val::Null)],
        vec![("observed_at", Val::Text("not-a-native-clock".into()))],
        vec![("runnable_tasks", Val::Int(-1))],
        vec![("runnable_tasks", Val::Float(0.0))],
        vec![("runnable_tasks", Val::Text("0".into()))],
        vec![("system_memory_low", Val::Int(2))],
        vec![("process_physical_used_kib", Val::Int(-1))],
        vec![("scheduler_rows", Val::Int(1026))],
        vec![("process_memory_rows", Val::Int(3))],
        vec![("failed_worker_creations", Val::Int(3))],
        vec![("pending_io_rows", Val::Int(1))],
        vec![("longest_io_related_wait_ms", Val::Int(1))],
        vec![("io_waiter_unknown_durations", Val::Int(1))],
    ] {
        let mut reader = FakeRead::new(vec![Ok(vec![replace(&instance_pressure_row(), &changes)])]);
        assert_eq!(
            admit_instance_resources(&mut reader).await.unwrap_err().stop(),
            Some(CollectionStop::PressureUnavailable)
        );
        assert_eq!(reader.calls.len(), 1);
    }
    let fields = instance_pressure_row();
    let missing = NativeRow::of(
        &fields
            .columns()
            .filter(|(name, _)| *name != "process_physical_low")
            .map(|(name, value)| (name, value.clone()))
            .collect::<Vec<_>>(),
    );
    for rows in [vec![], vec![fields.clone(), fields.clone()], vec![missing]] {
        let mut reader = FakeRead::new(vec![Ok(rows)]);
        assert_eq!(
            admit_instance_resources(&mut reader).await.unwrap_err().stop(),
            Some(CollectionStop::PressureUnavailable)
        );
    }
}

#[tokio::test]
async fn denied_missing_and_all_lifecycle_stops_remain_fail_closed_without_followup_or_close() {
    let denied =
        culprit_model::Error::new(culprit_model::ErrorCode::PermissionDenied, "controlled native visibility denial");
    let mut reader = FakeRead::new(vec![Err(ReadError::Source(denied))]);
    assert!(
        matches!(admit_instance_resources(&mut reader).await,Err(ReadError::Source(error)) if error.code==culprit_model::ErrorCode::PermissionDenied)
    );
    assert_eq!(reader.calls.len(), 1);
    for stop in [
        CollectionStop::Cancelled,
        CollectionStop::CancellationUnconfirmed,
        CollectionStop::TimedOut,
        CollectionStop::QueryLimit,
        CollectionStop::ByteLimit,
        CollectionStop::SourceChanged,
    ] {
        let mut reader = FakeRead::new(vec![Err(ReadError::Stopped(stop))]);
        assert!(matches!(admit_instance_resources(&mut reader).await,Err(ReadError::Stopped(actual)) if actual==stop));
        assert_eq!(reader.calls.len(), 1);
        assert_eq!(reader.closed, 0);
    }
    let mut reader = FakeRead::new(vec![Err(ReadError::Stopped(CollectionStop::RowLimit))]);
    assert_eq!(
        admit_instance_resources(&mut reader).await.unwrap_err().stop(),
        Some(CollectionStop::PressureUnavailable)
    );
}

#[test]
fn native_population_caps_precede_all_classification_and_aggregation() {
    let query = instance_pressure_sql();
    let filters = query.matches("WHERE").count();
    assert_eq!(filters, 1, "a filter can scan any number of other rows before TOP, and only the workers have a bound");
    for raw_population in [
        "FROM (SELECT TOP(1025) status,is_online,runnable_tasks_count,work_queue_count,failed_to_create_worker FROM sys.dm_os_schedulers) native",
        "FROM (SELECT TOP(257) grant_time FROM sys.dm_exec_query_memory_grants) native",
    ] {
        assert!(query.contains(raw_population), "TOP must apply to the raw native population before classification");
    }
    assert!(
        query
            .contains("COUNT_BIG(*) AS grant_rows,COUNT_BIG(CASE WHEN grant_time IS NULL THEN 1 END) AS grant_waiters")
    );
    assert!(query.contains("COUNT_BIG(*) AS io_waiter_population_rows"));
    assert!(query.contains("COUNT_BIG(*) AS scheduler_population_rows"));
}

#[tokio::test]
async fn a_quiet_matching_prefix_never_hides_an_oversized_full_native_population() {
    for changes in [
        vec![("scheduler_population_rows", Val::Int(1025))],
        vec![("grant_rows", Val::Int(257))],
        vec![("io_waiter_population_rows", Val::Int(257))],
    ] {
        let mut reader = FakeRead::new(vec![Ok(vec![replace(&instance_pressure_row(), &changes)])]);
        let point = read_instance_pressure(&mut reader).await.unwrap();
        assert_eq!(point.grant_waiters, 0);
        assert_eq!(point.io_waits.observed_rows, 0);
        assert_eq!(point.io_waits.longest_wait_ms, None);
        assert!(!point.is_complete());
        assert_eq!(
            CollectionStop::from_error(&admit(&point, ReadUse::EVERYTHING).unwrap_err()),
            CollectionStop::PressureUnavailable
        );
        assert_eq!(reader.calls.len(), 1);
    }
}

#[tokio::test]
async fn complete_unrelated_native_populations_keep_independent_matching_counts() {
    let row = replace(
        &instance_pressure_row(),
        &[
            ("scheduler_population_rows", Val::Int(8)),
            ("grant_rows", Val::Int(256)),
            ("io_waiter_population_rows", Val::Int(256)),
        ],
    );
    let mut reader = FakeRead::new(vec![Ok(vec![row])]);
    let point = read_instance_pressure(&mut reader).await.unwrap();
    assert_eq!(point.schedulers.population_rows, 8);
    assert_eq!(point.schedulers.observed_rows, 2);
    assert_eq!(point.grant_rows, 256);
    assert_eq!(point.grant_waiters, 0);
    assert_eq!(point.io_waits.population_rows, 256);
    assert_eq!(point.io_waits.observed_rows, 0);
    assert!(point.is_complete());
    assert!(admit(&point, ReadUse::EVERYTHING).is_ok());
}

#[tokio::test]
async fn unknown_metadata_in_an_unmatched_native_task_prefix_is_still_unavailable() {
    for unknown in ["io_waiter_unknown_types", "io_waiter_unknown_durations"] {
        let row =
            replace(&instance_pressure_row(), &[("io_waiter_population_rows", Val::Int(1)), (unknown, Val::Int(1))]);
        let mut reader = FakeRead::new(vec![Ok(vec![row])]);
        let point = read_instance_pressure(&mut reader).await.unwrap();
        assert_eq!(point.io_waits.observed_rows, 0);
        assert_eq!(
            CollectionStop::from_error(&admit(&point, ReadUse::EVERYTHING).unwrap_err()),
            CollectionStop::PressureUnavailable
        );
    }
}

/// Hundreds of tasks wait for a lock or for a worker during just the incidents that somebody has to explain. They aren't
/// judged, so they must not take the places of those that are. An idle worker still names the last wait of its last task.
#[test]
fn only_a_task_whose_wait_is_judged_or_unknown_takes_a_place_among_the_waiting_ones() {
    let query = instance_pressure_sql();
    let (_, from) = query.split_once("FROM sys.dm_os_workers worker CROSS JOIN sys.dm_os_sys_info clock").unwrap();
    let (taken, rest) = from.split_once(") native").unwrap();
    let judged = |text: &str| text.split_once("wait_type IN(").unwrap().1.split_once(')').unwrap().0.to_owned();
    let taken_waits = judged(taken);
    assert_eq!(
        taken.split_whitespace().collect::<Vec<_>>().join(" "),
        format!(
            "WHERE worker.task_address IS NOT NULL AND worker.state=N'SUSPENDED' AND (worker.last_wait_type IS NULL \
             OR LEN(worker.last_wait_type)=0 OR worker.last_wait_type IN({taken_waits}))"
        )
    );
    assert_eq!(judged(rest), taken_waits, "what is judged is what is read");
    for wait in
        ["PAGEIOLATCH_SH", "PAGEIOLATCH_EX", "PAGEIOLATCH_UP", "IO_COMPLETION", "ASYNC_IO_COMPLETION", "WRITELOG"]
    {
        assert!(taken_waits.contains(&format!("N'{wait}'")), "{wait}");
    }
}

/// The clock is read before some of the workers. A negative time would count as unknown, and nothing would be read then.
/// Only a worker that doesn't say when its wait began is unknown.
#[test]
fn a_wait_that_begins_after_the_clock_was_read_has_lasted_for_no_time() {
    let query = instance_pressure_sql();
    let (_, from) = query.split_once("worker.last_wait_type AS wait_type,").unwrap();
    let (duration, _) = from.split_once(" AS wait_duration_ms").unwrap();
    assert_eq!(
        duration.split_whitespace().collect::<Vec<_>>().join(" "),
        "CASE WHEN worker.wait_started_ms_ticks BETWEEN 1 AND clock.ms_ticks \
         THEN clock.ms_ticks-worker.wait_started_ms_ticks WHEN worker.wait_started_ms_ticks IS NOT NULL THEN 0 END"
    );
}

/// 300 tasks that wait for a lock aren't in the census, so its load is known. As many that wait for I/O don't fit, and
/// an unknown load stops also the read that adds to nothing.
#[tokio::test]
async fn a_blocked_server_has_a_known_load_and_more_waits_for_io_than_fit_make_it_unknown() {
    let waits = |tasks: i64, longest| {
        let longest = ("longest_io_related_wait_ms", longest);
        [("io_waiter_population_rows", Val::Int(tasks)), ("io_waiter_rows", Val::Int(tasks)), longest]
    };
    let nothing = ReadUse {
        workers: false,
        data_reads: false,
        log_writes: false,
        memory_grants: false,
        may_run_at_high_cpu: false,
    };
    for (changes, everything, frugal) in [
        (waits(0, Val::Null), Ok(()), Ok(())),
        (waits(256, Val::Int(999)), Ok(()), Ok(())),
        (waits(256, Val::Int(1000)), Err(CollectionStop::Pressure), Ok(())),
        (waits(257, Val::Int(1)), Err(CollectionStop::PressureUnavailable), Err(CollectionStop::PressureUnavailable)),
    ] {
        let mut reader = FakeRead::new(vec![Ok(vec![replace(&instance_pressure_row(), &changes)])]);
        let point = read_instance_pressure(&mut reader).await.unwrap();
        let answer = |uses| admit(&point, uses).map_err(|error| CollectionStop::from_error(&error));
        assert_eq!((answer(ReadUse::EVERYTHING), answer(nothing)), (everything, frugal), "{changes:?}");
    }
}

#[tokio::test]
async fn a_read_that_goes_anyway_reports_what_the_instance_has_too_little_of() {
    let busy = replace(&instance_pressure_row(), &[("runnable_tasks", Val::Int(2))]);
    let mut waits = FakeRead::new(vec![Ok(vec![busy.clone()])]);
    assert_eq!(admit_instance_resources(&mut waits).await.unwrap_err().stop(), Some(CollectionStop::Pressure));
    let mut goes = FakeRead::new(vec![Ok(vec![busy])]).going_anyway();
    assert!(admit_instance_resources(&mut goes).await.is_ok());
    assert_eq!((goes.measured_loads.high.len(), goes.measured_loads.passed.len()), (1, 0));
    let mut unknown = FakeRead::new(vec![Ok(vec![])]).going_anyway();
    assert!(admit_instance_resources(&mut unknown).await.is_ok());
    let mut refused = FakeRead::new(vec![Err(ReadError::Stopped(CollectionStop::Pressure))]).going_anyway();
    assert_eq!(admit_instance_resources(&mut refused).await.unwrap_err().stop(), Some(CollectionStop::Pressure));
}

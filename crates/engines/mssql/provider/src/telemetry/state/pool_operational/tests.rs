//! Exercise the bound pool reader with scripted native observations.
use super::{archive_fixture::*, *};
use crate::capture_budgets::bounded;
use crate::resources::test_support::refusal;
use crate::telemetry::frozen::tests::scripted;
use crate::{
    read::ReadResult,
    resources::test_support::{FakeRead, replace},
    value::{Rec, Val},
};
use culprit_mssql_knowledge::operations::reads::current::OperationalRequest;

fn budget(total: u32) -> CollectionBudget {
    bounded("mssql.pool-operational", &CollectionBudget { max_queries: total, ..Default::default() })
}
fn scripted_source(rows: Vec<ReadResult<Vec<Rec>>>, total: u32) -> NativeOperational {
    operational(FakeRead::new(rows).with_generation(1), &pool_subject(), &budget(total)).unwrap()
}

#[tokio::test]
async fn builtin_pool_admission_binds_the_original_anchor_before_reading_any_population() {
    let CollectionSubject::Shared { resource } = pool_subject() else { unreachable!() };
    let served = scripted_source(replies(), 22).observe().await.unwrap().context.partition;
    for changed in [false, true] {
        let mut expected = resource.clone();
        if changed {
            expected.native = culprit_model::NativeIdentity::new("other-pool");
        }
        let profile = crate::telemetry::scripted_profile::builtin(
            CollectionTarget::Shared(expected),
            served.clone(),
            None,
            || true,
        );
        let io = FakeRead::new(replies()).with_generation(1);
        let (pool, caller) = (pool_subject(), budget(22));
        let mut source =
            scripted("mssql.pool-operational", io, OperationalRequest, &pool, &caller, Some(profile)).unwrap();
        let frame = source.observe().await;
        if changed {
            assert!(frame.is_err());
            assert!(source.trace.calls().iter().all(|call| !call.sql.contains("sys.dm_os_memory_clerks")));
        } else {
            assert!(frame.unwrap().pool.is_some());
            assert!(source.verify().await.unwrap());
            assert_eq!(source.query_count(), 21);
        }
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn exact_pool_anchor_process_and_members_bracket_existing_readers_without_relabelling_raw_scope() {
    let mut source = scripted_source(replies(), 22);
    let frame = source.observe().await.unwrap();
    assert!(source.verify().await.unwrap());
    assert_eq!(source.query_count(), 21);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    let authority = frame.pool.as_ref().unwrap();
    assert!(authority.native.as_ref().unwrap().before.observed().is_some());
    let CollectionSubject::Shared { resource } = pool_subject() else { panic!() };
    let start = authority.native.as_ref().unwrap().before.start();
    assert_eq!(frame.context.partition.epoch_for_member(&resource), start, "the counters live in this process");
    assert_eq!(frame.context.target, CollectionTarget::Shared(resource));
    for batch in &frame.batches {
        if let OperationalPopulation::Counters(sets) = &batch.population {
            for sample in sets {
                assert_eq!(sample.scope, MeasurementScope::Server);
            }
        }
    }
    assert_eq!(source.trace.calls().iter().filter(|call| call.sql.contains("sys.dm_os_memory_clerks")).count(), 1);
    assert_eq!(
        source.trace.calls().iter().filter(|call| call.sql.contains("sys.dm_os_performance_counters")).count(),
        1
    );
    let file_call = source
        .trace
        .calls()
        .into_iter()
        .find(|call| call.sql.contains("sys.dm_io_virtual_file_stats(NULL, NULL)"))
        .unwrap();
    assert!(file_call.sql.contains("g.database_id=vfs.database_id"));
    assert!(file_call.sql.contains("vfs.database_id=DB_ID() AND df.file_id=vfs.file_id"));
    assert!(!file_call.sql.contains("sys.master_files") && !file_call.sql.contains("DB_NAME(vfs"));
    assert!(frame.sources.iter().any(|source| source.source == crate::sources::PERFORMANCE_COUNTERS.name));
    let schedulers = frame.batches.iter().find(|batch| batch.source == crate::sources::SCHEDULERS.name).unwrap();
    let OperationalPopulation::Counters(entries) = &schedulers.population else { panic!() };
    assert_eq!(entries.len(), 1);
}
#[tokio::test]
async fn twenty_and_twenty_one_cannot_pay_for_set_and_every_final_scope_check_and_tighter_caps_survive() {
    for total in [20, 21] {
        let mut source = scripted_source(replies(), total);
        source.observe().await.unwrap();
        assert_eq!(CollectionStop::from_error(&source.verify().await.unwrap_err()), CollectionStop::QueryLimit);
        assert_eq!(source.query_count(), total - 1);
        let _ = source.close().await;
    }
    let requested = CollectionBudget {
        max_queries: 4,
        max_snapshot_rows: 3,
        page_rows: 2,
        page_bytes: 1024,
        total_bytes: 2048,
        statement_timeout_ms: 250,
        total_timeout_ms: 750,
        ..Default::default()
    };
    let limited = bounded("mssql.pool-operational", &requested);
    assert_eq!((limited.max_queries, limited.max_snapshot_rows, limited.page_rows), (4, 3, 2));
    assert_eq!(
        (limited.page_bytes, limited.total_bytes, limited.statement_timeout_ms, limited.total_timeout_ms),
        (1024, 2048, 250, 750)
    );
    let maximum = bounded("mssql.pool-operational", &CollectionBudget::upper_limits());
    assert_eq!(maximum.max_queries, 23);
    assert_eq!(maximum.max_snapshot_rows, 10_000);
    assert_eq!((maximum.page_bytes, maximum.total_bytes), (512 * 1024, 8 * 1024 * 1024));
    assert_eq!((maximum.statement_timeout_ms, maximum.total_timeout_ms), (1000, 15000));
}
/// The memory clerks come last. After a statement that ran out of time, the driver asks for the state of its session, and that
/// must not take one of the questions at the end.
#[tokio::test]
async fn a_late_last_list_leaves_enough_statements_to_prove_whose_pool_it_was() {
    let mut data = replies();
    data[14] = Err(crate::read::ReadError::Stopped(CollectionStop::TimedOut));
    let reader = FakeRead::new(data).with_binding(culprit_mssql_knowledge::session::scripted::Pinned);
    let most = bounded("mssql.pool-operational", &CollectionBudget::upper_limits());
    let mut source = operational(reader, &pool_subject(), &most).unwrap();
    let frame = source.observe().await.unwrap();
    let (clerks, others) = frame.sources.split_last().unwrap();
    assert_eq!((&*clerks.source, clerks.stopped), (crate::sources::MEMORY_CLERKS.name, Some(CollectionStop::TimedOut)));
    assert!(others.iter().all(|source| source.stopped.is_none()), "{others:?}");
    assert!(source.verify().await.unwrap());
    assert_eq!(source.query_count(), 22);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}
#[tokio::test]
async fn changed_anchor_role_process_epoch_roster_and_reused_database_ids_refuse_before_publication() {
    for (index, fields) in [
        (15, vec![("pool_name", Val::Text("foreign-pool".into()))]),
        (15, vec![("updateability", Val::Text("READ_ONLY".into()))]),
        (15, vec![("server_performance_state", Val::Null)]),
        (16, vec![("local_started_ticks", Val::Int(101))]),
        (16, vec![("local_process_id", Val::Int(11))]),
        (17, vec![("physical_database_guid", Val::Text("33333333-3333-3333-3333-333333333333".into()))]),
        (17, vec![("logical_database_guid", Val::Text("44444444-4444-4444-4444-444444444444".into()))]),
        (17, vec![("primary_group_id", Val::Int(4))]),
    ] {
        let mut data = replies();
        let rows = data[index].as_mut().unwrap();
        rows[0] = replace(&rows[0], &fields);
        let mut source = scripted_source(data, 22);
        assert!(source.observe().await.is_err(), "{index}");
        assert!(source.verify().await.is_err());
        let _ = source.close().await;
    }
}
#[tokio::test]
async fn transport_change_or_missing_epoch_never_borrows_an_anchor_or_stable_compute_identity() {
    let mut source = scripted_source(replies(), 22);
    source.trace.change_generation_at(11);
    assert!(source.observe().await.is_err());
    let _ = source.close().await;
    let mut data = vec![Ok(vec![Rec::of(&[("edition", Val::Int(5))])])];
    for at in [BEFORE, UNTIL, FINAL] {
        data.push(Ok(vec![member(at)]));
        data.push(Ok(vec![replace(
            &process(),
            &[
                ("local_epoch_visible", Val::Bool(false)),
                ("local_started_ticks", Val::Null),
                ("local_now_ticks", Val::Null),
                ("local_started_without_offset", Val::Null),
            ],
        )]));
    }
    let mut source = scripted_source(data, 22);
    let frame = source.observe().await.unwrap();
    assert!(frame.sources.iter().all(|coverage| coverage.state == SourceState::Unavailable
        && coverage.records == 0
        && !coverage.complete_scope));
    assert!(frame.batches.is_empty());
    assert_eq!(frame.context.partition, SourcePartition::Target, "nobody knows whose process it was");
    assert!(source.verify().await.unwrap());
    assert!(!source.trace.calls().iter().any(
        |call| call.sql.contains("sys.dm_os_memory_clerks") || call.sql.contains("sys.dm_os_performance_counters")
    ));
    let _ = source.close().await;
}
#[tokio::test]
async fn effective_permission_unknown_or_denied_does_not_open_any_pool_family_or_claim_empty_success() {
    for permission in [Val::Null, Val::Int(0)] {
        let data = vec![
            Ok(vec![Rec::of(&[("edition", Val::Int(5))])]),
            Ok(vec![replace(&member(BEFORE), &[("server_performance_state", permission.clone())])]),
            Ok(vec![replace(&member(UNTIL), &[("server_performance_state", permission.clone())])]),
            Ok(vec![replace(&member(FINAL), &[("server_performance_state", permission)])]),
        ];
        let mut source = scripted_source(data, 22);
        let frame = source.observe().await.unwrap();
        let missing = culprit_model::SourceFailure::missing(culprit_mssql_knowledge::rights::POOL_STATE.named);
        for coverage in &frame.sources {
            let named = StateSourceCoverage::unavailable(coverage.source.clone(), missing.clone(), None);
            assert_eq!(coverage, &named, "it says which right is missing");
        }
        assert!(frame.batches.is_empty());
        assert!(source.verify().await.unwrap());
        assert_eq!(source.query_count(), 4);
        let _ = source.close().await;
    }
}
/// A group that finds the capture full stays unread. The capture used to be lost.
#[tokio::test]
async fn groups_without_room_are_unread_and_the_ones_before_them_stay() {
    let mut data = replies();
    data.drain(9..15);
    let budget = CollectionBudget { max_snapshot_rows: 2, ..budget(22) };
    let mut source = operational(FakeRead::new(data).with_generation(1), &pool_subject(), &budget).unwrap();
    let frame = source.observe().await.unwrap();
    let told = frame.sources.iter().map(|source| (source.records, source.stopped)).collect::<Vec<_>>();
    let unread = (0, Some(CollectionStop::RowLimit));
    assert_eq!(told, [(1, None), (1, None), unread, unread, unread]);
    assert!(source.verify().await.unwrap());
    let _ = source.close().await;
}

#[tokio::test]
async fn foreign_file_or_counter_epoch_is_not_relabelled_as_pool_and_empty_family_remains_unavailable() {
    let mut data = replies();
    data[12] = Ok(vec![replace(&file(), &[("database_id", Val::Int(999))])]);
    let mut source = scripted_source(data, 22);
    let frame = source.observe().await.unwrap();
    let authority = frame.pool.as_ref().unwrap();
    let files = frame
        .batches
        .iter()
        .find_map(|batch| match &batch.population {
            OperationalPopulation::Files(files) => Some(files),
            _ => None,
        })
        .unwrap();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].native_database_id, "999");
    assert!(!authority.accepts_file_io(&files[0]));
    let _ = source.close().await;
    let mut data = replies();
    let mut values = counters();
    values[0] = replace(&values[0], &[("process_id", Val::Int(999))]);
    data[10] = Ok(values);
    let mut source = scripted_source(data, 22);
    assert_eq!(CollectionStop::from_error(&source.observe().await.err().unwrap()), CollectionStop::SourceChanged);
    let _ = source.close().await;
    let mut data = replies();
    data[14] = Ok(vec![]);
    let mut source = scripted_source(data, 22);
    let frame = source.observe().await.unwrap();
    assert_eq!(
        frame.sources.iter().find(|coverage| coverage.source == crate::sources::MEMORY_CLERKS.name).unwrap().state,
        SourceState::Unavailable
    );
    assert!(frame.sources.iter().any(|coverage| coverage.state == SourceState::Collected));
    assert!(source.verify().await.unwrap());
    let _ = source.close().await;
}
#[tokio::test]
async fn cancellation_and_deadline_stop_the_same_owner_without_later_dispatch_or_a_successful_body() {
    for stop in [
        CollectionStop::Cancelled,
        CollectionStop::TimedOut,
        CollectionStop::CancellationUnconfirmed,
        CollectionStop::ByteLimit,
    ] {
        let mut data = replies();
        data[10] = Err(crate::read::ReadError::Stopped(stop));
        let mut source = scripted_source(data, 22);
        assert!(source.observe().await.is_err());
        assert_eq!(source.query_count(), 11);
        assert!(source.verify().await.is_err());
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
    let mut source = scripted_source(replies(), 22);
    source.trace.pause_on_query(11);
    assert!(tokio::time::timeout(std::time::Duration::from_millis(5), source.observe()).await.is_err());
    assert_eq!(source.query_count(), 11);
    assert!(source.verify().await.is_err());
    let _ = source.close().await;
}

#[tokio::test]
async fn pool_pressure_not_an_idle_anchor_controls_every_new_family_and_missing_or_stale_values_refuse() {
    for row in [
        replace(&pool_pressure(), &[("avg_cpu_percent", Val::Float(95.0))]),
        replace(&pool_pressure(), &[("avg_instance_cpu_percent", Val::Float(95.0))]),
        replace(&pool_pressure(), &[("max_worker_percent", Val::Float(90.0))]),
        replace(&pool_pressure(), &[("avg_data_io_percent", Val::Null)]),
        replace(&pool_pressure(), &[("sample_at", Val::Text("2020-01-01T05:00:00Z".into()))]),
    ] {
        let mut data = replies();
        data[4] = Ok(vec![row]);
        let mut source = scripted_source(data, 22);
        assert!(source.observe().await.is_err());
        assert_eq!(source.query_count(), 5);
        assert!(source.trace.calls()[4].sql.contains("sys.dm_elastic_pool_resource_stats"));
        assert!(!source.trace.calls().iter().any(|call| call.sql.contains("sys.dm_os_memory_clerks")));
        let _ = source.close().await;
    }
}
/// Whoever asks about the workers then learns that nobody looked, and why. It never reads like an empty queue.
#[tokio::test]
async fn a_pool_that_uses_half_of_its_workers_refuses_the_whole_read_and_says_so() {
    // The first check stands before the schedulers, the second one before tempdb.
    for (check, asked, knows_the_workers) in [(4, 5, false), (7, 8, true)] {
        let mut data = replies();
        data[check] = Ok(vec![replace(&pool_pressure(), &[("max_worker_percent", Val::Float(50.0))])]);
        let mut source = scripted_source(data, 22);
        let refused = source.observe().await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&refused), CollectionStop::Pressure);
        let reading = refused.diagnostic().and_then(|diagnostic| diagnostic.pressure.clone()).unwrap();
        assert_eq!((reading.scope, reading.metric.as_deref()), (MeasurementScope::Pool, Some("max_worker_percent")));
        assert_eq!((reading.value, reading.limit), (Some(50.0), Some(50.0)));
        assert_eq!(source.query_count(), asked);
        let schedulers = source.trace.calls().iter().any(|call| call.sql.contains("sys.dm_os_schedulers"));
        assert_eq!(schedulers, knows_the_workers);
        assert!(source.verify().await.is_err());
        let _ = source.close().await;
    }
}
#[tokio::test]
async fn a_known_readonly_operational_anchor_keeps_its_role_and_unknown_or_changing_role_refuses() {
    let mut data = replies();
    for index in [1, 15, 18] {
        data[index].as_mut().unwrap()[0] = replace(
            &member(if index == 1 {
                BEFORE
            } else if index == 15 {
                UNTIL
            } else {
                FINAL
            }),
            &[("updateability", Val::Text("READ_ONLY".into()))],
        );
    }
    for index in [10, 12] {
        for row in data[index].as_mut().unwrap() {
            *row = extend(row, &[("updateability", Val::Text("READ_ONLY".into()))]);
        }
    }
    let mut source = scripted_source(data, 22);
    let frame = source.observe().await.unwrap();
    assert_eq!(frame.context.database_writable, None);
    let authority = frame.pool.as_ref().unwrap();
    assert!(!authority.before.database_writable);
    assert!(!authority.after.database_writable);
    assert!(source.verify().await.unwrap());
    let _ = source.close().await;
    let mut data = replies();
    data[1] = Ok(vec![replace(&member(BEFORE), &[("updateability", Val::Null)])]);
    let mut source = scripted_source(data, 22);
    assert!(source.observe().await.is_err());
    assert_eq!(source.query_count(), 2);
    let _ = source.close().await;
}
#[tokio::test]
async fn a_native_error_that_retires_the_reader_stops_before_replacement_setup_or_another_family() {
    let mut data = replies();
    data[10] = Err(refusal(ErrorCode::PermissionDenied, 300));
    let mut source = scripted_source(data, 22);
    source.trace.change_generation_at(11);
    let error = source.observe().await.err().unwrap();
    assert_eq!(error.code, ErrorCode::PermissionDenied);
    assert_eq!(source.query_count(), 11);
    assert!(!source.trace.calls().iter().any(|call| call.sql.contains("sys.dm_io_virtual_file_stats")));
    assert!(source.verify().await.is_err());
    let _ = source.close().await;
}

#[tokio::test]
async fn azure_null_process_id_qualifies_pool_epoch_and_matches_null_counter_witness() {
    let mut data = replies();
    for index in [2, 16, 19] {
        data[index] = Ok(vec![replace(&process(), &[("local_process_id", Val::Null)])]);
    }
    for row in data[10].as_mut().unwrap() {
        *row = replace(row, &[("process_id", Val::Null)]);
    }
    let mut source = scripted_source(data, 22);
    let frame = source.observe().await.unwrap();
    let authority = frame.pool.as_ref().unwrap();
    assert!(authority.native.as_ref().unwrap().before.observed().is_some());
    assert!(frame.sources.iter().all(|coverage| coverage.state != SourceState::Unavailable));
    assert!(!frame.batches.is_empty());
    assert!(source.verify().await.unwrap());
    let _ = source.close().await;
}

mod tempdb;

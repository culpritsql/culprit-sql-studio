use super::*;
use crate::instance::test_support::{epoch, metadata};
use crate::resources::test_support::{FakeRead, replace};
use crate::value::{Rec, Val};
use culprit_model::SourceFailure;
use culprit_mssql_knowledge::operations::storage::OperationalRows;
use culprit_mssql_knowledge::resources::reads::history::fixture::instance_pressure_row;
use culprit_mssql_knowledge::rights;

pub(in crate::telemetry) fn subject() -> CollectionSubject {
    CollectionSubject::Shared {
        resource: SharedResourceIdentity {
            engine: culprit_mssql_knowledge::ID,
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("fixture-machine").qualified("kind", "sql-server-network-machine"),
            native: NativeIdentity::new("fixture-machine\\NATIVE").qualified("kind", "sql-server-instance"),
        },
    }
}
pub(super) fn budget() -> CollectionBudget {
    CollectionBudget { page_rows: 2, ..Default::default() }
}
fn replies(final_identity: Rec) -> Vec<crate::read::ReadResult<Vec<Rec>>> {
    vec![
        Ok(vec![metadata()]),
        Ok(vec![epoch(100)]),
        Ok(vec![super::tests::clock(false, "2020-01-01T06:02:00Z")]),
        Ok(culprit_mssql_knowledge::resources::reads::schedulers::fixture::fixture_columns()),
        Ok(vec![culprit_mssql_knowledge::resources::reads::schedulers::fixture::schedulers_row()]),
        Ok(vec![super::tests::temp_space_row()]),
        Ok(vec![culprit_mssql_knowledge::operations::reads::fixture::temp_log_layout_row()]),
        Ok(vec![culprit_mssql_knowledge::operations::reads::fixture::temp_log_row()]),
        Ok(vec![culprit_mssql_knowledge::resources::reads::tempdb_metadata_memory::fixture::layout_row()]),
        Ok(vec![culprit_mssql_knowledge::resources::reads::tempdb_metadata_memory::fixture::row()]),
        Ok(vec![replace(&instance_pressure_row(), &[("observed_at", Val::Text("2020-01-01T06:02:00.5Z".into()))])]),
        Ok(vec![replace(
            &culprit_mssql_knowledge::resources::reads::processors::fixture::row(),
            &[("observed_at", Val::Text("2020-01-01T06:02:00.5Z".into()))],
        )]),
        Ok(vec![culprit_mssql_knowledge::request_work::compiler::reads::fixture::row()]),
        Ok(vec![culprit_mssql_knowledge::resources::reads::performance::fixture::instance_row(
            "2020-01-01T06:02:00.5Z",
        )]),
        Ok(vec![culprit_mssql_knowledge::resources::reads::memory_clerks::fixture::row()]),
        Ok(vec![super::tests::clock(false, "2020-01-01T06:02:01Z")]),
        Ok(vec![final_identity]),
        Ok(vec![epoch(100)]),
    ]
}
fn source(final_identity: Rec, shutdown: SourceShutdown) -> NativeOperational {
    let mut reader = FakeRead::new(replies(final_identity));
    reader.shutdown = shutdown;
    operational(reader, &subject(), &budget()).unwrap()
}

fn supplied_state(source: &str) -> SourceState {
    if source == crate::sources::PERFORMANCE_COUNTERS.name {
        // This fixture supplies one ordinary counter and no requested Resource Governor rows.
        SourceState::Partial
    } else {
        SourceState::Collected
    }
}

#[tokio::test]
async fn instance_capture_reuses_native_readers_and_never_charges_the_shared_facts_to_a_database() {
    let mut source = source(metadata(), SourceShutdown::Quiescent);
    let frame = source.observe().await.unwrap();
    let CollectionTarget::Shared(member) = &frame.context.target else { panic!() };
    let SourcePartition::InstanceLocal { member: Some(owner), epoch: Some(epoch) } = &frame.context.partition else {
        panic!("the already-read native process authority must survive export");
    };
    assert_eq!(owner, member);
    assert!(valid_digest(epoch));
    assert_eq!(frame.sources.len(), 9);
    let total: usize = frame.batches.iter().map(|batch| batch.population.record_count()).sum();
    assert_eq!(total, 13);
    assert!(
        frame.sources.iter().all(|source| source.state == supplied_state(&source.source)),
        "native source availability: {:?}",
        frame.sources,
    );
    for batch in &frame.batches {
        match &batch.population {
            OperationalPopulation::Storage(rows) => match rows.as_ref() {
                OperationalRows::Spaces(spaces) => {
                    for row in spaces {
                        assert_eq!(row.space.scope, FileScope::Server);
                    }
                }
                _ => panic!("shared storage family"),
            },
            OperationalPopulation::Counters(sets) => {
                for set in sets {
                    assert_eq!(set.scope, MeasurementScope::Server);
                }
            }
            OperationalPopulation::Topology(topology) => {
                assert_eq!(topology.record_count(), 4);
                assert!(topology.gauges().iter().all(|gauge| gauge.scope == MeasurementScope::Server));
                assert_eq!(topology.cpu_counters().unwrap().scope, MeasurementScope::Server);
            }
            OperationalPopulation::Gateways(gateways) => {
                assert_eq!(gateways.len(), 1);
            }
            OperationalPopulation::InstanceResources(point) => {
                assert!(point.has_complete_population());
                assert!(point.matches_context(&frame.context));
            }
            _ => panic!("shared native resource family"),
        }
    }
    assert!(source.verify().await.unwrap());
    assert_eq!(source.query_count(), 18);
    assert_eq!(source.trace.calls().iter().filter(|call| call.sql.contains("sys.dm_os_process_memory")).count(), 1);
    assert!(
        !source.trace.calls().iter().any(|call| call.sql.contains("sys.dm_db_resource_stats")),
        "native SQL Server instance statistics do not use Azure database pressure views"
    );
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn a_wrong_native_instance_stops_before_statistics_and_recycled_processes_cannot_verify_a_capture() {
    let mut wrong = subject();
    let CollectionSubject::Shared { resource } = &mut wrong else { panic!() };
    resource.native.id = "another-instance".into();
    let mut source =
        operational(FakeRead::new(vec![Ok(vec![metadata()]), Ok(vec![epoch(100)])]), &wrong, &budget()).unwrap();
    assert_eq!(CollectionStop::from_error(&source.observe().await.err().unwrap()), CollectionStop::SourceChanged);
    assert_eq!(source.query_count(), 2);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    let mut source = self::source(replace(&metadata(), &[("process_id", Val::Int(43))]), SourceShutdown::Quiescent);
    source.observe().await.unwrap();
    assert!(!source.verify().await.unwrap());
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn shared_source_preserves_unconfirmed_shutdown_for_the_capture_owner() {
    let mut source = source(metadata(), SourceShutdown::Unconfirmed);
    source.observe().await.unwrap();
    assert_eq!(source.close().await, SourceShutdown::Unconfirmed);
}

#[tokio::test]
async fn the_emitted_shared_partition_is_the_existing_native_process_generation_without_additional_queries() {
    let mut reader = FakeRead::new(vec![Ok(vec![metadata()]), Ok(vec![epoch(100)])]);
    let native = crate::instance::read(&mut reader).await.unwrap().0;
    let mut source = source(metadata(), SourceShutdown::Quiescent);
    let frame = source.observe().await.unwrap();
    assert_eq!(
        frame.context.partition,
        SourcePartition::InstanceLocal {
            member: Some(native.identity.clone()),
            epoch: Some(native.capture_epoch().unwrap()),
        }
    );
    assert_eq!(source.query_count(), 16, "the partition reuses the initial authority already owned by this read");
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn unavailable_tempdb_log_keeps_the_independent_data_population_and_does_not_requery() {
    const LOG_LAYOUT_REPLY: usize = 6;
    for (field, value, expected) in [
        ("log_permission", Val::Int(0), SourceFailure::missing(rights::INSTANCE_STATE.named)),
        ("metadata_visible", Val::Int(0), SourceFailure::missing(rights::TEMPDB_DEFINITION.named)),
        ("usage_columns", Val::Int(2), ErrorCode::Unsupported.into()),
    ] {
        let mut replies = replies(metadata());
        replies[LOG_LAYOUT_REPLY] = Ok(vec![replace(
            &culprit_mssql_knowledge::operations::reads::fixture::temp_log_layout_row(),
            &[(field, value)],
        )]);
        replies.remove(LOG_LAYOUT_REPLY + 1).expect("the omitted log-usage reply must be a successful native read");
        let mut source = operational(FakeRead::new(replies), &subject(), &budget()).unwrap();
        let frame = source.observe().await.unwrap();
        let log = frame.sources.iter().find(|source| source.source == crate::sources::LOG_CAPACITY.name).unwrap();
        let data = frame.sources.iter().find(|source| source.source == crate::sources::TEMP_CAPACITY.name).unwrap();
        assert_eq!(log.state, SourceState::Unavailable);
        assert_eq!(log.failure(), Some(expected));
        assert_eq!(log.records, 0);
        assert_eq!(data.state, SourceState::Collected);
        assert_eq!(data.records, 1);
        let total: usize = frame.batches.iter().map(|batch| batch.population.record_count()).sum();
        assert_eq!(total, 12);
        assert_eq!(
            source
                .trace
                .calls()
                .iter()
                .filter(|call| call.sql.contains("FROM tempdb.sys.dm_db_log_space_usage"))
                .count(),
            0
        );
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
    assert!(
        !point::families()
            .iter()
            .any(|family| { matches!(family, point::Family::Operation(crate::operations::native::Kind::TempLog)) })
    );
}

#[tokio::test]
async fn metadata_memory_feature_and_data_visibility_remain_separate_without_withdrawing_existing_shared_sources() {
    const METADATA_LAYOUT_REPLY: usize = 8;
    for (field, value, state, error) in [
        ("metadata_enabled", Val::Int(0), SourceState::Collected, None),
        ("metadata_enabled", Val::Null, SourceState::Partial, None),
        ("permission", Val::Int(0), SourceState::Partial, Some(ErrorCode::PermissionDenied)),
        ("columns_present", Val::Int(5), SourceState::Partial, Some(ErrorCode::Unsupported)),
    ] {
        let mut replies = replies(metadata());
        replies[METADATA_LAYOUT_REPLY] = Ok(vec![replace(
            &culprit_mssql_knowledge::resources::reads::tempdb_metadata_memory::fixture::layout_row(),
            &[(field, value)],
        )]);
        replies.remove(METADATA_LAYOUT_REPLY + 1).expect("the omitted consumer reply must be a successful native read");
        let mut source = operational(FakeRead::new(replies), &subject(), &budget()).unwrap();
        let frame = source.observe().await.unwrap();
        let metadata =
            frame.sources.iter().find(|source| source.source == crate::sources::TEMPDB_METADATA_MEMORY.name).unwrap();
        assert_eq!(metadata.state, state);
        assert_eq!(metadata.error_code, error);
        assert_eq!(
            metadata.records, 1,
            "the native feature point is retained independently from missing consumer data"
        );
        for native in &frame.sources {
            if native.source != metadata.source {
                assert_eq!(native.state, supplied_state(&native.source), "{}", native.source);
            }
        }
        assert!(source.verify().await.unwrap());
        assert_eq!(source.query_count(), 17);
        assert_eq!(
            source.trace.calls().iter().filter(|call| call.sql.contains("FROM sys.dm_db_xtp_memory_consumers")).count(),
            0
        );
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        assert_eq!(source.trace.close_count(), 1);
    }
}

const CONFIRMED_AT: usize = 15;

fn unread<'a>(frame: &'a OperationalFrame, source: &str) -> &'a StateSourceCoverage {
    frame.sources.iter().find(|one| one.source == source).unwrap_or_else(|| panic!("nothing about {source}"))
}

/// A large server: its lists of gateways, counters and memory clerks are longer than one read may bring.
#[tokio::test]
async fn with_a_hundred_databases_the_schedulers_are_there_and_no_list_takes_the_rows_of_another() {
    use crate::sources::{COMPILATION_GATEWAYS, MEMORY_CLERKS, PERFORMANCE_COUNTERS, SCHEDULERS};
    use culprit_mssql_knowledge::{request_work::compiler, resources::reads};
    const ROWS: i64 = 500;
    let numbered = |row: Rec, column: &str, numbers: std::ops::Range<i64>| {
        numbers.map(|number| replace(&row, &[(column, Val::Int(number))])).collect::<Vec<_>>()
    };
    let gateways = (0..42).flat_map(|pool| {
        ["Small Gateway", "Medium Gateway", "Big Gateway"].map(|name| {
            replace(&compiler::reads::fixture::row(), &[("pool_id", Val::Int(pool)), ("name", Val::Text(name.into()))])
        })
    });
    let counter = reads::performance::fixture::instance_row("2020-01-01T06:02:00.5Z");
    let counter = replace(&counter, &[("rg_left_out", Val::Int(236))]);
    let governed = |object: &str, counter_name: &str, id: i64| {
        let name = format!("tenant {id}");
        let columns = [("native_object", object), ("native_name", counter_name), ("native_instance", &name)];
        let row = replace(&counter, &columns.map(|(column, text)| (column, Val::Text(text.into()))));
        let group = if object.contains("Group") { Val::Int(id) } else { Val::Null };
        replace(
            &row,
            &[
                ("native_type", Val::Int(65_792)),
                ("rg_group_id", group),
                ("rg_pool_id", Val::Int(id)),
                ("rg_name", Val::Text(name.clone())),
                ("rg_statistics_started_without_offset", Val::Text("2019-12-31T23:00:00.000".into())),
            ],
        )
    };
    // The server has 300 groups and 64 pools, and 64 of each have a place.
    let counters = (1..=64).flat_map(|id| {
        [
            governed("SQLServer:Workload Group Stats", "Active requests", id),
            governed("SQLServer:Resource Pool Stats", "Pending memory grant count", id),
        ]
    });
    let counters = std::iter::once(counter.clone()).chain(counters).collect::<Vec<_>>();
    let mut small = source(metadata(), SourceShutdown::Quiescent);
    let long = [SCHEDULERS.name, COMPILATION_GATEWAYS.name, PERFORMANCE_COUNTERS.name, MEMORY_CLERKS.name];
    let short = small.observe().await.unwrap().sources;
    let short = short.iter().filter(|read| !long.contains(&&*read.source)).map(|read| i64::from(read.records));
    // What 13 schedulers, 126 gateways, 129 sets of counters and the short sources leave.
    let left = ROWS - (13 + 126 + 129) - short.sum::<i64>();
    let clerk = replace(&reads::memory_clerks::fixture::row(), &[("all_groups", Val::Int(600))]);
    let mut replies = replies(metadata());
    replies[4] = Ok(numbered(reads::schedulers::fixture::schedulers_row(), "scheduler_id", 0..13));
    replies[12] = Ok(gateways.collect());
    replies[13] = Ok(counters);
    replies[14] = Ok(numbered(clerk, "memory_node_id", 0..left));
    let budget = CollectionBudget { max_snapshot_rows: ROWS as u32, ..Default::default() };
    let mut source = operational(FakeRead::new(replies), &subject(), &budget).unwrap();
    let frame = source.observe().await.unwrap();
    assert_eq!(frame.sources[0].source, SCHEDULERS.name, "a server that gets too slow has said this first");
    for (source, records, all) in [
        (SCHEDULERS.name, 13, None),
        (COMPILATION_GATEWAYS.name, 126, None),
        (PERFORMANCE_COUNTERS.name, 129, Some(365)),
        (MEMORY_CLERKS.name, left as u32, Some(600)),
    ] {
        let read = unread(&frame, source);
        assert!(read.is_valid(), "{read:?}");
        assert_eq!((read.records, read.all_rows), (records, all), "{source}");
        assert_eq!(read.state, if all.is_some() { SourceState::Partial } else { SourceState::Collected }, "{source}");
        assert_eq!(read.stopped, all.map(|_| CollectionStop::RowLimit), "{source}");
    }
    assert_eq!(source.trace.calls()[14].limit, left as usize, "the last list gets what the others left");
    assert!(source.verify().await.unwrap());
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

/// The driver keeps its session after one statement that ran out of time, and none after two. So the server isn't asked
/// for another source, only at the end whether it is still the same one.
#[tokio::test]
async fn a_statement_out_of_time_costs_its_source_and_what_comes_after_it_but_nothing_that_was_read() {
    use culprit_mssql_knowledge::session::scripted::Pinned;
    // The first reply of each source, in the order in which they are read.
    let first_replies = [3, 5, 6, 8, 10, 11, 12, 13, 14];
    for (position, first) in first_replies.into_iter().enumerate() {
        let mut replies = replies(metadata());
        replies.truncate(first);
        replies.push(Err(crate::read::ReadError::Stopped(CollectionStop::TimedOut)));
        replies.extend(self::replies(metadata()).split_off(CONFIRMED_AT));
        let reader = FakeRead::new(replies).with_binding(Pinned);
        let mut source = operational(reader, &subject(), &budget()).unwrap();
        let frame = source.observe().await.unwrap();
        assert_eq!(frame.sources.len(), first_replies.len());
        for (at, read) in frame.sources.iter().enumerate() {
            assert!(read.is_valid(), "{read:?}");
            match at.cmp(&position) {
                std::cmp::Ordering::Less => assert_eq!(read.state, supplied_state(&read.source), "{}", read.source),
                std::cmp::Ordering::Equal => {
                    assert_eq!((read.stopped, read.time_limit_ms.is_some()), (Some(CollectionStop::TimedOut), true));
                }
                std::cmp::Ordering::Greater => {
                    assert_eq!(read.stopped, Some(CollectionStop::AfterSlowPart), "{}", read.source);
                }
            }
        }
        assert!(source.verify().await.unwrap(), "after {}", frame.sources[position].source);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
    // Without an answer to that question nobody knows whose rows these are.
    let mut twice = replies(metadata());
    twice.truncate(5);
    twice.extend([0, 1].map(|_| Err(crate::read::ReadError::Stopped(CollectionStop::TimedOut))));
    let mut source = operational(FakeRead::new(twice).with_binding(Pinned), &subject(), &budget()).unwrap();
    assert_eq!(CollectionStop::from_error(&source.observe().await.err().unwrap()), CollectionStop::TimedOut);
}

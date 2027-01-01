mod native_catalog;
use super::*;
use crate::operations::native;
use crate::resources::test_support::refusal;
use crate::resources::test_support::{FakeRead, replace};
use crate::telemetry::frozen::tests::{Scripted, scripted};
use crate::value::{Rec, Val};
use culprit_model::Counter;
use culprit_mssql_knowledge::catalog::reads::missing_indexes::MissingIndexes;
use culprit_mssql_knowledge::catalog::reads::settings::capture::SettingsRequest;
use culprit_mssql_knowledge::operations::storage::OperationalRows;
use culprit_mssql_knowledge::query_store::snapshot::{QueryPlanPoint, QueryPlanRows};
use culprit_mssql_knowledge::reads::{Point, ReadRow};
use culprit_mssql_knowledge::resources::reads::counters::WaitCounterRequest;

fn identity() -> Rec {
    Rec::of(&[
        ("database_name", Val::Text("sample".into())),
        ("incarnation", Val::Text("logical-guid".into())),
        ("physical_incarnation", Val::Text("physical-guid".into())),
        ("updateability", Val::Text("READ_WRITE".into())),
    ])
}
fn query_plan(io: FakeRead, point: QueryPlanPoint) -> Scripted<QueryPlanPoint> {
    let id = if point == QueryPlanPoint::Tuning { "mssql.tuning" } else { "mssql.plan-cache-summary" };
    scripted(id, io, point, &CollectionSubject::Database, &budget(), None).unwrap()
}
fn missing_indexes(io: FakeRead) -> Scripted<Point<MissingIndexes>> {
    let database = CollectionSubject::Database;
    scripted("mssql.missing-indexes", io, Point::default(), &database, &budget(), None).unwrap()
}
fn missing_index_replies(metadata: bool, final_metadata: bool, links: bool) -> Vec<crate::read::ReadResult<Vec<Rec>>> {
    let mut replies = vec![
        Ok(vec![Rec::of(&[("edition", Val::Int(5))])]),
        Ok(vec![identity()]),
        Ok(vec![clock(metadata, "2020-01-01T06:02:00Z")]),
    ];
    if metadata {
        replies.extend([
            Ok(vec![pressure(false)]),
            Ok(vec![culprit_mssql_knowledge::catalog::reads::missing_indexes::fixture::row()]),
        ]);
        replies.push(if links { Ok(Vec::new()) } else { Err(refusal(ErrorCode::PermissionDenied, 300)) });
    }
    replies.extend([Ok(vec![clock(final_metadata, "2020-01-01T06:02:01Z")]), Ok(vec![identity()])]);
    replies
}
fn cache_summary_replies() -> Vec<crate::read::ReadResult<Vec<Rec>>> {
    point_replies(Ok(vec![culprit_mssql_knowledge::plan_cache::reads::summary::fixture::row()]))
}
pub(in crate::telemetry) fn clock(metadata: bool, at: &str) -> Rec {
    Rec::of(&[("observed_at", Val::Text(at.into())), ("metadata_visibility", Val::Int(i64::from(metadata)))])
}
pub(super) fn property_clock(metadata: bool, at: &str) -> Rec {
    replace(
        &culprit_mssql_knowledge::catalog::reads::database_properties::fixture::row(at),
        &[("metadata_visibility", Val::Int(i64::from(metadata)))],
    )
}
pub(super) use culprit_mssql_knowledge::operations::reads::fixture::{
    file_row, sequence_row, space_row, temp_space_row,
};
use culprit_mssql_knowledge::query_store::reads::history::state_fixture::{budget, database_context, pressure};

const REPLICA: &str = "91487244-730d-4b83-8e49-d482241c7288";
const OPENED: &str = "2020-01-01T06:02:00Z";
const CHECKED: &str = "2020-01-01T06:02:02Z";

/// What the server that answers for the database says about itself.
fn server(role: &str, replica: Val, at: &str) -> Rec {
    use culprit_mssql_knowledge::activity::reads::held::fixture::{authority, metadata};
    let text = |value: &str| Val::Text(value.into());
    let named = [("database_name", text("sample")), ("catalog_database_name", text("sample"))];
    let asked = [("updateability", text(role)), ("observed_at", text(at)), ("replica_id", replica)];
    replace(&replace(&authority(&metadata(0)), &named), &asked)
}
fn primary(at: &str) -> Rec {
    server("READ_WRITE", Val::Text(REPLICA.into()), at)
}
/// Which elastic pool the database is in.
fn member_of(pool: Val) -> Rec {
    replace(&culprit_mssql_knowledge::resources::pool::fixture::identity_row(), &[("pool_name", pool)])
}
fn source(metadata: bool, fail_files: bool) -> NativeOperational {
    source_initial(metadata, fail_files, identity())
}
fn source_initial(metadata: bool, fail_files: bool, initial_identity: Rec) -> NativeOperational {
    source_with_properties(metadata, fail_files, initial_identity, property_clock(metadata, OPENED))
}
fn replies_with_properties(
    metadata: bool,
    fail_files: bool,
    initial_identity: Rec,
    [first, last]: [Rec; 2],
    properties: Rec,
) -> Vec<crate::read::ReadResult<Vec<Rec>>> {
    let has_configured_log_rates = initial_identity.columns().any(|(name, _)| name == "configured_log_database_id");
    let mut replies = vec![
        Ok(vec![Rec::of(&[
            ("edition", Val::Int(5)),
            ("configured_log_rate_capability", Val::Int(i64::from(has_configured_log_rates))),
        ])]),
        Ok(vec![initial_identity]),
        Ok(vec![first.clone()]),
        Ok(vec![properties]),
    ];
    for kind in native::Kind::SCAN {
        if matches!(kind, native::Kind::SuspectPages | native::Kind::Temp)
            || (kind == native::Kind::Sequences && !metadata)
        {
            continue;
        }
        replies.push(Ok(vec![pressure(false)]));
        replies.push(if fail_files && kind == native::Kind::Filegroups {
            Err(refusal(ErrorCode::PermissionDenied, 300))
        } else {
            Ok(match kind {
                native::Kind::Sequences => vec![sequence_row()],
                native::Kind::Filegroups => vec![space_row(), file_row()],
                _ => vec![space_row()],
            })
        });
    }
    replies.extend([
        Ok(vec![pressure(false)]),
        Ok(vec![culprit_mssql_knowledge::resources::reads::storage_io::fixture::storage_io_row()]),
    ]);
    for _ in culprit_mssql_knowledge::operations::reads::queues::KINDS {
        replies.extend([
            Ok(vec![pressure(false)]),
            Ok(vec![culprit_mssql_knowledge::operations::reads::queues::fixture::row()]),
        ]);
    }
    replies.extend([
        Ok(vec![pressure(false)]),
        Ok(vec![culprit_mssql_knowledge::operations::reads::version_store::fixture::row()]),
    ]);
    replies.extend([Ok(vec![pressure(false)]), Ok(vec![])]);
    replies.extend([
        Ok(vec![pressure(false)]),
        Ok(vec![culprit_mssql_knowledge::operations::reads::version_store::persistent::fixture::layout(5, 12, 1, 1)]),
        Ok(vec![Rec::of(&[("adr", Val::Int(0))])]),
    ]);
    if first.columns().any(|(name, value)| name == "local_started_ticks" && *value != Val::Null) {
        replies.push(Ok(vec![member_of(Val::Null)]));
    }
    replies.extend([Ok(vec![clock(metadata, "2020-01-01T06:02:01Z")]), Ok(vec![last])]);
    replies
}
fn source_with_properties(
    metadata: bool,
    fail_files: bool,
    initial_identity: Rec,
    properties: Rec,
) -> NativeOperational {
    let servers = [primary(OPENED), primary(CHECKED)];
    let replies = replies_with_properties(metadata, fail_files, initial_identity, servers, properties);
    operational(FakeRead::new(replies), &CollectionSubject::Database, &budget()).unwrap()
}
fn record_count(frame: &OperationalFrame) -> usize {
    frame.batches.iter().map(|batch| batch.population.record_count()).sum()
}

#[tokio::test]
async fn missing_index_capture_preserves_partial_associations_and_catalog_visibility() {
    for (metadata, final_metadata, links) in
        [(true, true, true), (true, true, false), (true, false, true), (false, false, true)]
    {
        let replies = missing_index_replies(metadata, final_metadata, links);
        let mut source = missing_indexes(FakeRead::new(replies));
        let frame = source.observe().await.unwrap();
        assert_eq!(frame.coverage.source, crate::sources::MISSING_INDEXES.name);
        if metadata {
            assert_eq!(frame.coverage.records, 1);
            assert_eq!(frame.coverage.complete_scope, final_metadata && links);
            assert_eq!(
                frame.coverage.state,
                if final_metadata && links { SourceState::Collected } else { SourceState::Partial }
            );
            assert_eq!(frame.rows.len(), 1);
            assert_eq!(frame.rows[0].query_hashes.is_some(), links);
            assert!(frame.rows[0].key().is_ok());
        } else {
            assert_eq!(frame.coverage.state, SourceState::Unavailable);
            assert_eq!(frame.coverage.records, 0);
            assert!(frame.rows.is_empty());
        }
        assert!(source.verify().await.unwrap());
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn bounded_operational_pages_retain_units_exact_sequence_values_and_unknown_parts() {
    let mut source = source(true, false);
    let frame = source.observe().await.unwrap();
    assert_eq!(record_count(&frame), 11);
    assert_eq!(
        frame.sources.iter().find(|source| source.source == crate::sources::SUSPECT_PAGES.name).unwrap().state,
        SourceState::NotApplicable
    );
    for shared in [
        crate::sources::TEMP_CAPACITY.name,
        crate::sources::PERFORMANCE_COUNTERS.name,
        crate::sources::PROCESSOR_TOPOLOGY.name,
        crate::sources::COMPILATION_GATEWAYS.name,
    ] {
        assert!(!frame.sources.iter().any(|source| source.source == shared));
    }
    let sequence = frame
        .batches
        .iter()
        .find_map(|batch| match &batch.population {
            OperationalPopulation::Storage(rows) => match rows.as_ref() {
                OperationalRows::Sequences { rows, .. } => Some(&rows[0].capacity),
                _ => None,
            },
            _ => None,
        })
        .expect("exact sequence evidence");
    assert_eq!(sequence.current, "9007199254740993");
    assert!(source.verify().await.unwrap());
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn missing_permissions_and_restricted_metadata_are_never_reported_as_empty_sources() {
    let mut source = source(false, true);
    let frame = source.observe().await.unwrap();
    for name in [crate::sources::FILE_CAPACITY.name, crate::sources::SEQUENCE_CAPACITY.name] {
        let coverage = frame.sources.iter().find(|item| item.source == name).unwrap();
        assert_eq!(coverage.state, SourceState::Unavailable);
        assert_eq!(coverage.records, 0);
        assert_eq!(coverage.error_code, Some(ErrorCode::PermissionDenied));
        assert!(!coverage.complete_scope);
    }
    assert_eq!(frame.sources[0].state, SourceState::Collected);
    assert_eq!(
        frame.sources.iter().find(|source| source.source == crate::sources::LOG_CAPACITY.name).unwrap().state,
        SourceState::Collected
    );
}

#[tokio::test]
async fn source_pressure_stops_before_further_statistics_clocks_or_verification_queries() {
    for (sample, reason) in [
        (pressure(true), CollectionStop::Pressure),
        (replace(&pressure(false), &[("avg_cpu_percent", Val::Float(95.0))]), CollectionStop::Pressure),
        (replace(&pressure(false), &[("avg_cpu_percent", Val::Null)]), CollectionStop::PressureUnavailable),
    ] {
        let replies = vec![
            Ok(vec![Rec::of(&[("edition", Val::Int(5))])]),
            Ok(vec![identity()]),
            Ok(vec![primary(OPENED)]),
            Ok(vec![property_clock(true, OPENED)]),
            Ok(vec![sample]),
        ];
        let mut source = operational(FakeRead::new(replies), &CollectionSubject::Database, &budget()).unwrap();
        assert_eq!(CollectionStop::from_error(&source.observe().await.err().unwrap()), reason);

        assert!(source.verify().await.is_err());
        assert_eq!(source.query_count(), 5);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

/// Nothing of such a read is kept, whatever it had before. Its queue would look like one in which nobody waits.
#[tokio::test]
async fn a_database_that_uses_half_of_its_workers_refuses_the_whole_read_and_says_so() {
    let script = || {
        let servers = [primary(OPENED), primary(CHECKED)];
        replies_with_properties(true, false, identity(), servers, property_clock(true, OPENED))
    };
    let is_check = |reply: &crate::read::ReadResult<Vec<Rec>>| {
        let row = reply.as_ref().ok().and_then(|rows| rows.first());
        row.is_some_and(|row| row.columns().any(|(name, _)| name == "max_worker_percent"))
    };
    let checks = script().iter().enumerate().filter(|(_, reply)| is_check(reply)).map(|(at, _)| at).collect::<Vec<_>>();
    assert!(checks.len() > culprit_mssql_knowledge::operations::reads::queues::KINDS.len());
    for check in checks {
        let mut replies = script();
        replies[check] = Ok(vec![replace(&pressure(false), &[("max_worker_percent", Val::Float(50.0))])]);
        let mut source = operational(FakeRead::new(replies), &CollectionSubject::Database, &budget()).unwrap();
        let refused = source.observe().await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&refused), CollectionStop::Pressure);
        let reading = refused.diagnostic().and_then(|diagnostic| diagnostic.pressure.clone()).unwrap();
        assert_eq!(
            (reading.scope, reading.metric.as_deref()),
            (MeasurementScope::Database, Some("max_worker_percent"))
        );
        assert_eq!((reading.value, reading.limit), (Some(50.0), Some(50.0)));
        assert_eq!(source.query_count() as usize, check + 1, "nothing is asked after the refusal");
        assert!(source.verify().await.is_err());
        let _ = source.close().await;
    }
}

#[tokio::test]
async fn a_copy_that_hides_which_one_it_is_gets_no_operational_read_and_a_change_of_the_role_ends_one() {
    let readonly = replace(&identity(), &[("updateability", Val::Text("READ_ONLY".into()))]);
    let edition = Ok(vec![Rec::of(&[("edition", Val::Int(5))])]);
    let replies = vec![edition, Ok(vec![readonly]), Ok(vec![server("READ_ONLY", Val::Null, OPENED)])];
    let mut initial = operational(FakeRead::new(replies), &CollectionSubject::Database, &budget()).unwrap();
    assert_eq!(initial.observe().await.err().unwrap().code, ErrorCode::Unsupported);
    assert_eq!(initial.query_count(), 3);

    let readable = server("READ_ONLY", Val::Text(REPLICA.into()), CHECKED);
    let another = server("READ_WRITE", Val::Text("91487244-730d-4b83-8e49-d482241c7289".into()), CHECKED);
    let restarted = replace(&primary(CHECKED), &[("local_started_ticks", Val::Int(200))]);
    for (after, is_same) in [(readable, false), (another, false), (restarted, false), (primary(CHECKED), true)] {
        let servers = [primary(OPENED), after];
        let replies = replies_with_properties(true, false, identity(), servers, property_clock(true, OPENED));
        let mut changed = operational(FakeRead::new(replies), &CollectionSubject::Database, &budget()).unwrap();
        changed.observe().await.unwrap();
        assert_eq!(changed.verify().await.is_ok_and(|same| same), is_same);
    }
}

/// The session survives one statement that ran out of time and no second one, and the last question still has to be answered.
#[tokio::test]
async fn a_slow_question_about_the_pool_costs_only_its_answer_and_after_a_slow_source_nobody_asks_it() {
    use culprit_mssql_knowledge::session::scripted::Pinned;
    let late = || Err(crate::read::ReadError::Stopped(CollectionStop::TimedOut));
    let replies = || {
        let servers = [primary(OPENED), primary(CHECKED)];
        replies_with_properties(true, false, identity(), servers, property_clock(true, OPENED))
    };
    // After the pool come only the clock and the server's last answer. Before it stands the last statement of a source.
    let pool = replies().len() - 3;
    let mut slow_pool = replies();
    slow_pool[pool] = late();
    let mut slow_source = replies();
    slow_source[pool - 1] = late();
    let _ = slow_source.remove(pool);
    for (script, asks) in [(slow_pool, true), (slow_source, false)] {
        let session = FakeRead::new(script).with_generation(1).with_binding(Pinned);
        let mut source = operational(session, &CollectionSubject::Database, &budget()).unwrap();
        let frame = source.observe().await.unwrap();
        assert_eq!(frame.shared_with, None);
        let asked = source.trace.calls().iter().any(|call| call.sql.contains("@culprit_pool_name"));
        assert_eq!(asked, asks);
        let slow = frame.sources.iter().filter(|source| source.stopped == Some(CollectionStop::TimedOut)).count();
        assert_eq!(slow, usize::from(!asks), "{:?}", frame.sources);
        assert!(source.verify().await.unwrap());
    }
}

/// So an incident about its workers can go on from one read to the next, and ends with the server.
#[tokio::test]
async fn the_primary_says_which_server_it_is_and_since_when_as_far_as_the_login_may_know() {
    use culprit_mssql_knowledge::activity::reads::held::database_context::fixture::epoch_fields;
    let hidden = |at: &str| replace(&primary(at), &epoch_fields(false));
    let shown = [primary(OPENED), primary(CHECKED)];
    for (servers, shows_start) in [(shown, true), ([hidden(OPENED), hidden(CHECKED)], false)] {
        let replies = replies_with_properties(true, false, identity(), servers, property_clock(true, OPENED));
        let mut source = operational(FakeRead::new(replies), &CollectionSubject::Database, &budget()).unwrap();
        let frame = source.observe().await.unwrap();
        let SourcePartition::InstanceLocal { member: Some(member), epoch } = &frame.context.partition else {
            panic!("{:?}", frame.context.partition)
        };
        assert_eq!((member.native.id.as_str(), epoch.is_some()), (REPLICA, shows_start));
        assert_eq!(frame.sources[0].server_started_at.is_some(), shows_start);
        assert!(frame.sources[0].only_writer);
        assert_eq!(frame.local_database_writable(), Some(true));
        for source in frame.sources.iter().filter(|source| source.records > 0) {
            assert!(source.complete_scope, "{source:?}");
            let right = source.hidden_from().and_then(|answer| answer.right.as_deref());
            assert_eq!(right, (!shows_start).then_some("##MS_ServerStateReader##"), "{source:?}");
        }
        assert!(source.verify().await.unwrap());
    }
}

/// What a pool and its databases wait for together opens one incident, so both have to name the same process.
#[tokio::test]
async fn a_database_names_the_process_of_its_pool_as_the_pool_does_and_a_copy_names_its_own() {
    use crate::telemetry::state::pool_operational::{pool_subject, replies as of_the_pool};
    let mut pool = operational(FakeRead::new(of_the_pool()).with_generation(1), &pool_subject(), &budget()).unwrap();
    let pool = pool.observe().await.unwrap().context.partition;
    let process = of_the_pool()[2].as_ref().unwrap()[0].clone();
    let start =
        process.columns().filter(|(name, _)| name.starts_with("local_")).map(|(name, value)| (name, value.clone()));
    let start = start.collect::<Vec<_>>();
    let served = replace(&primary(OPENED), &start);
    let copy =
        replace(&served, &[("updateability", Val::Text("READ_ONLY".into())), ("local_started_ticks", Val::Int(150))]);
    let hidden = replace(
        &served,
        &culprit_mssql_knowledge::activity::reads::held::database_context::fixture::epoch_fields(false),
    );
    let in_the_pool = || Ok(vec![member_of(Val::Text("fixture-pool".into()))]);
    let refused = Err(refusal(ErrorCode::PermissionDenied, 300));
    let same_pool = |process: &Option<SourcePartition>| {
        process.as_ref().map(|process| (process == &pool, process.member() == pool.member()))
    };
    for (row, answer, expected) in [
        (&served, Some(in_the_pool()), Some((true, true))),
        (&copy, Some(in_the_pool()), Some((false, true))),
        (&served, Some(Ok(vec![member_of(Val::Null)])), None),
        (&served, Some(refused), None),
        (&hidden, None, None),
    ] {
        let role = row.columns().find(|(name, _)| *name == "updateability").unwrap().1.clone();
        let identity = replace(&identity(), &[("updateability", role)]);
        let shows_start = answer.is_some();
        let servers = [row.clone(), replace(row, &[("observed_at", Val::Text(CHECKED.into()))])];
        let mut replies = replies_with_properties(true, false, identity, servers, property_clock(true, OPENED));
        if let Some(answer) = answer {
            let before_the_last_two = replies.len() - 3;
            replies[before_the_last_two] = answer;
        }
        let mut source = operational(FakeRead::new(replies), &CollectionSubject::Database, &budget()).unwrap();
        let frame = source.observe().await.unwrap();
        assert_eq!(same_pool(&frame.shared_with), expected);
        let asked = source.trace.calls().iter().filter(|call| call.sql.contains("@culprit_pool_name")).count();
        assert_eq!(asked, usize::from(shows_start), "without the start its pool says nothing about the process");
        assert!(source.verify().await.unwrap());
    }
}

fn point_reader(reply: crate::read::ReadResult<Vec<Rec>>) -> FakeRead {
    FakeRead::new(point_replies(reply))
}
pub(in crate::telemetry) fn point_replies(
    reply: crate::read::ReadResult<Vec<Rec>>,
) -> Vec<crate::read::ReadResult<Vec<Rec>>> {
    vec![
        Ok(vec![Rec::of(&[("edition", Val::Int(5))])]),
        Ok(vec![identity()]),
        Ok(vec![clock(false, "2020-01-01T06:02:00Z")]),
        Ok(vec![pressure(false)]),
        reply,
        Ok(vec![clock(false, "2020-01-01T06:02:01Z")]),
        Ok(vec![identity()]),
    ]
}
fn wait_point_source(reply: crate::read::ReadResult<Vec<Rec>>) -> Scripted<WaitCounterRequest> {
    scripted(
        "mssql.wait-counters",
        point_reader(reply),
        WaitCounterRequest,
        &CollectionSubject::Database,
        &budget(),
        None,
    )
    .unwrap()
}

#[tokio::test]
async fn retiring_observation_does_not_verify_and_closes_the_held_reader_once() {
    let mut source =
        operational(FakeRead::new(vec![]).pause_on_query(1), &CollectionSubject::Database, &budget()).unwrap();
    assert!(tokio::time::timeout(std::time::Duration::from_millis(1), source.observe()).await.is_err());
    assert_eq!(source.query_count(), 1);
    assert!(source.verify().await.is_err());
    assert_eq!(source.query_count(), 1);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(source.trace.close_count(), 1);
}

#[tokio::test]
async fn wait_snapshots_export_native_types_and_counter_semantics_with_per_source_closure() {
    let row = |wait: &str| {
        Rec::of(&[
            ("wait_type", Val::Text(wait.into())),
            ("waiting_tasks_count", Val::Int(3)),
            ("wait_time_ms", Val::Int(9_007_199_254_740_993)),
            ("signal_wait_time_ms", Val::Int(1)),
            ("max_wait_time_ms", Val::Int(10)),
        ])
    };
    let mut source = wait_point_source(Ok(vec![row("WRITELOG"), row("SLEEP_TASK")]));
    let frame = source.observe().await.unwrap();
    assert_eq!(frame.coverage.records, 2);
    assert!(frame.coverage.complete_scope);
    let records = frame.rows;
    assert_eq!(records.len(), 2);
    for counter in records {
        assert_eq!(counter.wait_time_ms.get(), 9_007_199_254_740_993);
    }
    assert!(source.verify().await.unwrap());
    assert_eq!(source.query_count(), 7);
}

#[tokio::test]
async fn failed_wait_counter_reads_preserve_unknown_coverage_without_claiming_a_clean_database() {
    let mut source = wait_point_source(Err(ReadError::Stopped(CollectionStop::RowLimit)));
    let frame = source.observe().await.unwrap();
    assert_eq!(frame.coverage.records, 0);
    assert_eq!(frame.coverage.state, SourceState::Unavailable);
    assert_eq!(frame.coverage.stopped, Some(CollectionStop::RowLimit));
    assert!(!frame.coverage.complete_scope);
    assert!(frame.rows.is_empty());
    assert!(source.verify().await.unwrap());
}

pub(in crate::telemetry) fn settings_replies() -> Vec<crate::read::ReadResult<Vec<Rec>>> {
    use culprit_mssql_knowledge::catalog::reads::settings::fixture::{database, options, scoped};
    let mut replies = vec![
        Ok(vec![Rec::of(&[("edition", Val::Int(5))])]),
        Ok(vec![identity()]),
        Ok(vec![clock(true, "2020-01-01T06:02:00Z")]),
    ];
    for row in [database(), scoped(), options()] {
        replies.extend([Ok(vec![pressure(false)]), Ok(vec![row])]);
    }
    replies.extend([Ok(vec![clock(true, "2020-01-01T06:02:01Z")]), Ok(vec![identity()])]);
    replies
}

fn settings_source(io: FakeRead, budget: CollectionBudget) -> crate::telemetry::FrozenCapture<SettingsRequest> {
    let opening =
        culprit_mssql_knowledge::query_store::reads::history::fixture::opening(CollectionSubject::Database, budget);
    crate::telemetry::frozen::on_session(io, SettingsRequest, opening).unwrap()
}

#[tokio::test]
async fn settings_use_one_point_profile_with_source_coverage_and_stable_capture_ids() {
    use crate::settings::Kind;
    let budget = CollectionBudget { page_rows: 32, ..Default::default() };
    let mut source = settings_source(FakeRead::new(settings_replies()), budget);
    let frame = source.observe().await.unwrap();
    assert_eq!(frame.values.len(), 46);
    assert_eq!(frame.coverage.len(), 4);
    assert_eq!(
        frame.coverage.iter().find(|row| row.source == Kind::Server.source().name).unwrap().state,
        SourceState::NotApplicable
    );
    let options = frame
        .values
        .iter()
        .filter(|value| value.catalog.source() == Kind::QueryStore.source().name)
        .map(|value| {
            assert_eq!(value.catalog.namespace(), Kind::QueryStore.catalog().namespace());
            assert_eq!(value.catalog.scope(), Kind::QueryStore.catalog().scope());
            (value.name.as_str(), value.nature)
        })
        .collect::<std::collections::BTreeMap<_, _>>();
    assert_eq!(options.len(), 21);
    assert_eq!(options, crate::query_store::options::fields().collect::<std::collections::BTreeMap<_, _>>());
    assert!(source.verify().await.unwrap());
    assert_eq!(source.query_count(), 11, "the expanded option roster shares the same native dispatch");
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}
#[tokio::test]
async fn settings_flattened_from_one_native_row_cannot_overrun_the_total_snapshot_budget() {
    let budget = CollectionBudget { max_snapshot_rows: 1, ..Default::default() };
    let mut replies = vec![
        Ok(vec![Rec::of(&[("edition", Val::Int(5))])]),
        Ok(vec![identity()]),
        Ok(vec![clock(true, "2020-01-01T06:02:00Z")]),
    ];
    for values in [
        vec![culprit_mssql_knowledge::catalog::reads::settings::fixture::database()],
        vec![],
        vec![culprit_mssql_knowledge::catalog::reads::settings::fixture::options()],
    ] {
        replies.extend([Ok(vec![pressure(false)]), Ok(values)]);
    }
    replies.extend([Ok(vec![clock(true, "2020-01-01T06:02:01Z")]), Ok(vec![identity()])]);
    let mut source = settings_source(FakeRead::new(replies), budget);
    let frame = source.observe().await.unwrap();
    assert!(frame.values.is_empty());
    assert_eq!(frame.coverage[0].state, SourceState::Unavailable);
    assert_eq!(frame.coverage[0].stopped, Some(CollectionStop::RowLimit));
    assert!(!frame.coverage[0].complete_scope);
    assert!(source.verify().await.unwrap());
    assert_eq!(source.query_count(), 11);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn slow_cache_profile_owns_its_counts_and_bytes_without_joining_fast_operational_reads() {
    let mut source = query_plan(FakeRead::new(cache_summary_replies()), QueryPlanPoint::CacheSummary);
    let frame = source.observe().await.unwrap();
    assert_eq!(frame.sources.len(), 1);
    assert_eq!(frame.sources[0].records, 6);
    assert_eq!(frame.sources[0].source, crate::sources::PLAN_CACHE_USE.name);
    assert!(frame.sources[0].complete_scope);
    assert!(matches!(frame.rows, QueryPlanRows::CacheSummary(Some(_))));
    assert!(source.verify().await.unwrap());
    assert!(!point::families().iter().any(|family| family.source().name == crate::sources::PLAN_CACHE_USE.name));
}

/// In production the closing clock found no connection, and the denial was reported as a changed source.
#[tokio::test]
async fn a_denied_plan_cache_is_unavailable_and_the_capture_completes_on_its_own_connection() {
    let target = database_context().target();
    let approval = crate::telemetry::scripted_profile::builtin(target, SourcePartition::Target, Some(true), || true);
    let denied = FakeRead::new(point_replies(Err(refusal(ErrorCode::PermissionDenied, 300))));
    let mut source =
        query_plan(denied.with_generation(1).with_binding(approval.guard().clone()), QueryPlanPoint::CacheSummary);
    let frame = source.observe().await.unwrap();
    let [coverage] = frame.sources.as_slice() else { panic!("one source") };
    assert_eq!((coverage.state, coverage.error_code), (SourceState::Unavailable, Some(ErrorCode::PermissionDenied)));
    assert!(matches!(frame.rows, QueryPlanRows::CacheSummary(None)), "a denied counter is never zero");
    assert!(source.verify().await.unwrap());
}

#[tokio::test]
async fn a_failed_tuning_source_preserves_successful_siblings_and_their_individual_coverage() {
    use culprit_mssql_knowledge::query_store::reads::tuning::native::fixture::{forced_row, layout_row, option_row};
    let replies = vec![
        Ok(vec![Rec::of(&[("edition", Val::Int(5))])]),
        Ok(vec![identity()]),
        Ok(vec![clock(true, "2020-01-01T06:02:00Z")]),
        Ok(vec![pressure(false)]),
        Ok(vec![layout_row()]),
        // Query Store lists no other replica.
        Ok(vec![]),
        Ok(vec![pressure(false)]),
        Ok(vec![option_row()]),
        Ok(vec![pressure(false)]),
        Err(refusal(ErrorCode::PermissionDenied, 300)),
        Ok(vec![pressure(false)]),
        Ok(vec![forced_row()]),
        Ok(vec![pressure(false)]),
        Ok(vec![]),
        Ok(vec![clock(true, "2020-01-01T06:02:01Z")]),
        Ok(vec![identity()]),
    ];
    let mut source = query_plan(FakeRead::new(replies), QueryPlanPoint::Tuning);
    let frame = source.observe().await.unwrap();
    let QueryPlanRows::Tuning(rows) = frame.rows else { panic!("tuning rows") };
    assert_eq!(rows.len(), 2);
    assert_eq!(frame.sources.len(), 4);
    assert_eq!(frame.sources[1].state, SourceState::Unavailable);
    assert!(!frame.sources[1].complete_scope);
    assert_eq!(frame.sources[3].state, SourceState::Empty);
    assert!(frame.sources[3].complete_scope);
    assert!(source.verify().await.unwrap());
}

#[tokio::test]
async fn failed_tuning_layout_never_retries_metadata_or_runs_unusable_source_or_pressure_queries() {
    let replies = vec![
        Ok(vec![Rec::of(&[("edition", Val::Int(5))])]),
        Ok(vec![identity()]),
        Ok(vec![clock(true, "2020-01-01T06:02:00Z")]),
        Ok(vec![pressure(false)]),
        Err(refusal(ErrorCode::PermissionDenied, 300)),
        Ok(vec![clock(true, "2020-01-01T06:02:01Z")]),
        Ok(vec![identity()]),
    ];
    let mut source = query_plan(FakeRead::new(replies), QueryPlanPoint::Tuning);
    let frame = source.observe().await.unwrap();
    let QueryPlanRows::Tuning(rows) = frame.rows else { panic!("tuning rows") };
    assert!(rows.is_empty());
    assert_eq!(frame.sources.len(), 4);
    assert!(frame.sources.iter().all(|source| source.state == SourceState::Unavailable && !source.complete_scope));
    assert_eq!(source.query_count(), 6);
    assert!(source.verify().await.unwrap());
    assert_eq!(source.query_count(), 7);
}

fn terminal_failures() -> Vec<Error> {
    [
        CollectionStop::TimedOut,
        CollectionStop::Cancelled,
        CollectionStop::CancellationUnconfirmed,
        CollectionStop::QueryLimit,
        CollectionStop::ByteLimit,
        CollectionStop::PageLimit,
        CollectionStop::Pressure,
        CollectionStop::PressureUnavailable,
        CollectionStop::SourceChanged,
    ]
    .into_iter()
    .map(CollectionStop::error)
    .chain(
        [ErrorCode::Timeout, ErrorCode::AuthFailed, ErrorCode::ConnectionFailed]
            .into_iter()
            .map(|code| Error::new(code, "fixture native read failed")),
    )
    .collect()
}

#[tokio::test]
async fn terminal_instance_reads_stop_before_sibling_sources_and_cannot_publish_staged_records() {
    use crate::instance::test_support::{epoch, metadata};
    let subject = CollectionSubject::Shared {
        resource: SharedResourceIdentity {
            engine: culprit_mssql_knowledge::ID,
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("fixture-machine").qualified("kind", "sql-server-network-machine"),
            native: NativeIdentity::new("fixture-machine\\NATIVE").qualified("kind", "sql-server-instance"),
        },
    };
    for error in terminal_failures() {
        let mut source = operational(
            FakeRead::new(vec![
                Ok(vec![metadata()]),
                Ok(vec![epoch(100)]),
                Ok(vec![clock(false, "2020-01-01T06:02:00Z")]),
                Ok(vec![space_row()]),
                Err(ReadError::Source(error.clone())),
            ]),
            &subject,
            &budget(),
        )
        .unwrap();
        let actual = source.observe().await.err().unwrap();
        assert_eq!(actual.code, error.code);
        assert_eq!(actual.detail, error.detail);

        assert!(source.verify().await.is_err());
        assert_eq!(source.query_count(), 5, "no sibling, clock, pressure or identity query follows the stop");
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        assert_eq!(source.trace.close_count(), 1);
    }
}

#[tokio::test]
async fn terminal_tuning_layout_reads_stop_before_follow_up_sources_or_verification_queries() {
    for error in terminal_failures() {
        let mut source = query_plan(
            FakeRead::new(vec![
                Ok(vec![Rec::of(&[("edition", Val::Int(5))])]),
                Ok(vec![identity()]),
                Ok(vec![clock(true, "2020-01-01T06:02:00Z")]),
                Ok(vec![pressure(false)]),
                Err(ReadError::Source(error.clone())),
            ]),
            QueryPlanPoint::Tuning,
        );
        let actual = source.observe().await.err().unwrap();
        assert_eq!(actual.code, error.code);
        assert_eq!(actual.detail, error.detail);
        assert!(source.verify().await.is_err());
        assert_eq!(source.query_count(), 5);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn terminal_optional_index_associations_stop_before_the_final_clock_and_identity_queries() {
    for error in terminal_failures() {
        let mut source = missing_indexes(FakeRead::new(vec![
            Ok(vec![Rec::of(&[("edition", Val::Int(5))])]),
            Ok(vec![identity()]),
            Ok(vec![clock(true, "2020-01-01T06:02:00Z")]),
            Ok(vec![pressure(false)]),
            Ok(vec![culprit_mssql_knowledge::catalog::reads::missing_indexes::fixture::row()]),
            Err(ReadError::Source(error.clone())),
        ]));
        let actual = source.observe().await.err().unwrap();
        assert_eq!(actual.code, error.code);
        assert_eq!(actual.detail, error.detail);
        assert!(source.verify().await.is_err());
        assert_eq!(source.query_count(), 6);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn groups_of_a_database_without_room_are_not_asked_about_and_the_one_before_them_stays() {
    let budget = CollectionBudget { max_snapshot_rows: 1, ..budget() };
    let mut source = operational(
        FakeRead::new(vec![
            Ok(vec![Rec::of(&[("edition", Val::Int(5))])]),
            Ok(vec![identity()]),
            Ok(vec![primary(OPENED)]),
            Ok(vec![property_clock(true, OPENED)]),
            Ok(vec![member_of(Val::Null)]),
            Ok(vec![clock(true, "2020-01-01T06:02:01Z")]),
            Ok(vec![primary(CHECKED)]),
        ]),
        &CollectionSubject::Database,
        &budget,
    )
    .unwrap();
    let frame = source.observe().await.unwrap();
    let (kept, unread): (Vec<_>, Vec<_>) = frame.sources.iter().partition(|source| source.records > 0);
    assert_eq!(kept.iter().map(|source| source.source.as_str()).collect::<Vec<_>>(), [DATABASE_PROPERTIES_SOURCE]);
    assert!(unread.iter().any(|source| source.stopped == Some(CollectionStop::RowLimit)));
    let answered = [SourceState::Collected, SourceState::Empty];
    assert!(unread.iter().all(|source| !answered.contains(&source.state)), "nobody may take them for empty");
    assert_eq!(source.query_count(), 6, "beside the first row only the server's identity, its pool and its clock");
    assert!(source.verify().await.unwrap());
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

mod configured_log_rates;

#[tokio::test]
async fn selected_operational_properties_share_the_first_clock_dispatch_and_keep_native_state_separate() {
    let mut source = source(true, false);
    let frame = source.observe().await.unwrap();
    let coverage = frame.sources.iter().find(|row| row.source == DATABASE_PROPERTIES_SOURCE).unwrap();
    assert_eq!(coverage.records, 1);
    let OperationalPopulation::DatabaseProperties(point) = &frame.batches[0].population else { panic!() };
    assert_eq!(point.database, "sample");
    assert_eq!(point.catalog_state.code, Some(0));
    assert_eq!(point.catalog_read_only, Some(false));
    assert_eq!(source.trace.calls().iter().filter(|call| call.sql == crate::database_properties::query()).count(), 1);
    assert_eq!(
        source.trace.calls().iter().filter(|call| call.sql == culprit_mssql_knowledge::session::CLOCK).count(),
        1,
        "only final clock remains the ordinary clock statement"
    );
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn hidden_optional_database_properties_keep_the_original_clock_and_other_operational_sources() {
    // The dynamic batch's permission catch returns the native clock without a fabricated catalog point.
    let properties = Rec::of(&[
        ("observed_at", Val::Text("2020-01-01T06:02:00Z".into())),
        ("metadata_visibility", Val::Int(1)),
        ("selected_database", Val::Text("sample".into())),
        ("property_error_number", Val::Int(229)),
    ]);
    let mut source = source_with_properties(true, false, identity(), properties);
    let frame = source.observe().await.unwrap();
    let coverage = frame.sources.iter().find(|row| row.source == DATABASE_PROPERTIES_SOURCE).unwrap();
    assert_eq!(coverage.state, SourceState::Unavailable);
    assert_eq!(coverage.records, 0);
    assert_eq!(coverage.error_code, Some(ErrorCode::PermissionDenied));
    assert_eq!(record_count(&frame), 10);
    assert_eq!(frame.context.observed_from, canonical_time("2020-01-01T06:02:00Z").unwrap());
    assert!(frame.sources.iter().any(|row| row.state == SourceState::Collected));
    assert_eq!(source.trace.calls().iter().filter(|call| call.sql == crate::database_properties::query()).count(), 1);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

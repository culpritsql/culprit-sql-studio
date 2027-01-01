use super::*;
use crate::instance::test_support::{epoch, metadata};
use crate::read::Parameter;
use crate::resources::test_support::{FakeRead, replace};
use crate::value::{Rec, Val};
use culprit_model::{ErrorCode, NativeIdentity, SharedResourceIdentity};
use culprit_mssql_knowledge::deadlock_history::reads::system_health::fixture::configuration;
use culprit_mssql_knowledge::event_files::fixture::{FILE, event_row, file_row};
use culprit_mssql_knowledge::plan_capture::fixture::{KEY_LOOKUP_XDL, event};
use culprit_mssql_knowledge::resources::reads::history::fixture::instance_pressure_row;

const FROM: &str = "2020-01-01T06:00:00Z";
const UNTIL: &str = "2020-01-01T06:01:00Z";

fn subject() -> CollectionSubject {
    CollectionSubject::Shared {
        resource: SharedResourceIdentity {
            engine: culprit_mssql_knowledge::ID,
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("fixture-machine").qualified("kind", "sql-server-network-machine"),
            native: NativeIdentity::new(r"fixture-machine\NATIVE").qualified("kind", "sql-server-instance"),
        },
    }
}

fn budget() -> CollectionBudget {
    CollectionBudget { page_rows: 1, ..Default::default() }
}

fn replies(events: Vec<Rec>, final_configuration: Vec<Rec>, final_instance: Rec) -> FakeRead {
    replies_to_steps(vec![events], final_configuration, final_instance)
}

/// The events that each step of the read gets from the file.
fn replies_to_steps(steps: Vec<Vec<Rec>>, final_configuration: Vec<Rec>, final_instance: Rec) -> FakeRead {
    let before = [metadata(), epoch(100), configuration(), instance_pressure_row(), file_row(FILE)];
    let after = [
        final_configuration,
        vec![replace(&final_instance, &[("observed_at", Val::Text("2020-01-01T06:03:00Z".into()))])],
        vec![epoch(100)],
    ];
    FakeRead::new(before.map(|row| vec![row]).into_iter().chain(steps).chain(after).map(Ok).collect())
}

fn rows() -> Vec<Rec> {
    let at = "2020-01-01T06:00:01.1234567Z";
    let named = event(at);
    let unnamed = event("2020-01-01T06:00:01.1234568Z").replace(r#" currentdbname="shop""#, "");
    vec![event_row(1, 512, at, &named), event_row(2, 512, "2020-01-01T06:00:01.1234568Z", &unnamed)]
}

async fn consume(source: &mut EventReader<FakeRead>) -> (DeadlockHistoryHeader, Vec<DeadlockEvent>) {
    let header = source.observe().await.unwrap();
    let mut cursor = None;
    let mut all = Vec::new();
    loop {
        let EventPage::Page { records, next_cursor } =
            source.read_page(TelemetryStream::DeadlockEvents, cursor.as_deref()).await.unwrap()
        else {
            panic!("expected deadlock page")
        };
        all.extend(records);
        cursor = next_cursor;
        if cursor.is_none() {
            break;
        }
    }
    (header, all)
}

#[tokio::test]
async fn shared_original_source_keeps_named_other_and_unresolved_graphs_without_a_database_owner_or_complete_history() {
    let rows = rows();
    let mut source = fixture(
        replies(rows, vec![configuration()], metadata()),
        &subject(),
        FROM,
        UNTIL,
        &budget(),
        "unused-label".into(),
        1433,
    )
    .unwrap();
    assert_eq!(source.query_count(), 0);
    let (header, records) = consume(&mut source).await;
    assert!(matches!(header.target, CollectionTarget::Shared(_)));
    assert!(matches!(header.partition, SourcePartition::InstanceLocal { member: Some(_), epoch: Some(_) }));
    assert!(!CollectionSubject::Database.accepts(&header.target));
    assert!(!header.history.history_complete && header.history.retained_from.is_none());
    assert_eq!(records.len(), 2);
    let first = &records[0];
    let second = &records[1];
    assert_ne!(first.position, second.position, "fractional native clocks remain event identity");
    assert!(first.processes.iter().all(|process| process.database.is_some()));
    assert!(second.processes.iter().all(|process| process.database.is_none()));
    assert!(records.iter().all(|row| {
        row.processes
            .iter()
            .all(|process| process.login.is_some() && process.host.is_some() && process.application.is_some())
    }));
    let verified = source.recheck().await.unwrap();
    let shutdown = source.close().await;
    assert!(verified);
    assert_eq!(shutdown, SourceShutdown::Quiescent);
    assert_eq!(source.query_count(), 9);
    assert!(
        source.read.session().calls.iter().all(|call| !call.sql.contains("sys.dm_xe_sessions")),
        "active emitter state is not retained-file ownership"
    );
    assert_eq!(source.read.session().closed, 1);
    assert!(source.read.session().calls.iter().all(|call| !call.sql.contains("dm_xe_session_targets")));
    assert!(source.read.session().calls.iter().all(|call| !call.sql.contains("dm_xe_database_session_targets")));
}

#[tokio::test]
async fn native_tick_xel_parameters_preserve_the_original_window_through_recheck() {
    use culprit_model::parse_utc_instant;
    let from = "2020-01-01T08:00:01.123456701+02:00";
    let until = "2020-01-01T06:00:01.123456801Z";
    let next = "2020-01-01T06:00:01.1234569Z";
    let selected = [rows(), vec![event_row(3, 512, next, &event(next))]].concat();
    let mut source = fixture(
        replies(selected, vec![configuration()], metadata()),
        &subject(),
        from,
        until,
        &budget(),
        "unused".into(),
        1433,
    )
    .unwrap();
    let (header, records) = consume(&mut source).await;
    assert_eq!(parse_utc_instant(&header.history.from).unwrap(), parse_utc_instant(from).unwrap());
    assert_eq!(parse_utc_instant(&header.history.until).unwrap(), parse_utc_instant(until).unwrap());
    assert_eq!(records.len(), 1);
    assert!(header.history.accepts(&records[0].at));
    assert!(!header.history.accepts("2020-01-01T06:00:01.1234567Z"));
    assert!(source.recheck().await.unwrap());
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    let read = &source.read.session().calls[5];
    assert_eq!(read.parameters.len(), 6, "the server is asked for a time only after it has shown how it compares one");
}

#[tokio::test]
async fn current_process_and_xe_witness_do_not_relabel_the_generation_of_an_older_rollover_event() {
    let at = "2019-01-01T06:00:01Z";
    let rows = vec![event_row(1, 512, at, &event(at))];
    let mut source = fixture(
        replies(rows, vec![configuration()], metadata()),
        &subject(),
        "2019-01-01T06:00:00Z",
        "2019-01-01T06:01:00Z",
        &budget(),
        "unused".into(),
        1433,
    )
    .unwrap();
    let (header, records) = consume(&mut source).await;
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].at, "2019-01-01T06:00:01.000000000Z");
    assert!(!header.history.history_complete);
    assert!(source.recheck().await.unwrap());
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn changed_native_process_or_persistent_file_configuration_prevents_completed_capture() {
    for changed in ["process", "catalog-session", "target", "file", "dropped"] {
        let mut final_configuration = configuration();
        let mut final_instance = metadata();
        match changed {
            "process" => final_instance = replace(&final_instance, &[("process_id", Val::Int(43))]),
            "catalog-session" => {
                final_configuration = replace(&final_configuration, &[("event_session_id", Val::Int(2))])
            }
            "target" => final_configuration = replace(&final_configuration, &[("target_id", Val::Int(2))]),
            "file" => {
                final_configuration = replace(
                    &final_configuration,
                    &[("file_path", Val::Text("/var/opt/mssql/log/another-health.xel".into()))],
                )
            }
            "dropped" => {}
            _ => unreachable!(),
        }
        let final_configuration = if changed == "dropped" { vec![] } else { vec![final_configuration] };
        let mut source = fixture(
            replies(rows(), final_configuration, final_instance),
            &subject(),
            FROM,
            UNTIL,
            &budget(),
            "unused".into(),
            1433,
        )
        .unwrap();
        consume(&mut source).await;
        let completion = source.recheck().await;
        let shutdown = source.close().await;
        if changed == "dropped" {
            assert_eq!(completion.unwrap_err().code, ErrorCode::Unsupported);
        } else {
            assert!(!completion.unwrap(), "{changed}");
        }
        assert_eq!(shutdown, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn a_path_from_an_unknown_folder_and_wrong_subject_never_trigger_runtime_target_fallback() {
    let mut source = fixture(
        FakeRead::new(vec![
            Ok(vec![metadata()]),
            Ok(vec![epoch(100)]),
            Ok(vec![replace(&configuration(), &[("file_path", Val::Text("log/system_health.xel".into()))])]),
        ]),
        &subject(),
        FROM,
        UNTIL,
        &budget(),
        "unused".into(),
        1433,
    )
    .unwrap();
    assert_eq!(source.observe().await.err().unwrap().code, ErrorCode::Unsupported);
    assert_eq!(source.read.session().calls.len(), 3);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    let mut foreign = subject();
    let CollectionSubject::Shared { resource } = &mut foreign else { panic!() };
    resource.native.id = "foreign-native-instance".into();
    let mut source = fixture(
        FakeRead::new(vec![Ok(vec![metadata()]), Ok(vec![epoch(100)])]),
        &foreign,
        FROM,
        UNTIL,
        &budget(),
        "unused".into(),
        1433,
    )
    .unwrap();
    assert_eq!(CollectionStop::from_error(&source.observe().await.err().unwrap()), CollectionStop::SourceChanged);
    assert_eq!(source.read.session().calls.len(), 2);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn unsupported_native_file_timestamp_profiles_stop_before_configuration_or_file_dispatch() {
    for major in ["11", "13"] {
        let mut source = fixture(
            FakeRead::new(vec![
                Ok(vec![replace(&metadata(), &[("major", Val::Text(major.into()))])]),
                Ok(vec![epoch(100)]),
            ]),
            &subject(),
            FROM,
            UNTIL,
            &budget(),
            "unused".into(),
            1433,
        )
        .unwrap();
        assert_eq!(source.observe().await.err().unwrap().code, ErrorCode::Unsupported);
        assert_eq!(source.read.session().calls.len(), 2);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn a_full_answer_says_how_far_it_reaches_and_the_next_read_goes_on_from_there() {
    let bounded = CollectionBudget { max_snapshot_rows: 1, ..budget() };
    let source = |steps, after: Option<&str>| {
        let io = replies_to_steps(steps, vec![configuration()], metadata());
        fixture_after(io, &subject(), FROM, UNTIL, after, &bounded).unwrap()
    };
    let [one, other] = rows().try_into().unwrap();
    let mut first = source(vec![vec![one]], None);
    let (header, records) = consume(&mut first).await;
    assert_eq!(records.len(), 1);
    // SQL Server can still write one that happened before it, so nothing is sure from the beginning of the window on.
    let instant = |at: &str| culprit_model::parse_utc_instant(at).unwrap();
    assert_eq!(header.history.read_until.as_deref().map(instant), Some(instant(FROM)));
    assert_eq!(first.read.session().calls[5].parameters[0], Parameter::Integer(1), "it has no room for a second one");
    assert!(first.recheck().await.unwrap());
    assert_eq!(first.close().await, SourceShutdown::Quiescent);

    // The next one skips it.
    let mut second = source(vec![vec![other]], header.history.next.as_deref());
    let (header, others) = consume(&mut second).await;
    assert_eq!(others.len(), 1);
    assert_ne!(others[0].position, records[0].position);
    assert_eq!(second.read.session().calls[5].parameters[3], Parameter::Integer(1), "one is known");
    assert_eq!(second.close().await, SourceShutdown::Quiescent);

    // Only now somebody knows that these were all.
    assert!(header.history.read_until.is_some());
    let mut third = source(vec![vec![]], header.history.next.as_deref());
    let (header, others) = consume(&mut third).await;
    assert_eq!((others.len(), header.history.read_until), (0, None));
    assert_eq!(third.close().await, SourceShutdown::Quiescent);
}

/// Two sessions of Extended Events can write one deadlock into the same files.
#[tokio::test]
async fn an_event_that_the_files_have_twice_keeps_the_id_and_each_row_has_a_key_of_its_own() {
    let [first, other] = <[Rec; 2]>::try_from(rows()).ok().unwrap();
    let again = replace(&first, &[("number", Val::Int(3)), ("file_offset", Val::Int(1024))]);
    let io = replies(vec![first, other, again], vec![configuration()], metadata());
    let mut source = fixture(io, &subject(), FROM, UNTIL, &budget(), "unused".into(), 1433).unwrap();
    let (_, records) = consume(&mut source).await;
    let numbers = |position: &str| {
        let same = records.iter().filter(|event| event.position == position);
        same.map(|event| event.graph_ordinal).collect::<Vec<_>>()
    };
    assert_eq!(records.len(), 3);
    assert_eq!(numbers(&records[0].position), [0, 1]);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn a_malformed_graph_never_becomes_an_empty_history() {
    let bad = event_row(1, 512, "2020-01-01T06:00:01Z", &KEY_LOOKUP_XDL.replace("</deadlock>", ""));
    let io = replies(vec![bad], vec![configuration()], metadata());
    let mut source = fixture(io, &subject(), FROM, UNTIL, &budget(), "unused".into(), 1433).unwrap();
    source.observe().await.unwrap();
    assert!(source.read_page(TelemetryStream::DeadlockEvents, None).await.is_err());
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn busy_or_unmeasured_server_stops_before_reading_any_event_file() {
    let high_cpu = replace(&instance_pressure_row(), &[("runnable_tasks", Val::Int(1000))]);
    for (sample, expected) in
        [(vec![high_cpu], CollectionStop::Pressure), (vec![], CollectionStop::PressureUnavailable)]
    {
        let io = FakeRead::new(vec![Ok(vec![metadata()]), Ok(vec![epoch(100)]), Ok(vec![configuration()]), Ok(sample)]);
        let mut source = fixture(io, &subject(), FROM, UNTIL, &budget(), "unused".into(), 1433).unwrap();
        source.observe().await.unwrap();
        let error = source.read_page(TelemetryStream::DeadlockEvents, None).await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), expected);
        let calls = &source.read.session().calls;
        assert_eq!(calls.len(), 4);
        assert!(calls.last().unwrap().sql.contains("sys.dm_os_schedulers"));
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn cancellation_keeps_the_same_original_reader_and_unconfirmed_close_remains_failure() {
    let mut io = replies(vec![], vec![configuration()], metadata()).pause_on_query(6);
    io.shutdown = SourceShutdown::Unconfirmed;
    let mut source = fixture(io, &subject(), FROM, UNTIL, &budget(), "unused".into(), 1433).unwrap();
    assert!(tokio::time::timeout(std::time::Duration::from_millis(10), source.observe()).await.is_err());
    assert_eq!(source.read.session().calls.len(), 6);
    assert_eq!(source.read.session().closed, 0);
    assert_eq!(source.close().await, SourceShutdown::Unconfirmed);
    assert_eq!(source.read.session().closed, 1);
}

#[test]
fn shared_profile_only_intersects_caller_limits_and_never_becomes_a_database_or_pool_subject() {
    let strict = CollectionBudget {
        page_rows: 1,
        max_snapshot_rows: 1,
        page_bytes: 1024,
        total_bytes: 2048,
        max_sql_bytes: 1024,
        max_plan_bytes: 1024,
        max_pages: 1,
        max_queries: 2,
        statement_timeout_ms: 10,
        total_timeout_ms: 20,
    };
    assert_eq!(shared_budget(&strict), strict);
    assert_eq!(shared_budget(&CollectionBudget::upper_limits()).max_queries, 25 + ReadSession::SESSION_SETUP_QUERIES);
    let mut unsupported = subject();
    let CollectionSubject::Shared { resource } = &mut unsupported else { panic!() };
    resource.kind = SharedResourceKind::Pool;
    assert!(fixture(FakeRead::new(vec![]), &unsupported, FROM, UNTIL, &budget(), "unused".into(), 1433).is_err());
}

#[tokio::test]
async fn an_event_read_that_stops_names_its_part() {
    let source =
        |replies| fixture(FakeRead::new(replies), &subject(), FROM, UNTIL, &budget(), "unused".into(), 1433).unwrap();
    let mut failing = source(vec![Err(crate::read::ReadError::Stopped(CollectionStop::TimedOut))]);
    assert!(failing.observe().await.is_err());
    let _ = failing.close().await;
    assert_eq!(failing.stopped_read().unwrap().step, Some(ReadStep::Describe));
    let mut premature = source(vec![]);
    assert!(premature.read_page(TelemetryStream::DeadlockEvents, None).await.is_err());
    let _ = premature.close().await;
    let read = premature.stopped_read().unwrap();
    assert_eq!((read.step, read.page), (Some(ReadStep::Page), None));
    let mut premature = source(vec![]);
    assert!(premature.recheck().await.is_err());
    let _ = premature.close().await;
    assert_eq!(premature.stopped_read().unwrap().step, Some(ReadStep::Recheck));
}

//! Which rows of a capture a diagnosis takes back from the archive.
use super::{eligible_source, takes_back, takes_back_incident_rows_only};
use crate::telemetry::{
    ActivityCaptureHeader, CollectionDescription, SourceObservation, TelemetryRecord,
    activity_frame::tests::instance_source, blocking::tests::fixture as blocking_answer,
    native_read_context::tests::read_context,
};
use crate::test_support::captures;
use culprit_model::{ActivityScopeBasis, MeasurementScope};
use culprit_protocol::{ActivityPopulation, CollectionTarget, NativeReadContext, SourcePartition};

/// One hour of Query Store, in which the first runtime row counts failed executions.
fn query_store_hour() -> (CollectionDescription, Vec<TelemetryRecord>) {
    let (mut source, mut rows) = captures::orders_history();
    let CollectionTarget::Database(database) = &mut source.target else { panic!("a database") };
    database.engine = culprit_portable_roster::engine_ids::MSSQL;
    source.source = culprit_mssql::read_sources::query_store::QUERY_STORE.id.into();
    let SourceObservation::QueryHistory(history) = &mut source.observation else { panic!("a query history") };
    history.population_catalog.as_mut().unwrap().source = source.source.clone();
    history.acquisition_owner = Some(Box::new(NativeReadContext { target: source.target.clone(), ..read_context() }));
    let failed = rows.iter_mut().find_map(|row| match row {
        TelemetryRecord::QueryRuntime(runtime) => Some(&mut runtime.key),
        _ => None,
    });
    let key = failed.unwrap();
    let cohort = key.cohort.as_mut().unwrap();
    cohort.id = "query-store-execution-population".into();
    for identity in [&mut key.native, cohort] {
        identity.qualifiers.insert("execution_type".into(), "4".into());
    }
    key.native.id = "1".into();
    let plan = &mut key.references.plan.as_mut().unwrap().native;
    plan.qualifiers.insert("initial_compile_at".into(), "2020-01-01T05:00:00Z".into());
    (source, rows)
}

#[test]
fn of_an_hour_of_query_store_only_the_failed_executions_are_taken_back() {
    let (source, rows) = query_store_hour();
    assert!(takes_back_incident_rows_only(&source));
    let taken: Vec<_> = rows.iter().filter(|row| takes_back(&source, row)).collect();
    let [TelemetryRecord::QueryRuntime(failed)] = taken.as_slice() else { panic!("one row of {}", taken.len()) };
    assert_eq!(failed.key.native.qualifiers["execution_type"], "4");
    assert!(rows.len() > 1);
}

#[test]
fn every_row_of_another_capture_is_taken_back() {
    let (source, rows) = captures::activity();
    assert!(!takes_back_incident_rows_only(&source));
    assert!(!rows.is_empty() && rows.iter().all(|row| takes_back(&source, row)));
}

/// A poll of one database and one of a whole server both lead to incidents, if the server says which one it is.
#[test]
fn whoever_polls_a_whole_server_is_told_about_its_incidents() {
    assert!(eligible_source(&captures::activity().0, None).unwrap());
    let server = instance_source(1);
    assert!(eligible_source(&server, None).unwrap());
    let unnamed = CollectionDescription { partition: SourcePartition::Target, ..server };
    assert!(!eligible_source(&unnamed, None).unwrap());
}

/// The poll of a whole server can see a request too. What the same run of that server answers about it belongs to the
/// incident, like the answer of a database.
#[test]
fn the_answer_about_a_request_that_the_poll_of_a_server_saw_reaches_its_incident() {
    let (of_a_database, ..) = blocking_answer(true);
    assert!(eligible_source(&of_a_database, None).unwrap());
    let SourcePartition::InstanceLocal { member: Some(server), .. } = &of_a_database.partition else { unreachable!() };
    let server = CollectionTarget::Shared(server.clone());
    let answer = |seen_in: CollectionTarget, run: &str| {
        let mut source = CollectionDescription { target: server.clone(), ..of_a_database.clone() };
        let SourceObservation::Activity {
            snapshot,
            header: Some(ActivityCaptureHeader::FocusedBlocking { result }),
            ..
        } = &mut source.observation
        else {
            unreachable!()
        };
        (snapshot.scope, snapshot.database_writable) = (MeasurementScope::Server, None);
        snapshot.population = ActivityPopulation::UserSessionsCurrentRequestsAndBlockers;
        let SourcePartition::InstanceLocal { epoch, .. } = &mut result.focus.partition else { unreachable!() };
        *epoch = Some(run.into());
        result.focus.epoch = Some(run.into());
        if seen_in == server {
            result.focus.original.scope = ActivityScopeBasis::InstanceMember;
            result.focus.database_writable = None;
        }
        result.focus.target = seen_in;
        source
    };
    let run = of_a_database.partition.native_epoch().unwrap();
    let [current, earlier] = [run, "an earlier run"].map(|run| answer(server.clone(), run));
    assert!(current.partition_is_consistent() && eligible_source(&current, None).unwrap());
    assert!(!earlier.partition_is_consistent() && !eligible_source(&earlier, None).unwrap());
    assert!(!eligible_source(&answer(of_a_database.target.clone(), run), None).unwrap());
}

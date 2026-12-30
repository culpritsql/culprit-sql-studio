//! Which rows of a capture a diagnosis takes back from the archive.
use super::{eligible_source, takes_back, takes_back_incident_rows_only};
use crate::telemetry::{
    CollectionDescription, SourceObservation, TelemetryRecord, activity_frame::tests::instance_source,
    native_read_context::tests::read_context,
};
use crate::test_support::captures;
use culprit_protocol::{CollectionTarget, NativeReadContext, SourcePartition};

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

//! A request measurement remains tied to its database, observation interval and measured family.
use super::{basic::memory_source, *};
use crate::mssql::{EngineFact, MssqlFact};
use culprit_protocol::captured_snapshot::CapturedPopulation;

async fn first_point(mut reader: Box<TelemetrySource>) -> (CollectionDescription, Observation) {
    let source = reader.describe().await.unwrap();
    let mut records = drain_stream(reader.as_mut(), TelemetryStream::OperationalSamples).await;
    assert_eq!(reader.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    let point = export_roundtrip(&source, "request-point", records.remove(0));
    point.record.validate_retained_native_row(&source).unwrap();
    let TelemetryRecord::Operational(row) = point.record else { panic!("expected request point") };
    source.validate_population([&row], false).unwrap();
    (source, row)
}

fn reject(source: &CollectionDescription, row: &Observation) {
    assert!(row.is_valid(), "the sample itself must remain valid");
    refuse(source, row);
}

fn refuse(source: &CollectionDescription, row: &Observation) {
    let roster = culprit_portable_roster::builtin_roster();
    let owner = roster.require(&source.target.engine()).unwrap();
    let capture = CaptureIdentity { observation_id: "request-point".into(), revision: None };
    let record = TelemetryRecord::Operational(row.clone());
    assert!(ExportedRecord::new_in(source, &capture, record.clone(), owner).is_err());
    assert!(record.validate_retained_native_row(source).is_err());
    assert!(source.validate_population([row], false).is_err());
}

fn request_fields(row: &mut Observation) -> (&mut Option<String>, &mut String) {
    let (request, at) = match &mut row.body {
        ObservationBody::Engine(EngineFact::Mssql(MssqlFact::ExecutionGrant(grant))) => {
            assert!(grant.workload_group_tempdb.is_none());
            (&mut grant.request, &mut grant.observed_at)
        }
        ObservationBody::Engine(EngineFact::Mssql(MssqlFact::TaskSpace(task))) => {
            (&mut task.request, &mut task.observed_at)
        }
        _ => panic!("expected a request measurement"),
    };
    (&mut request.as_mut().unwrap().database, at)
}

fn assert_original_request(source: &CollectionDescription, row: &Observation) {
    let mut foreign = row.clone();
    *request_fields(&mut foreign).0 = Some("foreign".into());
    reject(source, &foreign);
    let mut late = row.clone();
    *request_fields(&mut late).1 = "2030-01-01T00:00:00Z".into();
    reject(source, &late);
}

#[tokio::test]
async fn plain_grants_without_workload_group_counters_still_require_the_recorded_database_and_clock() {
    let (source, grant) = first_point(memory_source(database_context(5))).await;
    assert_original_request(&source, &grant);
}

#[tokio::test]
async fn direct_and_question_task_measurements_require_the_recorded_database_and_clock() {
    for as_question in [false, true] {
        let (source, task) = first_point(task_space::task_space_reader(as_question).await).await;
        assert_original_request(&source, &task);
    }
}

#[tokio::test]
async fn a_request_sample_cannot_change_family_by_adopting_another_valid_source() {
    let (memory, mut grant) = first_point(memory_source(database_context(5))).await;
    let (tasks, mut task) = first_point(task_space::task_space_reader(false).await).await;
    std::mem::swap(&mut task.source, &mut grant.source);
    let ObservationBody::Engine(EngineFact::Mssql(MssqlFact::ExecutionGrant(grant_point))) = &mut grant.body else {
        unreachable!()
    };
    let ObservationBody::Engine(EngineFact::Mssql(MssqlFact::TaskSpace(task_point))) = &mut task.body else {
        unreachable!()
    };
    std::mem::swap(&mut task_point.source, &mut grant_point.source);
    assert!(!grant.is_valid() && !task.is_valid(), "a sample knows the source of its own read");
    refuse(&tasks, &grant);
    refuse(&memory, &task);
}

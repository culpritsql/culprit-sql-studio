use crate::{postgres::captures::bind_postgres_jobs, searched::is_searched_for_incidents};
use culprit_core::telemetry::*;
use culprit_model::error_detail::CollectionStop;
use culprit_postgres_host::native::capture::JobReader;
use culprit_postgres_provider::{
    native_test_support::{inspection::collect_jobs as collect_from, job_rows as test_support},
    recipes::{DECLARED_READS, Route},
};
use culprit_protocol::{CollectionBudget, CollectionSubject, SourceShutdown, TelemetryStream};
use culprit_read::FrozenSource;
fn frozen(io: culprit_postgres_provider::native_test_support::scripted::Reader) -> Box<TelemetrySource> {
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Jobs),
        budget: Route::Jobs.bounded(&CollectionBudget::default()),
    };
    let reader = JobReader::from_fixture(io, request.budget.clone());
    Box::new(FrozenSource::bind(Box::new(reader), bind_postgres_jobs, &request).unwrap())
}
#[tokio::test]
async fn opt_in_spec_matches_native_failure_job_scan_coverage() {
    use culprit_core::SnapshotOptIn;
    let mut io = test_support::reader();
    let (capture, coverage) =
        collect_from(&mut io, "fixture.invalid", 5432, &Route::Jobs.bounded(&CollectionBudget::default()))
            .await
            .bind(crate::postgres::captures::bind_timescale_job_read);
    assert!(capture.is_some());
    let outcomes = coverage.outcomes();
    assert_eq!(
        outcomes.iter().map(|source| source.source.as_str()).collect::<Vec<_>>(),
        SnapshotOptIn::NativeFailures.sources_of(&culprit_postgres_portable::ID)
    );
}

#[tokio::test]
async fn frozen_pages_and_verification_reuse_the_original_job_read_and_close_once() {
    let mut source = frozen(test_support::reader());
    let description = source.describe().await.unwrap();
    let queries = source.query_count();
    assert!(description.observation.covers_request());
    let searched = is_searched_for_incidents(&DECLARED_READS.questions, Route::Jobs.declared().id, &description);
    assert_eq!(searched, Some(true), "a job that failed opens an incident");
    let page = source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap();
    let CollectionRead::Page { records, next_cursor: None } = page else { panic!("original bounded job page") };
    assert!(records.iter().any(|record| matches!(record, TelemetryRecord::Operational(culprit_core::Observation { body: culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Postgres(culprit_postgres_knowledge::facts::PostgresFact::TimescaleJobState(point))), .. }) if point.configuration_check.as_ref().is_some_and(|check| check.name == "validate_owned_configuration"))));
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.query_count(), queries);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert!(source.describe().await.is_err());
    assert_eq!(source.query_count(), queries);
}
#[tokio::test]
async fn unconfirmed_close_never_publishes_positive_or_empty_job_evidence() {
    for empty in [false, true] {
        let mut io = test_support::reader();
        io.unconfirmed = true;
        if empty {
            io.replies[3] = Ok(vec![]);
            io.replies[4] = Ok(vec![]);
        }
        let (snapshot, coverage) =
            collect_from(&mut io, "fixture.invalid", 9, &Route::Jobs.bounded(&CollectionBudget::default()))
                .await
                .bind(crate::postgres::captures::bind_timescale_job_read);
        assert!(snapshot.is_none());
        assert!(io.closed);
        assert!(coverage.outcomes().iter().all(|source| source.state == culprit_model::SourceState::Unavailable));
    }
}
#[tokio::test]
async fn source_failure_survives_shutdown_failure_without_a_success_or_reconnect() {
    let mut io = test_support::reader();
    io.unconfirmed = true;
    io.replies[3] = Err(CollectionStop::Cancelled.error());
    let (snapshot, coverage) =
        collect_from(&mut io, "fixture.invalid", 9, &Route::Jobs.bounded(&CollectionBudget::default()))
            .await
            .bind(crate::postgres::captures::bind_timescale_job_read);
    assert!(snapshot.is_none());
    assert!(io.closed);
    assert_eq!(io.calls.len(), 4);
    for source in coverage.outcomes() {
        assert_eq!(source.state, culprit_model::SourceState::Unavailable);
        let reason = source.reason.unwrap();
        assert!(reason.text().contains(&CollectionStop::Cancelled.error().message));
        assert!(reason.text().contains(&CollectionStop::CancellationUnconfirmed.error().message));
    }
}

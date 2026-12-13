use culprit_core::{
    read_adapter::{BoundFrozenReader, FrozenSource, bind_postgres_jobs},
    telemetry::*,
};
use culprit_model::error_detail::CollectionStop;
use culprit_postgres_provider::capture::JobReader;
use culprit_postgres_provider::{
    capture::job_budget as bounded_budget,
    native_test_support::{inspection::collect_jobs as collect_from, job_rows as test_support},
};
use culprit_protocol::{CollectionBudget, CollectionSubject, SourceShutdown, TelemetryStream};
fn frozen(io: culprit_postgres_provider::native_test_support::scripted::Reader) -> Box<dyn TelemetrySource> {
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Jobs),
        budget: bounded_budget(&CollectionBudget::default()),
    };
    let reader = JobReader::from_fixture(io, request.budget.clone());
    Box::new(
        FrozenSource::new(BoundFrozenReader::new(Box::new(reader), bind_postgres_jobs, Into::into), &request).unwrap(),
    )
}
#[tokio::test]
async fn opt_in_spec_matches_native_failure_job_scan_coverage() {
    use culprit_core::SnapshotOptIn;
    let mut io = test_support::reader();
    let (capture, coverage) =
        collect_from(&mut io, "fixture.invalid", 5432, &bounded_budget(&CollectionBudget::default()))
            .await
            .bind(culprit_core::facts::postgres::bind_timescale_job_read);
    assert!(capture.is_some());
    let outcomes = coverage.outcomes();
    assert_eq!(
        outcomes.iter().map(|source| source.source.as_str()).collect::<Vec<_>>(),
        culprit_core::native_spec(culprit_postgres_provider::native_test_support::inspection::owner())
            .snapshot_opt_in_sources(SnapshotOptIn::NativeFailures)
    );
}

#[tokio::test]
async fn frozen_pages_and_verification_reuse_the_original_job_read_and_close_once() {
    let mut source = frozen(test_support::reader());
    let description = source.describe().await.unwrap();
    let queries = source.query_count();
    assert!(description.observation.covers_request());
    let page = source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap();
    let CollectionRead::Page { records, next_cursor: None } = page else { panic!("original bounded job page") };
    assert!(records.iter().any(|record| matches!(record, TelemetryRecord::Operational(culprit_core::Observation { body: culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Postgres(culprit_core::facts::PostgresFact::TimescaleJobState(point))), .. }) if point.configuration_check.as_ref().is_some_and(|check| check.name == "validate_owned_configuration"))));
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
            io.replies[2] = Ok(vec![]);
            io.replies[3] = Ok(vec![]);
        }
        let (snapshot, coverage) =
            collect_from(&mut io, "fixture.invalid", 9, &bounded_budget(&CollectionBudget::default()))
                .await
                .bind(culprit_core::facts::postgres::bind_timescale_job_read);
        assert!(snapshot.is_none());
        assert!(io.closed);
        assert!(coverage.outcomes().iter().all(|source| source.state == culprit_model::SourceState::Unavailable));
    }
}
#[tokio::test]
async fn source_failure_survives_shutdown_failure_without_a_success_or_reconnect() {
    let mut io = test_support::reader();
    io.unconfirmed = true;
    io.replies[2] = Err(CollectionStop::Cancelled.error());
    let (snapshot, coverage) =
        collect_from(&mut io, "fixture.invalid", 9, &bounded_budget(&CollectionBudget::default()))
            .await
            .bind(culprit_core::facts::postgres::bind_timescale_job_read);
    assert!(snapshot.is_none());
    assert!(io.closed);
    assert_eq!(io.calls.len(), 3);
    for source in coverage.outcomes() {
        assert_eq!(source.state, culprit_model::SourceState::Unavailable);
        let reason = source.reason.unwrap();
        assert!(reason.text().contains(&CollectionStop::Cancelled.error().message));
        assert!(reason.text().contains(&CollectionStop::CancellationUnconfirmed.error().message));
    }
}

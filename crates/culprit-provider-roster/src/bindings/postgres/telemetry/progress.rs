//! Attach the original request and native guard to focused PostgreSQL readers.

use culprit_model::error::Result;

use super::*;
use crate::postgres::captures::{bind_postgres_focused_frame, postgres_progress_focus};
use culprit_read::{FrozenSource, bind_profiled_source};

pub(crate) fn source(driver: &PostgresProvider, request: &CollectionRequest) -> Result<Box<TelemetrySource>> {
    open(driver, request, None)
}

pub(crate) fn profile_source(
    driver: &PostgresProvider,
    request: &CollectionRequest,
    admission: &SourceProfileAdmission,
) -> Result<Box<TelemetrySource>> {
    let (mode, _) = postgres_progress_focus(request)?;
    let expected = match mode {
        FocusedProgress::CurrentWork => Route::CurrentRequestWork.bounded(&request.budget),
        _ => Route::MaintenanceProgress.bounded(&request.budget),
    };
    if expected != request.budget {
        return Err(invalid());
    }
    open(driver, request, Some(ReadProfile::bind(request, admission)?))
}

fn open(
    driver: &PostgresProvider,
    request: &CollectionRequest,
    profile: Option<ReadProfile>,
) -> Result<Box<TelemetrySource>> {
    request.validate()?;
    request.subject.require_database()?;
    let (mode, focus) = postgres_progress_focus(request)?;
    let origin = focus.request_origin().into_owned();
    let mut request = request.clone();
    request.budget = match mode {
        FocusedProgress::CurrentWork => Route::CurrentRequestWork.bounded(&request.budget),
        FocusedProgress::Maintenance => Route::MaintenanceProgress.bounded(&request.budget),
    };
    let (guard, approved) = ReadProfile::into_reader(profile);
    let reader = driver.read_progress(mode, origin, request.budget.clone(), guard.clone(), approved?)?;
    let frozen = FrozenSource::bind(Box::new(reader), bind_postgres_focused_frame, &request)?;
    Ok(bind_profiled_source(frozen, guard))
}

#[cfg(test)]
pub(crate) fn fixture_source(
    io: crate::postgres::fixtures::Reader,
    request: &CollectionRequest,
) -> Box<TelemetrySource> {
    let (mode, focus) = postgres_progress_focus(request).unwrap();
    let reader = ProgressReader::fixture(io, mode, focus.request_origin().into_owned(), request.budget.clone());
    Box::new(FrozenSource::bind(Box::new(reader), bind_postgres_focused_frame, request).unwrap())
}
#[cfg(test)]
mod installed;
#[cfg(test)]
mod tests {
    use culprit_model::{CaptureIdentity, error_detail::CollectionStop, identity::FocusedRequestMembership};
    use culprit_protocol::{CollectionBudget, CollectionSubject, SourceShutdown, TelemetryStream};

    use super::*;
    use crate::postgres::fixtures::{self, Reader as NativeReader};

    use crate::postgres::fixtures::*;
    fn request() -> CollectionRequest {
        CollectionRequest {
            subject: CollectionSubject::Database,
            selection: CollectionSelection::focused_request_snapshot(
                SnapshotDataset::CurrentRequestWork,
                original_focus(),
            ),
            budget: Route::CurrentRequestWork.bounded(&CollectionBudget::default()),
        }
    }

    #[tokio::test]
    async fn stricter_limits_and_close_ownership_are_preserved_through_the_existing_frozen_source() {
        let mut strict = request();
        strict.budget.max_queries = 7;
        assert_eq!(Route::CurrentRequestWork.bounded(&strict.budget).max_queries, 7);
        let mut io = progress_reader(180_000, 0, Some(copy_progress(&[])));
        io.query_limit = Some(6); // One of the seven caller tasks is consumed by shared ReadSession setup.
        let mut source = super::fixture_source(io, &strict);
        assert_eq!(CollectionStop::from_error(&source.describe().await.unwrap_err()), CollectionStop::QueryLimit);
        let reads = source.query_count();
        assert!(source.finish().await.is_err());
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        assert_eq!(source.query_count(), reads);
        let mut source = super::fixture_source(progress_reader(180_000, 0, Some(copy_progress(&[]))), &request());
        let descriptor = source.describe().await.unwrap();
        assert!(descriptor.matches_request(&request()).is_ok());
        let reads = source.query_count();
        let CollectionRead::Page { records, next_cursor: None, .. } =
            source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap()
        else {
            panic!()
        };
        assert_eq!(records.len(), 1);
        let TelemetryRecord::Operational(point) = &records[0] else { panic!() };
        let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Postgres(
            culprit_postgres_knowledge::facts::PostgresFact::CurrentRequestWork(point),
        )) = &point.body
        else {
            panic!()
        };
        assert!(point.is_valid());
        records[0].validate_retained_native_row(&descriptor).unwrap();
        assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        assert_eq!(source.query_count(), reads, "paging/finish/close do not reacquire the source");
        let mut io = progress_reader(180_000, 0, Some(copy_progress(&[])));
        io.unconfirmed = true;
        let mut source = super::fixture_source(io, &request());
        source.describe().await.unwrap();
        assert_eq!(source.close().await, SourceShutdown::Unconfirmed);
    }

    fn frozen(io: NativeReader) -> Box<TelemetrySource> {
        let request = CollectionRequest {
            subject: CollectionSubject::Database,
            selection: CollectionSelection::focused_request_snapshot(
                SnapshotDataset::MaintenanceProgress,
                fixtures::original_focus(),
            ),
            budget: Route::MaintenanceProgress.bounded(&CollectionBudget::default()),
        };
        fixture_source(io, &request)
    }
    #[tokio::test]
    async fn native_owner_is_held_through_frozen_paging_and_closed_without_a_second_reader() {
        let mut source = frozen(fixtures::scripted_reader());
        let description = source.describe().await.unwrap();
        assert!(description.partition_is_consistent());
        let queries = source.query_count();
        assert!(matches!(
            source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap(),
            CollectionRead::Page { next_cursor: None, .. }
        ));
        assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
        assert_eq!(source.query_count(), queries, "paging and verification cannot reacquire native work");
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        assert!(source.describe().await.is_err());
        assert_eq!(source.query_count(), queries);
    }
    #[tokio::test]
    async fn cancellation_and_unconfirmed_close_are_explicit_and_never_retried() {
        let mut io = fixtures::scripted_reader();
        io.replies[3] = Err(CollectionStop::Cancelled.error());
        let mut source = frozen(io);
        assert_eq!(CollectionStop::from_error(&source.describe().await.unwrap_err()), CollectionStop::Cancelled);
        let queries = source.query_count();
        assert!(source.finish().await.is_err());
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        assert_eq!(source.query_count(), queries);
        let mut io = fixtures::scripted_reader();
        io.unconfirmed = true;
        let mut source = frozen(io);
        source.describe().await.unwrap();
        assert_eq!(source.close().await, SourceShutdown::Unconfirmed);
    }

    #[tokio::test]
    async fn non_index_native_rows_keep_their_source_and_exact_identity_through_frozen_export() {
        let roster = culprit_postgres_provider::native_test_support::inspection::roster();
        for (empty, row, native_source) in [
            (1, fixtures::vacuum_progress(180_000, &[]), "pg_stat_progress_vacuum"),
            (2, fixtures::analyze_progress(&[]), "pg_stat_progress_analyze"),
            (3, fixtures::cluster_progress("VACUUM FULL", &[]), "pg_stat_progress_cluster"),
        ] {
            let mut source = frozen(fixtures::progress_reader(180_000, empty, Some(row)));
            assert_eq!(source.query_count(), 0);
            let description = source.describe().await.unwrap();
            let (snapshot, result) = description.observation.maintenance_progress_result().unwrap();
            assert_eq!(snapshot.sources[0].source, native_source);
            assert_eq!(snapshot.sources[0].state, culprit_model::coverage::SourceState::Partial);
            assert_eq!(snapshot.sources[0].why_partial, Some(culprit_model::coverage::WhyPartial::OnlyAsked));
            assert_eq!(result.membership, FocusedRequestMembership::Observed);
            let CollectionRead::Page { records, next_cursor: None, .. } =
                source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap()
            else {
                panic!()
            };
            assert_eq!(records.len(), 1);
            let capture = CaptureIdentity { observation_id: "manual-progress".into(), revision: None };
            let exported = ExportedRecord::new_in(
                &description,
                &capture,
                records[0].clone(),
                roster.require(&description.target.engine()).unwrap(),
            )
            .unwrap();
            let TelemetryRecord::Operational(row) = &exported.record else { panic!() };
            assert_eq!(row.source, native_source);
            let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Postgres(
                culprit_postgres_knowledge::facts::PostgresFact::MaintenanceProgress(point),
            )) = &row.body
            else {
                panic!()
            };
            assert_eq!(point.actor, fixtures::original_focus().original.key);
            assert_eq!(point.statement, fixtures::original_focus().statement_identity);
            let queries = source.query_count();
            assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
            assert_eq!(source.query_count(), queries);
            assert_eq!(source.close().await, SourceShutdown::Quiescent);
        }
    }
}

//! Attach the original request and native guard to focused PostgreSQL readers.
use super::frozen::ProgressReader;
use super::*;
use culprit_core::read_adapter::{
    BoundFrozenReader, FrozenSource, SourceProfileGuard, bind_postgres_focused_frame, postgres_progress_focus,
};
use culprit_core::telemetry::*;
use culprit_postgres_knowledge::request_work::acquisition::FocusedProgress;

pub(crate) fn source(connector: Connector, request: &CollectionRequest) -> Result<Box<dyn TelemetrySource>> {
    open(connector, request, None)
}

pub(crate) fn profile_source(
    connector: Connector,
    request: &CollectionRequest,
    admission: &SourceProfileAdmission,
) -> Result<Box<dyn TelemetrySource>> {
    let (mode, _) = postgres_progress_focus(request)?;
    let expected = match mode {
        FocusedProgress::CurrentWork => current_work_budget(&request.budget),
        _ => bounded_budget(&request.budget),
    };
    if expected != request.budget {
        return Err(native::invalid());
    }
    open(connector, request, Some(culprit_core::read_adapter::SourceProfileGuard::new(request, admission)?))
}

fn open(
    connector: Connector,
    request: &CollectionRequest,
    profile: Option<culprit_core::read_adapter::SourceProfileGuard>,
) -> Result<Box<dyn TelemetrySource>> {
    request.validate()?;
    request.subject.require_database()?;
    let (mode, focus) = postgres_progress_focus(request)?;
    let origin = focus.request_origin().into_owned();
    let mut request = request.clone();
    request.budget = match mode {
        FocusedProgress::CurrentWork => current_work_budget(&request.budget),
        FocusedProgress::Maintenance => bounded_budget(&request.budget),
    };
    let reader = ProgressReader::new(
        connector,
        mode,
        origin,
        request.budget.clone(),
        profile.as_ref().map(SourceProfileGuard::native_guard),
    )?;
    let frozen =
        FrozenSource::new(BoundFrozenReader::new(Box::new(reader), bind_postgres_focused_frame, Into::into), &request)?;
    Ok(match profile {
        Some(guard) => Box::new(culprit_core::read_adapter::GuardedTelemetrySource::new(frozen, guard)),
        None => Box::new(frozen),
    })
}

#[cfg(test)]
pub(crate) fn fixture_source(io: super::test_support::Reader, request: &CollectionRequest) -> Box<dyn TelemetrySource> {
    let (mode, focus) = postgres_progress_focus(request).unwrap();
    let reader = ProgressReader::fixture(io, mode, focus.request_origin().into_owned(), request.budget.clone());
    Box::new(
        FrozenSource::new(BoundFrozenReader::new(Box::new(reader), bind_postgres_focused_frame, Into::into), request)
            .unwrap(),
    )
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::progress::test_support::{self, Reader as NativeReader};
    use culprit_core::telemetry::*;
    fn frozen(io: NativeReader) -> Box<dyn TelemetrySource> {
        let request = CollectionRequest {
            subject: CollectionSubject::Database,
            selection: CollectionSelection::focused_request_snapshot(
                SnapshotDataset::MaintenanceProgress,
                test_support::original_focus(),
            ),
            budget: bounded_budget(&CollectionBudget::default()),
        };
        fixture_source(io, &request)
    }
    #[tokio::test]
    async fn native_owner_is_held_through_frozen_paging_and_closed_without_a_second_reader() {
        let mut source = frozen(test_support::scripted_reader());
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
        let mut io = test_support::scripted_reader();
        io.replies[3] = Err(CollectionStop::Cancelled.error());
        let mut source = frozen(io);
        assert_eq!(CollectionStop::from_error(&source.describe().await.unwrap_err()), CollectionStop::Cancelled);
        let queries = source.query_count();
        assert!(source.finish().await.is_err());
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        assert_eq!(source.query_count(), queries);
        let mut io = test_support::scripted_reader();
        io.unconfirmed = true;
        let mut source = frozen(io);
        source.describe().await.unwrap();
        assert_eq!(source.close().await, SourceShutdown::Unconfirmed);
    }

    #[tokio::test]
    async fn non_index_native_rows_keep_their_source_and_exact_identity_through_frozen_export() {
        let roster = crate::native_roster();
        for (empty, row, native_source) in [
            (1, test_support::vacuum_progress(180_000, &[]), vacuum::SOURCE),
            (2, test_support::analyze_progress(&[]), analyze::SOURCE),
            (3, test_support::cluster_progress("VACUUM FULL", &[]), cluster::SOURCE),
        ] {
            let mut source = frozen(test_support::progress_reader(180_000, empty, Some(row)));
            assert_eq!(source.query_count(), 0);
            let description = source.describe().await.unwrap();
            let (snapshot, result) = description.observation.maintenance_progress_result().unwrap();
            assert_eq!(snapshot.sources[0].source, native_source);
            assert_eq!(snapshot.sources[0].state, culprit_core::SourceState::Partial);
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
                culprit_core::facts::PostgresFact::MaintenanceProgress(point),
            )) = &row.body
            else {
                panic!()
            };
            assert_eq!(point.actor, test_support::original_focus().original.key);
            assert_eq!(point.statement.as_ref(), Some(&test_support::original_focus().statement_identity));
            let queries = source.query_count();
            assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
            assert_eq!(source.query_count(), queries);
            assert_eq!(source.close().await, SourceShutdown::Quiescent);
        }
    }
}

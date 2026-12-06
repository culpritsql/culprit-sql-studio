//! The selected actor and the read session remain owned until focused capture settles.
use super::{bounded_budget, reader};
use culprit_model::Result;
use culprit_pgwire_host::{Connector, NativeRead, NoticeRead, ReadSession};
use culprit_protocol::{
    CollectionBudget, SourceShutdown,
    request_work::{FocusedRequestRead, NativeRequestOrigin},
};
use culprit_read::{ClientReadMetrics, NativeFrozenCapture};
use culprit_yugabyte_knowledge::maintenance_progress::YsqlMaintenanceProgressObservation;

pub struct ProgressReader<R = ReadSession> {
    io: R,
    host: String,
    port: u16,
    focus: NativeRequestOrigin,
    budget: CollectionBudget,
    observed: bool,
}
impl ProgressReader {
    pub(crate) fn new(connector: Connector, focus: NativeRequestOrigin, requested: &CollectionBudget) -> Self {
        let budget = bounded_budget(requested);
        Self {
            host: connector.host.clone(),
            port: connector.port,
            io: ReadSession::new(connector, budget.clone()),
            focus,
            budget,
            observed: false,
        }
    }
}
#[async_trait::async_trait]
impl<R: NativeRead + NoticeRead> NativeFrozenCapture for ProgressReader<R> {
    type Frame = FocusedRequestRead<YsqlMaintenanceProgressObservation>;
    type Work = ClientReadMetrics;
    async fn observe(&mut self) -> Result<Self::Frame> {
        let frame = reader::capture(&mut self.io, &self.host, self.port, self.focus.as_origin(), &self.budget).await?;
        self.observed = true;
        Ok(frame)
    }
    async fn verify(&mut self) -> Result<bool> {
        Ok(self.observed)
    }
    fn query_count(&self) -> u32 {
        self.io.queries()
    }
    fn read_metrics(&self) -> Option<Self::Work> {
        self.io.metrics()
    }
    async fn close(&mut self) -> SourceShutdown {
        self.io.close().await
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::progress::test_support::{self, Reader as NativeReader};
    use culprit_core::{
        read_adapter::{BoundFrozenReader, FrozenSource, bind_yugabyte_progress},
        telemetry::*,
    };
    fn frozen(
        io: NativeReader,
    ) -> FrozenSource<BoundFrozenReader<FocusedRequestRead<YsqlMaintenanceProgressObservation>, ClientReadMetrics>>
    {
        let request = CollectionRequest {
            subject: CollectionSubject::Database,
            selection: CollectionSelection::focused_request_snapshot(
                SnapshotDataset::MaintenanceProgress,
                Box::new(test_support::original_focus()),
            ),
            budget: bounded_budget(&CollectionBudget::default()),
        };
        let reader = ProgressReader {
            io,
            host: "fixture.invalid".into(),
            port: 9,
            focus: test_support::original_focus().request_origin().into_owned(),
            budget: request.budget.clone(),
            observed: false,
        };
        FrozenSource::new(BoundFrozenReader::new(Box::new(reader), bind_yugabyte_progress, Into::into), &request)
            .unwrap()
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
        io.replies[4] = Err(CollectionStop::Cancelled.error());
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
}

//! Seal each retained SQL history page against its original request and held reader.

use super::resource_history::{bind_resource_header, bind_resource_sample};
use crate::telemetry::*;
use culprit_model::error::Result;
use culprit_model::time::SourceContinuity;
use culprit_mssql::deadlock_history::DeadlockHistoryHeader;
use culprit_mssql::resources::history::{ResourceHistoryHeader, ResourceHistorySample};
use culprit_mssql::resources::session_read::qualification::SourceReadMetrics;
use culprit_protocol::{CollectionReadFields, DeadlockEvent};
use culprit_protocol::{SourceShutdown, TelemetryStream};
use culprit_read::{NativeHistoryCapture, PagedProgress};

pub struct RetainedHistorySource<R: NativeHistoryCapture + ?Sized> {
    native: Box<R>,
    request: CollectionRequest,
    progress: PagedProgress,
    header: fn(R::Header) -> CollectionDescription,
    row: fn(R::Row) -> TelemetryRecord,
}

impl<R: NativeHistoryCapture + ?Sized> RetainedHistorySource<R> {
    fn new(
        native: Box<R>,
        request: &CollectionRequest,
        collection: TelemetryCollection,
        header: fn(R::Header) -> CollectionDescription,
        row: fn(R::Row) -> TelemetryRecord,
    ) -> Self {
        Self {
            native,
            request: request.clone(),
            progress: PagedProgress::new(collection.source_streams()),
            header,
            row,
        }
    }
}

impl<R: NativeHistoryCapture<Header = ResourceHistoryHeader, Row = ResourceHistorySample, Completion = bool> + ?Sized>
    RetainedHistorySource<R>
{
    pub fn resources(native: Box<R>, request: &CollectionRequest) -> Self {
        Self::new(native, request, TelemetryCollection::ResourceHistory, bind_resource_header, |sample| {
            bind_resource_sample(sample).into()
        })
    }
}
impl<R: NativeHistoryCapture<Header = DeadlockHistoryHeader, Row = DeadlockEvent, Completion = bool> + ?Sized>
    RetainedHistorySource<R>
{
    pub fn deadlocks(native: Box<R>, request: &CollectionRequest) -> Self {
        Self::new(
            native,
            request,
            TelemetryCollection::DeadlockHistory,
            |header| CollectionDescription {
                target: header.target,
                partition: header.partition,
                source: culprit_model::coverage::sources::DEADLOCKS.into(),
                continuity: SourceContinuity::Unverified,
                observation: SourceObservation::event_history(header.history),
            },
            TelemetryRecord::Deadlock,
        )
    }
}

/// Charge the actual archive record, including its tagged envelope.
pub fn deadlock_record_size(row: &DeadlockEvent) -> Result<usize> {
    culprit_model::serialization::json_size(&TelemetryRecord::Deadlock(row.clone()), usize::MAX)
        .map_err(|_| culprit_mssql::row::invalid_data())
}

#[async_trait::async_trait]
impl<R> CaptureSource<BuiltinCaptureFiles> for RetainedHistorySource<R>
where
    R: NativeHistoryCapture<Completion = bool, Work = SourceReadMetrics> + ?Sized,
{
    async fn describe(&mut self) -> Result<CollectionDescription> {
        let pending = self.progress.describing()?;
        let description = (self.header)(self.native.observe().await?);
        description
            .matches_request(&self.request)
            .map_err(|error| culprit_mssql::row::invalid_data().with_diagnostic_from(&error))?;
        pending.accept();
        Ok(description)
    }
    fn query_count(&self) -> u32 {
        self.native.query_count()
    }
    fn read_metrics(&self) -> Option<ReadWorkMetrics> {
        self.native.read_metrics().map(Into::into)
    }
    async fn read_page(&mut self, stream: TelemetryStream, cursor: Option<&str>) -> Result<CollectionRead> {
        // A retired approval must not reveal whether the caller supplied a live cursor.
        self.native.check_lifetime().inspect_err(|_| self.progress.close())?;
        let pending = self.progress.reading(stream, cursor)?;
        let result = self.native.read_page(stream, cursor).await.map(|page| match page {
            CollectionReadFields::Page { records, next_cursor } => {
                CollectionRead::Page { records: records.into_iter().map(self.row).collect(), next_cursor }
            }
            CollectionReadFields::Stopped(stop) => CollectionRead::Stopped(stop),
        });
        pending.deliver(result)
    }
    async fn finish(&mut self) -> Result<SourceCompletion> {
        self.progress.verifying()?;
        let confirmed = self.native.recheck().await?;
        Ok(SourceCompletion::verified_if(confirmed))
    }
    async fn close(&mut self) -> SourceShutdown {
        self.progress.close();
        self.native.close().await
    }
}
